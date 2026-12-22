//! `i8042` PS/2 keyboard driver (ports `0x60`/`0x64`, Set 1 scancode decoder) with a lock-free
//! ASCII ring buffer for bare-metal laptops (e.g. Celeron 1007U) and QEMU `q35`.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::{apic, cpu};

/// IDT vector wired to ISA IRQ 1 (PS/2 keyboard controller).
pub const IRQ_VEC_PS2: u8 = 0x45;

const PS2_DATA: u16 = 0x60;
const PS2_STATUS: u16 = 0x64;
const PS2_CMD: u16 = 0x64;

const STATUS_OBF: u8 = 1 << 0; // Output buffer full (data ready to read from 0x60)
const STATUS_IBF: u8 = 1 << 1; // Input buffer full (wait before writing to 0x60/0x64)
const STATUS_AUX: u8 = 1 << 5; // Byte came from PS/2 mouse / aux port

const CMD_READ_CONFIG: u8 = 0x20;
const CMD_WRITE_CONFIG: u8 = 0x60;
const CMD_DISABLE_PORT2: u8 = 0xA7;
const CMD_DISABLE_PORT1: u8 = 0xAD;
const CMD_ENABLE_PORT1: u8 = 0xAE;

const KBD_CMD_ENABLE_SCAN: u8 = 0xF4;
const KBD_ACK: u8 = 0xFA;

const WAIT_LIMIT: usize = 100_000;
const FLUSH_LIMIT: usize = 32;
const IRQ_BURST_LIMIT: usize = 16;
const RING_CAP: usize = 128;

struct KeyRing {
    head: AtomicUsize,
    tail: AtomicUsize,
    buf: UnsafeCell<[u8; RING_CAP]>,
}

// SAFETY: `head` is updated only by the PS/2 IRQ handler (producer) and `tail` only by the
// single consumer (`try_read_byte`), with Acquire/Release ordering.
unsafe impl Sync for KeyRing {}

impl KeyRing {
    const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            buf: UnsafeCell::new([0; RING_CAP]),
        }
    }

    fn push_irq(&self, byte: u8) {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= RING_CAP {
            return;
        }
        let slot = head & (RING_CAP - 1);
        // SAFETY: producer owns `slot` until `head` is published with Release.
        unsafe {
            self.buf.get().cast::<u8>().add(slot).write(byte);
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
    }

    fn pop(&self) -> Option<u8> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let slot = tail & (RING_CAP - 1);
        // SAFETY: `tail != head` with Acquire guarantees the producer finished writing `slot`.
        let byte = unsafe { self.buf.get().cast::<u8>().add(slot).read() };
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(byte)
    }
}

static KEY_RING: KeyRing = KeyRing::new();
static KEY_COUNT: AtomicU64 = AtomicU64::new(0);

// Modifier state updated exclusively inside `handle_irq()` (single IRQ producer).
static SHIFT_LEFT: AtomicBool = AtomicBool::new(false);
static SHIFT_RIGHT: AtomicBool = AtomicBool::new(false);
static CTRL_ACTIVE: AtomicBool = AtomicBool::new(false);
static CAPS_LOCK: AtomicBool = AtomicBool::new(false);
static EXT_E0: AtomicBool = AtomicBool::new(false);

fn wait_input_clear() -> bool {
    for _ in 0..WAIT_LIMIT {
        // SAFETY: reading i8042 status port 0x64 has no destructive side effects.
        if (unsafe { cpu::inb(PS2_STATUS) } & STATUS_IBF) == 0 {
            return true;
        }
        cpu::pause();
    }
    false
}

fn wait_output_full() -> bool {
    for _ in 0..WAIT_LIMIT {
        // SAFETY: reading i8042 status port 0x64 has no destructive side effects.
        if (unsafe { cpu::inb(PS2_STATUS) } & STATUS_OBF) != 0 {
            return true;
        }
        cpu::pause();
    }
    false
}

fn flush_output_buf() {
    for _ in 0..FLUSH_LIMIT {
        // SAFETY: reading i8042 status/data ports flushes stale bytes before configuration.
        unsafe {
            if (cpu::inb(PS2_STATUS) & STATUS_OBF) == 0 {
                break;
            }
            let _ = cpu::inb(PS2_DATA);
        }
    }
}

/// Initializes the `i8042` PS/2 controller for port 1 IRQ1 + Set 1 translation and enables
/// keyboard scanning (tolerating a missing `0xFA` ACK on quirky laptop BIOSes).
pub fn init() -> Result<(), &'static str> {
    let flags = cpu::irq_save();

    let res = (|| -> Result<(), &'static str> {
        flush_output_buf();

        // Disable both ports while modifying controller config byte.
        if !wait_input_clear() {
            return Err("ps2: controller input buffer stuck");
        }
        // SAFETY: standard i8042 controller commands in ring 0 with IRQs masked.
        unsafe { cpu::outb(PS2_CMD, CMD_DISABLE_PORT1) };
        if wait_input_clear() {
            // SAFETY: disabling aux port 2 avoids spurious mouse bytes during init.
            unsafe { cpu::outb(PS2_CMD, CMD_DISABLE_PORT2) };
        }
        flush_output_buf();

        // Read controller config byte.
        if !wait_input_clear() {
            return Err("ps2: timeout sending CMD_READ_CONFIG");
        }
        // SAFETY: standard i8042 read-config command.
        unsafe { cpu::outb(PS2_CMD, CMD_READ_CONFIG) };
        if !wait_output_full() {
            return Err("ps2: timeout reading controller config");
        }
        // SAFETY: OBF is set, reading config byte from data port 0x60.
        let mut cfg = unsafe { cpu::inb(PS2_DATA) };

        // Enable IRQ1 (bit 0), enable Set 1 translation (bit 6), clear port 1 clock disable (bit 4).
        cfg |= (1 << 0) | (1 << 6);
        cfg &= !(1 << 4);

        if !wait_input_clear() {
            return Err("ps2: timeout sending CMD_WRITE_CONFIG");
        }
        // SAFETY: standard i8042 write-config command.
        unsafe { cpu::outb(PS2_CMD, CMD_WRITE_CONFIG) };
        if !wait_input_clear() {
            return Err("ps2: timeout writing controller config");
        }
        // SAFETY: IBF clear, writing updated config byte.
        unsafe { cpu::outb(PS2_DATA, cfg) };

        // Re-enable port 1.
        if !wait_input_clear() {
            return Err("ps2: timeout enabling port 1");
        }
        // SAFETY: standard i8042 enable-port-1 command.
        unsafe { cpu::outb(PS2_CMD, CMD_ENABLE_PORT1) };

        // Reset-free enable scanning (0xF4); ignore missing ACK gracefully for real hardware.
        if wait_input_clear() {
            // SAFETY: sends enable-scanning command to PS/2 keyboard port 1.
            unsafe { cpu::outb(PS2_DATA, KBD_CMD_ENABLE_SCAN) };
            if wait_output_full() {
                // SAFETY: OBF is set; drain ACK (or ignore non-0xFA quirk).
                let _ack: u8 = unsafe { cpu::inb(PS2_DATA) };
                let _ = _ack == KBD_ACK;
            }
        }
        flush_output_buf();
        Ok(())
    })();

    cpu::irq_restore(flags);
    res
}

fn scancode_set1_to_ascii(code: u8, shift: bool, caps: bool) -> Option<u8> {
    let ch = match code {
        0x02 => if shift { b'!' } else { b'1' },
        0x03 => if shift { b'@' } else { b'2' },
        0x04 => if shift { b'#' } else { b'3' },
        0x05 => if shift { b'$' } else { b'4' },
        0x06 => if shift { b'%' } else { b'5' },
        0x07 => if shift { b'^' } else { b'6' },
        0x08 => if shift { b'&' } else { b'7' },
        0x09 => if shift { b'*' } else { b'8' },
        0x0A => if shift { b'(' } else { b'9' },
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x0E => 0x08, // Backspace
        0x0F => b'\t',
        0x10..=0x19 => {
            const LOWER: &[u8; 10] = b"qwertyuiop";
            let c = LOWER[(code - 0x10) as usize];
            if shift ^ caps { c.to_ascii_uppercase() } else { c }
        }
        0x1A => if shift { b'{' } else { b'[' },
        0x1B => if shift { b'}' } else { b']' },
        0x1C => b'\r', // Enter
        0x1E..=0x26 => {
            const LOWER: &[u8; 9] = b"asdfghjkl";
            let c = LOWER[(code - 0x1E) as usize];
            if shift ^ caps { c.to_ascii_uppercase() } else { c }
        }
        0x27 => if shift { b':' } else { b';' },
        0x28 => if shift { b'"' } else { b'\'' },
        0x29 => if shift { b'~' } else { b'`' },
        0x2B => if shift { b'|' } else { b'\\' },
        0x2C..=0x32 => {
            const LOWER: &[u8; 7] = b"zxcvbnm";
            let c = LOWER[(code - 0x2C) as usize];
            if shift ^ caps { c.to_ascii_uppercase() } else { c }
        }
        0x33 => if shift { b'<' } else { b',' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => return None,
    };
    Some(ch)
}

fn process_scancode(sc: u8) {
    if sc == 0xE0 {
        EXT_E0.store(true, Ordering::Relaxed);
        return;
    }

    let is_ext = EXT_E0.swap(false, Ordering::Relaxed);
    let released = (sc & 0x80) != 0;
    let code = sc & 0x7F;

    if is_ext {
        match code {
            0x1D => CTRL_ACTIVE.store(!released, Ordering::Relaxed), // Right Ctrl
            0x1C if !released => {
                KEY_RING.push_irq(b'\r');
                KEY_COUNT.fetch_add(1, Ordering::Relaxed);
            }
            0x35 if !released => {
                KEY_RING.push_irq(b'/');
                KEY_COUNT.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        return;
    }

    match code {
        0x2A => {
            SHIFT_LEFT.store(!released, Ordering::Relaxed);
            return;
        }
        0x36 => {
            SHIFT_RIGHT.store(!released, Ordering::Relaxed);
            return;
        }
        0x1D => {
            CTRL_ACTIVE.store(!released, Ordering::Relaxed);
            return;
        }
        0x3A if !released => {
            let cur = CAPS_LOCK.load(Ordering::Relaxed);
            CAPS_LOCK.store(!cur, Ordering::Relaxed);
            return;
        }
        _ => {}
    }

    if released {
        return;
    }

    let shift = SHIFT_LEFT.load(Ordering::Relaxed) || SHIFT_RIGHT.load(Ordering::Relaxed);
    let caps = CAPS_LOCK.load(Ordering::Relaxed);
    if let Some(mut byte) = scancode_set1_to_ascii(code, shift, caps) {
        if CTRL_ACTIVE.load(Ordering::Relaxed) && byte.is_ascii_alphabetic() {
            byte = byte.to_ascii_lowercase() - b'a' + 1;
        }
        KEY_RING.push_irq(byte);
        KEY_COUNT.fetch_add(1, Ordering::Relaxed);
    }
}

/// IRQ handler for PS/2 keyboard (`IRQ1`, vector `0x45`). Sends a single LAPIC EOI.
pub fn handle_irq() {
    for _ in 0..IRQ_BURST_LIMIT {
        // SAFETY: reading i8042 status port 0x64 in IRQ1 handler.
        let status = unsafe { cpu::inb(PS2_STATUS) };
        if (status & STATUS_OBF) == 0 {
            break;
        }
        // SAFETY: OBF is set; reading port 0x60 dequeues the byte.
        let sc = unsafe { cpu::inb(PS2_DATA) };
        if (status & STATUS_AUX) != 0 {
            continue; // Ignore PS/2 mouse / aux bytes.
        }
        process_scancode(sc);
    }
    apic::eoi();
}

/// Non-blocking pop of one decoded ASCII byte from the PS/2 keyboard ring buffer.
#[inline]
pub fn try_read_byte() -> Option<u8> {
    KEY_RING.pop()
}

/// Total number of decoded key-press bytes received since boot.
#[inline]
pub fn key_count() -> u64 {
    KEY_COUNT.load(Ordering::Acquire)
}
