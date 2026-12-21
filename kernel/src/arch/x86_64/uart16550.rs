//! COM1 (`0x3F8`) 16550 UART serial driver for early x86_64 logging and panic/exception output.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::cpu;

/// Standard PC COM1 I/O port base address.
pub const COM1_PORT: u16 = 0x3F8;

const REG_DATA: u16 = 0; // RBR/THR (DLL when DLAB=1)
const REG_IER: u16 = 1; // Interrupt Enable (DLM when DLAB=1)
const REG_FCR: u16 = 2; // FIFO Control (write)
const REG_LCR: u16 = 3; // Line Control
const REG_MCR: u16 = 4; // Modem Control
const REG_LSR: u16 = 5; // Line Status

const LSR_DR: u8 = 1 << 0; // Data ready
const LSR_THRE: u8 = 1 << 5; // Transmitter holding register empty
const IER_RDA: u8 = 1 << 0; // Received data available interrupt enable
const MCR_DTR_RTS_OUT2: u8 = 0x0B; // OUT2 | RTS | DTR (OUT2 gates IRQ4 on PC/QEMU)
const RX_RING_CAP: usize = 256;
const RX_IRQ_BURST_LIMIT: usize = 64;
const TX_SPIN_LIMIT: usize = 100_000;

/// Lock-free single-producer (IRQ) / single-consumer (shell) RX ring buffer (no `static mut`).
struct RxRing {
    head: AtomicUsize,
    tail: AtomicUsize,
    buf: UnsafeCell<[u8; RX_RING_CAP]>,
}

// SAFETY: `head` is updated only by the RX IRQ handler (producer) and `tail` only by the
// single reader (`try_read_byte` / `read_byte_irq_wait`), with Acquire/Release ordering.
unsafe impl Sync for RxRing {}

impl RxRing {
    const fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
            buf: UnsafeCell::new([0; RX_RING_CAP]),
        }
    }

    fn push_irq(&self, byte: u8) {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= RX_RING_CAP {
            return;
        }
        let slot = head & (RX_RING_CAP - 1);
        // SAFETY: producer owns slot `head & 255` until `head` is published with Release.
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
        let slot = tail & (RX_RING_CAP - 1);
        // SAFETY: `tail != head` with Acquire guarantees the producer finished writing `slot`.
        let byte = unsafe { self.buf.get().cast::<u8>().add(slot).read() };
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(byte)
    }
}

static RX_RING: RxRing = RxRing::new();

/// Minimal IRQ-safe spinlock (no `static mut`) self-contained inside `arch::x86_64`.
struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: `IrqSpinLock<T>` enforces exclusive access via atomic acquire/release on `locked`
// with local interrupts masked, so moving `&IrqSpinLock<T>` across CPUs is sound when `T: Send`.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}

struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    flags: u64,
}

impl<T> IrqSpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let flags = cpu::irq_save();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            cpu::pause();
        }
        IrqSpinLockGuard { lock: self, flags }
    }
}

impl<T> Deref for IrqSpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the guard holds `locked == true`, granting exclusive access.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the guard holds `locked == true`, granting exclusive access.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        cpu::irq_restore(self.flags);
    }
}

/// 16550-compatible serial port accessed via x86 port I/O.
pub struct Uart16550 {
    base: u16,
    initialized: bool,
}

impl Uart16550 {
    /// Creates an uninitialized handle for the given base port.
    pub const fn new(base: u16) -> Self {
        Self {
            base,
            initialized: false,
        }
    }

    /// Initializes the UART to 115200 baud, 8N1, FIFOs enabled, polling mode.
    pub fn init(&mut self) {
        // SAFETY: standard 16550 register offsets relative to COM1 (`0x3F8`).
        unsafe {
            cpu::outb(self.base + REG_IER, 0x00); // Disable interrupts.
            cpu::outb(self.base + REG_LCR, 0x80); // Enable DLAB to set baud divisor.
            cpu::outb(self.base + REG_DATA, 0x01); // Divisor low = 1 (115200 baud).
            cpu::outb(self.base + REG_IER, 0x00); // Divisor high = 0.
            cpu::outb(self.base + REG_LCR, 0x03); // 8 data bits, no parity, 1 stop bit; DLAB=0.
            cpu::outb(self.base + REG_FCR, 0xC7); // Enable + clear FIFO, 14-byte threshold.
            cpu::outb(self.base + REG_MCR, 0x0B); // OUT2 | RTS | DTR.
        }
        self.initialized = true;
    }

    fn write_raw_byte(&self, byte: u8) {
        for _ in 0..TX_SPIN_LIMIT {
            // SAFETY: reading LSR at `self.base + 5` has no destructive side effects.
            let lsr = unsafe { cpu::inb(self.base + REG_LSR) };
            if lsr & LSR_THRE != 0 {
                // SAFETY: THR is empty (THRE=1), safe to emit the byte.
                unsafe { cpu::outb(self.base + REG_DATA, byte) };
                return;
            }
            cpu::pause();
        }
    }

    /// Writes a single byte, translating `\n` to `\r\n` for serial terminals.
    pub fn write_byte(&mut self, byte: u8) {
        if !self.initialized {
            self.init();
        }
        if byte == b'\n' {
            self.write_raw_byte(b'\r');
        }
        self.write_raw_byte(byte);
    }

    /// Writes a UTF-8 string to the UART.
    pub fn write_str_raw(&mut self, s: &str) {
        for b in s.bytes() {
            self.write_byte(b);
        }
    }
}

impl Write for Uart16550 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_str_raw(s);
        Ok(())
    }
}

static COM1: IrqSpinLock<Uart16550> = IrqSpinLock::new(Uart16550::new(COM1_PORT));

/// Initializes the global lock-protected COM1 serial port.
pub fn init() {
    COM1.lock().init();
}

/// Writes one byte to COM1 (lock-protected).
pub fn write_byte(byte: u8) {
    COM1.lock().write_byte(byte);
}

/// Writes a string to COM1 (lock-protected).
pub fn write_str(s: &str) {
    COM1.lock().write_str_raw(s);
}

/// Writes formatted arguments to COM1 (lock-protected).
pub fn write_fmt(args: fmt::Arguments<'_>) {
    let mut uart = COM1.lock();
    let _ = uart.write_fmt(args);
}

/// Lock-free emergency write for fatal exception and panic handlers.
///
/// Only intended immediately before halting the CPU, so faulting while holding `COM1`'s lock
/// cannot deadlock diagnostic output.
pub fn emergency_write_str(s: &str) {
    cpu::cli();
    let mut uart = Uart16550 {
        base: COM1_PORT,
        initialized: true,
    };
    uart.write_str_raw(s);
}

/// Lock-free emergency formatted write for fatal exception and panic handlers.
pub fn emergency_write_fmt(args: fmt::Arguments<'_>) {
    cpu::cli();
    let mut uart = Uart16550 {
        base: COM1_PORT,
        initialized: true,
    };
    let _ = uart.write_fmt(args);
}

/// Flushes stale RX bytes, asserts `MCR.OUT2`, and enables COM1 Received Data Available IRQ.
pub fn enable_rx_irq() {
    let uart = COM1.lock();
    // SAFETY: standard COM1 16550 ports accessed under `COM1` lock in ring 0.
    unsafe {
        for _ in 0..RX_IRQ_BURST_LIMIT {
            if (cpu::inb(uart.base + REG_LSR) & LSR_DR) == 0 {
                break;
            }
            let _ = cpu::inb(uart.base + REG_DATA);
        }
        cpu::outb(uart.base + REG_MCR, MCR_DTR_RTS_OUT2);
        cpu::outb(uart.base + REG_IER, IER_RDA);
    }
}

/// IRQ handler for COM1 RX (`IRQ4`): drains up to 64 bytes into the lock-free RX ring buffer
/// without acquiring the TX spinlock, then acknowledges LAPIC EOI.
pub fn handle_rx_irq() {
    // SAFETY: reads COM1 LSR/RBR directly in IRQ context (no TX lock taken).
    unsafe {
        for _ in 0..RX_IRQ_BURST_LIMIT {
            if (cpu::inb(COM1_PORT + REG_LSR) & LSR_DR) == 0 {
                break;
            }
            let byte = cpu::inb(COM1_PORT + REG_DATA);
            RX_RING.push_irq(byte);
        }
    }
    super::apic::eoi();
}

/// Non-blocking pop of one received byte from the COM1 RX ring buffer.
#[inline]
pub fn try_read_byte() -> Option<u8> {
    RX_RING.pop()
}

/// Waits ticklessly (`sti; hlt`) until a byte arrives on COM1 RX IRQ, returning with `IF=0`.
pub fn read_byte_irq_wait() -> u8 {
    loop {
        if let Some(b) = try_read_byte() {
            return b;
        }
        cpu::cli();
        if let Some(b) = try_read_byte() {
            return b;
        }
        // SAFETY: `IF` is cleared before this block; x86_64 guarantees `sti` takes effect after
        // the immediately following `hlt`, preventing lost wakeups from COM1 RX IRQs.
        unsafe {
            asm!("sti", "hlt", options(nomem, nostack));
        }
        cpu::cli();
    }
}
