//! COM1 (`0x3F8`) 16550 UART serial driver for early x86_64 logging and panic/exception output.

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpu;

/// Standard PC COM1 I/O port base address.
pub const COM1_PORT: u16 = 0x3F8;

const REG_DATA: u16 = 0; // RBR/THR (DLL when DLAB=1)
const REG_IER: u16 = 1; // Interrupt Enable (DLM when DLAB=1)
const REG_FCR: u16 = 2; // FIFO Control (write)
const REG_LCR: u16 = 3; // Line Control
const REG_MCR: u16 = 4; // Modem Control
const REG_LSR: u16 = 5; // Line Status

const LSR_THRE: u8 = 1 << 5; // Transmitter holding register empty
const TX_SPIN_LIMIT: usize = 100_000;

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
