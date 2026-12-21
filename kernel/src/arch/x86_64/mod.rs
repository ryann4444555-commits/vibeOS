//! x86_64 support (Phase 1): PVH boot trampoline, COM1 16550 UART, GDT/TSS, IDT, CPU helpers.

pub mod boot;
pub mod cpu;
pub mod gdt;
pub mod idt;
pub mod uart16550;

#[allow(unused_imports)]
pub use idt::TrapFrame;

/// Initializes early x86_64 platform state: COM1 serial console, permanent 64-bit GDT/TSS, and IDT.
pub fn early_init() {
    uart16550::init();
    gdt::init();
    idt::init();
}
