//! x86_64 support: PVH boot info, 4 KiB W^X MMU, ACPI, LAPIC/IOAPIC, timer, GDT/TSS, IDT,
//! context switch, FPU, SMP, COM1 16550 UART, and CPU helpers.

pub mod acpi;
pub mod apic;
#[cfg(not(feature = "limine"))]
pub mod boot;
pub mod context;
pub mod cpu;
pub mod fbcon;
pub mod fpu;
pub mod gdt;
pub mod idt;
#[cfg(feature = "limine")]
pub mod limine;
pub mod mmu;
pub mod pci;
pub mod percpu;
pub mod ps2;
pub mod pvh;
pub mod smp;
pub mod syscall;
pub mod timer;
pub mod uart16550;

#[allow(unused_imports)]
pub use idt::TrapFrame;

/// Initializes early x86_64 platform state: COM1 serial console, permanent 64-bit GDT/TSS, and IDT.
pub fn early_init() {
    uart16550::init();
    gdt::init();
    idt::init();
}
