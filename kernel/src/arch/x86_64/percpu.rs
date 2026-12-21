//! Per-CPU state backed by `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` (`swapgs`).
//!
//! In ring 0, `IA32_GS_BASE` points to the current CPU's [`PerCpu`] block and
//! `IA32_KERNEL_GS_BASE` holds the user-mode `GS` base shadow (0 initially). On `syscall`
//! entry/exit, `swapgs` swaps the two MSRs so `gs:[offset]` always addresses the active CPU's
//! kernel [`PerCpu`] while in ring 0.

use core::cell::UnsafeCell;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, Ordering};

use super::{acpi, cpu};

/// Active `GS` base MSR (`IA32_GS_BASE`).
pub const IA32_GS_BASE: u32 = 0xC000_0101;
/// Shadow `GS` base MSR swapped with `IA32_GS_BASE` by `swapgs` (`IA32_KERNEL_GS_BASE`).
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Fixed field offsets referenced directly by `syscall_entry` assembly.
pub const OFF_KERNEL_RSP: usize = 0;
pub const OFF_USER_RSP: usize = 8;
pub const OFF_CPU_INDEX: usize = 16;
pub const OFF_APIC_ID: usize = 20;
pub const OFF_SYSCALL_COUNT: usize = 24;

/// Cache-line-aligned per-CPU block accessed via `gs:[offset]` in ring 0.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug)]
pub struct PerCpu {
    pub kernel_rsp: u64,
    pub user_rsp: u64,
    pub cpu_index: u32,
    pub apic_id: u32,
    pub syscall_count: u64,
}

const _: () = {
    assert!(offset_of!(PerCpu, kernel_rsp) == OFF_KERNEL_RSP);
    assert!(offset_of!(PerCpu, user_rsp) == OFF_USER_RSP);
    assert!(offset_of!(PerCpu, cpu_index) == OFF_CPU_INDEX);
    assert!(offset_of!(PerCpu, apic_id) == OFF_APIC_ID);
    assert!(offset_of!(PerCpu, syscall_count) == OFF_SYSCALL_COUNT);
    assert!(size_of::<PerCpu>() == 64);
};

impl PerCpu {
    const fn zeroed() -> Self {
        Self {
            kernel_rsp: 0,
            user_rsp: 0,
            cpu_index: 0,
            apic_id: 0,
            syscall_count: 0,
        }
    }
}

#[repr(C, align(64))]
struct PerCpuPool(UnsafeCell<[PerCpu; acpi::MAX_CPUS]>);

// SAFETY: Each slot `idx` is initialized once for its owning CPU before that CPU enables
// `syscall`/`swapgs`, and is subsequently accessed only by that CPU via `IA32_GS_BASE`.
unsafe impl Sync for PerCpuPool {}

static PER_CPU_POOL: PerCpuPool = PerCpuPool(UnsafeCell::new([PerCpu::zeroed(); acpi::MAX_CPUS]));
static BSP_INITIALIZED: AtomicBool = AtomicBool::new(false);

fn install_cpu_slot(cpu_index: usize, apic_id: u32) -> Result<(), &'static str> {
    if cpu_index >= acpi::MAX_CPUS {
        return Err("percpu: cpu_index out of range");
    }
    let flags = cpu::irq_save();
    let slot_ptr = PER_CPU_POOL.0.get().cast::<PerCpu>().wrapping_add(cpu_index);
    // SAFETY: `cpu_index < acpi::MAX_CPUS`, and this slot belongs exclusively to the calling
    // CPU with local interrupts masked during initialization.
    unsafe {
        slot_ptr.write(PerCpu {
            kernel_rsp: 0,
            user_rsp: 0,
            cpu_index: cpu_index as u32,
            apic_id,
            syscall_count: 0,
        });
        // Ring-0 invariant: GS_BASE = &PerCpu, KERNEL_GS_BASE = user GS shadow (0).
        cpu::wrmsr(IA32_GS_BASE, slot_ptr as u64);
        cpu::wrmsr(IA32_KERNEL_GS_BASE, 0);
    }
    cpu::irq_restore(flags);
    Ok(())
}

/// Initializes slot 0 for the Boot Strap Processor (BSP) and programs `IA32_GS_BASE` /
/// `IA32_KERNEL_GS_BASE`.
pub fn init_bsp(apic_id: u32) {
    if BSP_INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _ = install_cpu_slot(0, apic_id);
}

/// Initializes `cpu_index` for an Application Processor (AP) and programs `IA32_GS_BASE` /
/// `IA32_KERNEL_GS_BASE`.
pub fn init_ap(cpu_index: u32, apic_id: u32) {
    if cpu_index == 0 {
        return;
    }
    let _ = install_cpu_slot(cpu_index as usize, apic_id);
}

/// Returns true once the BSP [`PerCpu`] slot has been installed in `IA32_GS_BASE`.
pub fn is_initialized() -> bool {
    BSP_INITIALIZED.load(Ordering::Acquire)
}

/// Returns a raw pointer to the current CPU's [`PerCpu`] block (null if not initialized).
///
/// Must only be called in ring 0 when `IA32_GS_BASE` holds the kernel per-CPU base.
pub fn current_ptr() -> *mut PerCpu {
    if !is_initialized() {
        return core::ptr::null_mut();
    }
    // SAFETY: `IA32_GS_BASE` (`0xC000_0101`) is architectural on all x86_64 CPUs.
    let base = unsafe { cpu::rdmsr(IA32_GS_BASE) };
    if base < 0xFFFF_8000_0000_0000 {
        return core::ptr::null_mut();
    }
    base as *mut PerCpu
}

/// Updates the active CPU's `kernel_rsp` used by `syscall_entry`.
pub fn set_kernel_rsp(rsp: u64) {
    let flags = cpu::irq_save();
    let ptr = current_ptr();
    if !ptr.is_null() {
        // SAFETY: `ptr` points to this CPU's initialized `'static` `PerCpu` with IRQs masked.
        unsafe {
            (&raw mut (*ptr).kernel_rsp).write(rsp);
        }
    }
    cpu::irq_restore(flags);
}

/// Returns the active CPU's recorded `syscall_count`.
pub fn syscall_count() -> u64 {
    let flags = cpu::irq_save();
    let ptr = current_ptr();
    let count = if !ptr.is_null() {
        // SAFETY: `ptr` points to this CPU's initialized `'static` `PerCpu` with IRQs masked.
        unsafe { (&raw const (*ptr).syscall_count).read() }
    } else {
        0
    };
    cpu::irq_restore(flags);
    count
}
