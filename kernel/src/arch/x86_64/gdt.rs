//! 64-bit Global Descriptor Table (GDT) and Task State Segment (TSS) setup.
//!
//! Avoids `static mut`: storage lives inside `Sync` wrappers backed by `UnsafeCell` and an
//! `AtomicBool` one-time initialization guard (Phase 1 runs single-core BSP; Phase 2 will move
//! TSS/GDT per-CPU for SMP).

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, Ordering};

/// Selector for the 64-bit ring-0 kernel code segment (GDT slot 1).
pub const KERNEL_CS: u16 = 0x08;
/// Selector for the 64-bit ring-0 kernel data segment (GDT slot 2).
pub const KERNEL_DS: u16 = 0x10;
/// Selector for the 64-bit available TSS descriptor (GDT slots 3..=4).
pub const TSS_SEL: u16 = 0x18;

const DOUBLE_FAULT_STACK_SIZE: usize = 16 * 1024;
const GDT_ENTRY_COUNT: usize = 5;

const DESC_KERNEL_CODE64: u64 = 0x00AF_9A00_0000_FFFF;
const DESC_KERNEL_DATA64: u64 = 0x00CF_9200_0000_FFFF;

/// Hardware 64-bit Task State Segment (Intel SDM Vol. 3A, Figure 8-11).
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct TaskStateSegment {
    reserved0: u32,
    rsp: [u64; 3],
    reserved1: u64,
    ist: [u64; 7],
    reserved2: u64,
    reserved3: u16,
    iomap_base: u16,
}

const _: () = assert!(size_of::<TaskStateSegment>() == 104);

impl TaskStateSegment {
    const fn zeroed() -> Self {
        Self {
            reserved0: 0,
            rsp: [0; 3],
            reserved1: 0,
            ist: [0; 7],
            reserved2: 0,
            reserved3: 0,
            iomap_base: size_of::<TaskStateSegment>() as u16,
        }
    }
}

/// GDTR/IDTR operand format for 64-bit mode (`lgdt` / `lidt`).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct DescriptorTablePointer {
    pub limit: u16,
    pub base: u64,
}

#[repr(C, align(16))]
struct AlignedGdt(UnsafeCell<[u64; GDT_ENTRY_COUNT]>);

// SAFETY: written only once during single-threaded `init()` guarded by `INITIALIZED`; read
// subsequently by the CPU hardware only.
unsafe impl Sync for AlignedGdt {}

#[repr(C, align(16))]
struct AlignedTss(UnsafeCell<TaskStateSegment>);

// SAFETY: written only once during single-threaded `init()` guarded by `INITIALIZED`; read
// subsequently by the CPU hardware only.
unsafe impl Sync for AlignedTss {}

#[repr(C, align(16))]
struct AlignedStack(UnsafeCell<[u8; DOUBLE_FAULT_STACK_SIZE]>);

// SAFETY: used exclusively by hardware as the `#DF` IST1 stack; never accessed as shared data.
unsafe impl Sync for AlignedStack {}

static GDT: AlignedGdt = AlignedGdt(UnsafeCell::new([0; GDT_ENTRY_COUNT]));
static TSS: AlignedTss = AlignedTss(UnsafeCell::new(TaskStateSegment::zeroed()));
static DOUBLE_FAULT_STACK: AlignedStack =
    AlignedStack(UnsafeCell::new([0; DOUBLE_FAULT_STACK_SIZE]));
static INITIALIZED: AtomicBool = AtomicBool::new(false);

fn encode_tss_descriptor(tss_addr: u64) -> (u64, u64) {
    let limit = (size_of::<TaskStateSegment>() - 1) as u64;
    let low = (limit & 0xFFFF)
        | ((tss_addr & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40) // P=1, DPL=0, S=0, Type=9 (available 64-bit TSS)
        | (((limit >> 16) & 0xF) << 48)
        | (((tss_addr >> 24) & 0xFF) << 56);
    let high = tss_addr >> 32;
    (low, high)
}

/// Initializes and loads the permanent higher-half 64-bit GDT and TSS (with IST1 for `#DF`).
pub fn init() {
    if INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    let df_stack_top = DOUBLE_FAULT_STACK.0.get() as u64 + DOUBLE_FAULT_STACK_SIZE as u64;
    let tss_ptr = TSS.0.get();
    // SAFETY: `INITIALIZED` CAS ensures exclusive access during early single-CPU boot.
    unsafe {
        (*tss_ptr).ist[0] = df_stack_top;
        (*tss_ptr).iomap_base = size_of::<TaskStateSegment>() as u16;
    }

    let (tss_low, tss_high) = encode_tss_descriptor(tss_ptr as u64);
    let gdt_ptr = GDT.0.get();
    // SAFETY: `INITIALIZED` CAS ensures exclusive access during early single-CPU boot.
    unsafe {
        (*gdt_ptr)[0] = 0;
        (*gdt_ptr)[1] = DESC_KERNEL_CODE64;
        (*gdt_ptr)[2] = DESC_KERNEL_DATA64;
        (*gdt_ptr)[3] = tss_low;
        (*gdt_ptr)[4] = tss_high;
    }

    let gdtr = DescriptorTablePointer {
        limit: (size_of::<[u64; GDT_ENTRY_COUNT]>() - 1) as u16,
        base: gdt_ptr as u64,
    };

    // SAFETY: `GDT` and `TSS` have static lifetime, are initialized above, and describe valid
    // flat 64-bit ring-0 code/data segments and an available 64-bit TSS.
    unsafe {
        load_gdt(&gdtr);
        reload_segments(KERNEL_CS, KERNEL_DS);
        load_tss(TSS_SEL);
    }
}

/// Loads `gdtr` via `lgdt`.
///
/// # Safety
/// `gdtr` must point to a valid, `'static` GDT for the current CPU mode.
pub unsafe fn load_gdt(gdtr: &DescriptorTablePointer) {
    // SAFETY: caller guarantees `gdtr` describes a valid GDT.
    unsafe {
        asm!(
            "lgdt [{0}]",
            in(reg) gdtr,
            options(readonly, nostack, preserves_flags),
        );
    }
}

/// Reloads `CS` via a far return and sets `DS`, `ES`, `SS`, `FS`, `GS` to `data_sel`.
///
/// # Safety
/// `code_sel` must select a valid 64-bit ring-0 code descriptor and `data_sel` a valid data
/// descriptor in the active GDT.
pub unsafe fn reload_segments(code_sel: u16, data_sel: u16) {
    // SAFETY: caller guarantees valid selectors in the loaded GDT.
    unsafe {
        asm!(
            "push {cs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {ds:x}",
            "mov es, {ds:x}",
            "mov ss, {ds:x}",
            "mov fs, {ds:x}",
            "mov gs, {ds:x}",
            cs = in(reg) code_sel as u64,
            ds = in(reg) data_sel,
            tmp = out(reg) _,
            options(preserves_flags),
        );
    }
}

/// Loads the task register (`ltr`) with `tss_sel`.
///
/// # Safety
/// `tss_sel` must select an available 64-bit TSS descriptor in the active GDT.
pub unsafe fn load_tss(tss_sel: u16) {
    // SAFETY: caller guarantees `tss_sel` refers to a valid available TSS descriptor.
    unsafe {
        asm!(
            "ltr {0:x}",
            in(reg) tss_sel,
            options(nostack, preserves_flags),
        );
    }
}
