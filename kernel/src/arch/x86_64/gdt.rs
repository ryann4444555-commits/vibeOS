//! 64-bit Global Descriptor Table (GDT) and Task State Segment (TSS) setup.
//!
//! Layout required for `IA32_STAR` and 64-bit `SYSRET`:
//! - `0x00`: Null descriptor
//! - `0x08`: `KERNEL_CS` (ring-0 64-bit code, RX, A=1)
//! - `0x10`: `KERNEL_DS` (ring-0 flat data, RW, A=1)
//! - `0x18`: `USER_DS` (`| 3 = 0x1B`, ring-3 flat data, RW, A=1) — MUST precede `USER_CS`
//! - `0x20`: `USER_CS` (`| 3 = 0x23`, ring-3 64-bit code, RX, A=1)
//! - `0x28`: `TSS_SEL` (16-byte available 64-bit TSS descriptor, slots 5..=6)
//!
//! Avoids `static mut`: storage lives inside `Sync` wrappers backed by `UnsafeCell` and an
//! `AtomicBool` one-time initialization guard.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, Ordering};

use super::{acpi, cpu};

/// Selector for the 64-bit ring-0 kernel code segment (GDT slot 1).
pub const KERNEL_CS: u16 = 0x08;
/// Selector for the 64-bit ring-0 kernel data segment (GDT slot 2).
pub const KERNEL_DS: u16 = 0x10;
/// Selector base for the 64-bit ring-3 user data segment (GDT slot 3).
pub const USER_DS: u16 = 0x18;
/// Selector base for the 64-bit ring-3 user code segment (GDT slot 4).
pub const USER_CS: u16 = 0x20;
/// Ring-3 user data/stack selector with RPL=3 (`0x1B`).
pub const USER_DS_RPL: u16 = USER_DS | 3;
/// Ring-3 user code selector with RPL=3 (`0x23`).
pub const USER_CS_RPL: u16 = USER_CS | 3;
/// Value loaded into `IA32_STAR[63:48]`: `SYSRET` derives `SS=(S+8)|3` and `CS=(S+16)|3`.
pub const STAR_USER_BASE: u16 = 0x10;
/// Selector for the 64-bit available TSS descriptor (GDT slots 5..=6).
pub const TSS_SEL: u16 = 0x28;

const _: () = {
    assert!(KERNEL_DS == KERNEL_CS + 8);
    assert!(((STAR_USER_BASE + 8) | 3) == USER_DS_RPL);
    assert!(((STAR_USER_BASE + 16) | 3) == USER_CS_RPL);
    assert!(USER_DS_RPL == 0x1B);
    assert!(USER_CS_RPL == 0x23);
    assert!(TSS_SEL == 0x28);
};

const DOUBLE_FAULT_STACK_SIZE: usize = 16 * 1024;
const GDT_ENTRY_COUNT: usize = 7;

// Accessed bit (A=1) pre-set on all code/data descriptors to prevent CPU writes on reload.
const DESC_KERNEL_CODE64: u64 = 0x00AF_9B00_0000_FFFF; // P=1, DPL=0, S=1, Type=0xB (RX+A), L=1, G=1
const DESC_KERNEL_DATA64: u64 = 0x00CF_9300_0000_FFFF; // P=1, DPL=0, S=1, Type=0x3 (RW+A), D=1, G=1
const DESC_USER_DATA64: u64 = 0x00CF_F300_0000_FFFF; // P=1, DPL=3, S=1, Type=0x3 (RW+A), D=1, G=1
const DESC_USER_CODE64: u64 = 0x00AF_FB00_0000_FFFF; // P=1, DPL=3, S=1, Type=0xB (RX+A), L=1, G=1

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

const _: () = {
    assert!(size_of::<TaskStateSegment>() == 104);
    assert!(offset_of!(TaskStateSegment, rsp) == 4);
    assert!(offset_of!(TaskStateSegment, ist) == 36);
};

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
struct AlignedGdtPool(UnsafeCell<[[u64; GDT_ENTRY_COUNT]; acpi::MAX_CPUS]>);

// SAFETY: slot `cpu_index` is written once during that CPU's initialization and read
// subsequently by that CPU's hardware only.
unsafe impl Sync for AlignedGdtPool {}

#[repr(C, align(16))]
struct AlignedTssPool(UnsafeCell<[TaskStateSegment; acpi::MAX_CPUS]>);

// SAFETY: slot `cpu_index` is initialized once for its owning CPU; `rsp[0]` is updated via
// `set_kernel_rsp0_for` with local interrupts masked.
unsafe impl Sync for AlignedTssPool {}

#[repr(C, align(16))]
struct AlignedStackPool(UnsafeCell<[[u8; DOUBLE_FAULT_STACK_SIZE]; acpi::MAX_CPUS]>);

// SAFETY: slot `cpu_index` is used exclusively by hardware as that CPU's `#DF` IST1 stack.
unsafe impl Sync for AlignedStackPool {}

static GDTS: AlignedGdtPool =
    AlignedGdtPool(UnsafeCell::new([[0; GDT_ENTRY_COUNT]; acpi::MAX_CPUS]));
static TSSS: AlignedTssPool =
    AlignedTssPool(UnsafeCell::new([TaskStateSegment::zeroed(); acpi::MAX_CPUS]));
static DOUBLE_FAULT_STACKS: AlignedStackPool =
    AlignedStackPool(UnsafeCell::new([[0; DOUBLE_FAULT_STACK_SIZE]; acpi::MAX_CPUS]));
static BSP_INITIALIZED: AtomicBool = AtomicBool::new(false);
static CPU_INITIALIZED: [AtomicBool; acpi::MAX_CPUS] =
    [const { AtomicBool::new(false) }; acpi::MAX_CPUS];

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

fn init_cpu_slot(cpu_index: usize) -> Result<(), &'static str> {
    if cpu_index >= acpi::MAX_CPUS {
        return Err("gdt: cpu_index out of range");
    }

    let df_stack_base = (DOUBLE_FAULT_STACKS.0.get() as *mut u8)
        .wrapping_add(cpu_index * DOUBLE_FAULT_STACK_SIZE) as u64;
    let df_stack_top = (df_stack_base + DOUBLE_FAULT_STACK_SIZE as u64) & !15u64;

    let tss_ptr = TSSS.0.get().cast::<TaskStateSegment>().wrapping_add(cpu_index);
    // SAFETY: `cpu_index < acpi::MAX_CPUS` and slot belongs exclusively to the calling CPU.
    unsafe {
        tss_ptr.write(TaskStateSegment::zeroed());
        (*tss_ptr).ist[0] = df_stack_top;
        (*tss_ptr).iomap_base = size_of::<TaskStateSegment>() as u16;
    }

    let (tss_low, tss_high) = encode_tss_descriptor(tss_ptr as u64);
    let gdt_ptr = GDTS.0.get().cast::<[u64; GDT_ENTRY_COUNT]>().wrapping_add(cpu_index);
    // SAFETY: `cpu_index < acpi::MAX_CPUS` and slot belongs exclusively to the calling CPU.
    unsafe {
        (*gdt_ptr)[0] = 0;
        (*gdt_ptr)[1] = DESC_KERNEL_CODE64; // 0x08
        (*gdt_ptr)[2] = DESC_KERNEL_DATA64; // 0x10
        (*gdt_ptr)[3] = DESC_USER_DATA64; // 0x18 (|3 = 0x1B)
        (*gdt_ptr)[4] = DESC_USER_CODE64; // 0x20 (|3 = 0x23)
        (*gdt_ptr)[5] = tss_low; // 0x28
        (*gdt_ptr)[6] = tss_high; // 0x30
    }

    let gdtr = DescriptorTablePointer {
        limit: (size_of::<[u64; GDT_ENTRY_COUNT]>() - 1) as u16,
        base: gdt_ptr as u64,
    };

    CPU_INITIALIZED[cpu_index].store(true, Ordering::Release);

    // SAFETY: this CPU's GDT and TSS slot have static lifetime, are initialized above, and
    // describe valid flat 64-bit ring-0/ring-3 code/data segments and an available 64-bit TSS.
    unsafe {
        load_gdt(&gdtr);
        reload_segments(KERNEL_CS, KERNEL_DS);
        load_tss(TSS_SEL);
    }
    Ok(())
}

/// Initializes and loads the BSP's permanent higher-half 64-bit GDT (including ring-3 descriptors
/// ordered for `IA32_STAR`/`SYSRET`) and TSS (with IST1 for `#DF`).
pub fn init() {
    if BSP_INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _ = init_cpu_slot(0);
}

/// Initializes and loads an Application Processor's own 64-bit GDT (including ring-3 descriptors)
/// and TSS (with its own IST1 `#DF` stack and `rsp[0]`).
pub fn init_ap(cpu_index: usize) -> Result<(), &'static str> {
    if cpu_index == 0 || cpu_index >= acpi::MAX_CPUS {
        return Err("gdt: invalid AP cpu_index");
    }
    init_cpu_slot(cpu_index)
}

/// Updates `TSS.rsp[0]` for `cpu_index`, the ring-0 stack pointer loaded by hardware on
/// CPL 3 -> 0 interrupts and exceptions.
pub fn set_kernel_rsp0_for(cpu_index: usize, rsp0: u64) {
    if cpu_index >= acpi::MAX_CPUS || !CPU_INITIALIZED[cpu_index].load(Ordering::Acquire) {
        return;
    }
    let flags = cpu::irq_save();
    let tss_ptr = TSSS.0.get().cast::<TaskStateSegment>().wrapping_add(cpu_index);
    let rsp0_ptr = (tss_ptr as *mut u8)
        .wrapping_add(offset_of!(TaskStateSegment, rsp))
        .cast::<u64>();
    // SAFETY: `TSSS[cpu_index]` is initialized and `rsp[0]` is a valid 8-byte slot at offset 4
    // inside the packed `TaskStateSegment`; `write_unaligned` avoids unaligned-reference UB.
    unsafe {
        rsp0_ptr.write_unaligned(rsp0);
    }
    cpu::irq_restore(flags);
}

/// Updates the BSP's `TSS.rsp[0]`.
pub fn set_kernel_rsp0(rsp0: u64) {
    set_kernel_rsp0_for(0, rsp0);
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
