//! SMP Application Processor (AP) bring-up via INIT-SIPI-SIPI.
//!
//! Trampoline layout (coordinated with `mmu.rs`):
//! - Code page: physical `0x8000` (`SIPI_VECTOR = 0x08`), mapped **R+X** in the kernel PML4.
//!   All GDT descriptors inside the trampoline set the Accessed bit (`A=1`) so the CPU never
//!   attempts a write into the read-only R+X page during segment reloads.
//! - Mailbox page: physical `0x9000`, mapped **RW+NX** in the kernel PML4.
//!   - `0x00`: `pml4_phys: u64` (must fit in 32 bits for `.code32` CR3 load)
//!   - `0x08`: `ap_entry: u64` (higher-half `ap_rust_entry`)
//!   - `0x10`: `stack_top: u64` (higher-half 16 KiB stack top)
//!   - `0x18`: `ap_index: u32` (logical CPU index `1..`)
//!   - `0x1C`: `ready_flag: u32` (written `1` with Release by AP once online)

use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use super::{acpi, apic, cpu, fpu, gdt, idt, mmu, uart16550};

const SIPI_VECTOR: u8 = (mmu::AP_TRAMPOLINE_PHYS >> 12) as u8;
const IA32_GS_BASE: u32 = 0xC000_0101;
const AP_STACK_SIZE: usize = 16 * 1024;
const MAX_AP_STACKS: usize = acpi::MAX_CPUS - 1;
const MAX_TRAMPOLINE_BYTES: usize = mmu::PAGE_SIZE as usize;

const INIT_DELAY_SPINS: usize = 200_000;
const SIPI1_POLL_SPINS: usize = 2_000_000;
const SIPI2_POLL_SPINS: usize = 50_000_000;

#[repr(C)]
struct ApMailbox {
    pml4_phys: u64,
    ap_entry: u64,
    stack_top: u64,
    ap_index: u32,
    ready_flag: u32,
}

const _: () = assert!(size_of::<ApMailbox>() == 0x20);

#[repr(C, align(64))]
struct PerCpuSlot {
    apic_id: AtomicU32,
    cpu_index: AtomicU32,
}

impl PerCpuSlot {
    const fn new() -> Self {
        Self {
            apic_id: AtomicU32::new(0),
            cpu_index: AtomicU32::new(0),
        }
    }
}

#[repr(C, align(16))]
struct ApStackPool(UnsafeCell<[[u8; AP_STACK_SIZE]; MAX_AP_STACKS]>);

// SAFETY: AP brings up sequentially on the BSP; slot `idx` is owned exclusively by AP `idx + 1`
// after its mailbox is written and before SIPI is sent.
unsafe impl Sync for ApStackPool {}

static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static PER_CPU: [PerCpuSlot; acpi::MAX_CPUS] = [const { PerCpuSlot::new() }; acpi::MAX_CPUS];
static AP_STACKS: ApStackPool = ApStackPool(UnsafeCell::new([[0; AP_STACK_SIZE]; MAX_AP_STACKS]));

/// Shared read-only higher-half GDT loaded by each AP once in 64-bit mode (`A=1` avoids writes).
static AP_GDT: [u64; 3] = [
    0x0000_0000_0000_0000, // 0x00: null
    0x00AF_9B00_0000_FFFF, // 0x08: 64-bit ring-0 code (RX, L=1, A=1)
    0x00CF_9300_0000_FFFF, // 0x10: 64-bit ring-0 data (RW, A=1)
];

global_asm!(
    r#"
.section .rodata.ap_trampoline, "a", @progbits
.align 16
.global _ap_trampoline_start
_ap_trampoline_start:
.code16
    cli
    cld
    // SIPI vector 0x08 enters with CS=0x0800, IP=0x0000 (linear 0x8000).
    movw $0x0800, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    // Load 32-bit linear GDTR base from DS:offset.
    lgdtl (ap_gdtr - _ap_trampoline_start)

    // Enter 32-bit protected mode (CR0.PE = 1).
    movl %cr0, %eax
    orl $0x1, %eax
    movl %eax, %cr0

    // 16-bit -> 32-bit far jump: `66 EA <imm32: 0x8000 + off> <imm16: 0x08>`.
    .byte 0x66, 0xEA
    .long 0x8000 + (ap_prot32 - _ap_trampoline_start)
    .word 0x08

.code32
ap_prot32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    // Enable PAE (CR4 bit 5).
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    // Load kernel PML4 physical address from mailbox page 0x9000 (offset 0x00).
    movl 0x9000, %eax
    movl %eax, %cr3

    // Enable Long Mode (EFER.LME bit 8) and No-Execute (EFER.NXE bit 11).
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    // Enable Paging (CR0.PG bit 31), Write Protect (CR0.WP bit 16), keep PE (bit 0).
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16) | (1 << 0)), %eax
    movl %eax, %cr0

    // 32-bit -> 64-bit far jump: `EA <imm32: 0x8000 + off> <imm16: 0x18>`.
    .byte 0xEA
    .long 0x8000 + (ap_long64 - _ap_trampoline_start)
    .word 0x18

.code64
ap_long64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    movl $0x9000, %ebx
    movq 0x10(%rbx), %rsp       // stack_top (higher-half)
    andq $-16, %rsp
    xorl %ebp, %ebp
    movl 0x18(%rbx), %edi       // ap_index (zero-extended)
    movq 0x08(%rbx), %rax       // ap_entry (higher-half)
    callq *%rax                 // Ensures rsp % 16 == 8 on entry to Rust.

.Lap_hang64:
    cli
    hlt
    jmp .Lap_hang64

.align 8
ap_gdt:
    .quad 0x0000000000000000    // 0x00: null
    .quad 0x00CF9B000000FFFF    // 0x08: 32-bit flat code (ring 0, RX, A=1)
    .quad 0x00CF93000000FFFF    // 0x10: 32/64-bit flat data (ring 0, RW, A=1)
    .quad 0x00AF9B000000FFFF    // 0x18: 64-bit flat code (ring 0, RX, L=1, A=1)
ap_gdt_end:

.align 4
ap_gdtr:
    .word ap_gdt_end - ap_gdt - 1
    .long 0x8000 + (ap_gdt - _ap_trampoline_start)
.global _ap_trampoline_end
_ap_trampoline_end:
"#,
    options(att_syntax),
);

unsafe extern "C" {
    static _ap_trampoline_start: u8;
    static _ap_trampoline_end: u8;
}

extern "C" fn ap_rust_entry(ap_index: u32) -> ! {
    cpu::cli();

    // Switch off the low trampoline GDT onto a permanent higher-half GDT (`A=1`, read-only safe).
    let gdtr = gdt::DescriptorTablePointer {
        limit: (size_of::<[u64; 3]>() - 1) as u16,
        base: AP_GDT.as_ptr() as u64,
    };
    // SAFETY: `AP_GDT` is `'static`, contains valid 64-bit ring-0 code/data descriptors with
    // Accessed bits already set (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`).
    unsafe {
        gdt::load_gdt(&gdtr);
        gdt::reload_segments(gdt::KERNEL_CS, gdt::KERNEL_DS);
    }

    idt::reload();
    let apic_id = apic::init_ap();
    let _ = fpu::init();

    let slot_idx = ap_index as usize;
    if slot_idx < PER_CPU.len() {
        PER_CPU[slot_idx]
            .apic_id
            .store(apic_id as u32, Ordering::Relaxed);
        PER_CPU[slot_idx]
            .cpu_index
            .store(ap_index, Ordering::Relaxed);
        let slot_addr = &PER_CPU[slot_idx] as *const PerCpuSlot as u64;
        // SAFETY: `IA32_GS_BASE` (`0xC000_0101`) is architectural on all x86_64 CPUs and points
        // to this AP's `'static` `PerCpuSlot`.
        unsafe { cpu::wrmsr(IA32_GS_BASE, slot_addr) };
    }

    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);

    let ready_ptr = (mmu::phys_to_virt(mmu::AP_MAILBOX_PHYS) as *mut u8).wrapping_add(0x1C)
        as *mut u32;
    // SAFETY: mailbox page `0x9000` is mapped RW+NX in the direct map and 4-byte aligned at
    // offset `0x1C`. Signalling `Release` publishes `ONLINE_CPUS` and `PER_CPU` updates to BSP.
    let ready = unsafe { AtomicU32::from_ptr(ready_ptr) };
    ready.store(1, Ordering::Release);

    loop {
        cpu::hlt();
    }
}

fn delay_spins(iters: usize) {
    for _ in 0..iters {
        cpu::pause();
    }
}

fn poll_ready(ready: &AtomicU32, max_spins: usize) -> bool {
    for _ in 0..max_spins {
        if ready.load(Ordering::Acquire) != 0 {
            return true;
        }
        cpu::pause();
    }
    false
}

/// Brings up Application Processors discovered in `madt` via INIT-SIPI-SIPI.
///
/// Returns the total number of online CPUs including the BSP.
pub fn bring_up(madt: &acpi::MadtInfo, bsp_apic_id: u8) -> usize {
    ONLINE_CPUS.store(1, Ordering::Release);
    PER_CPU[0]
        .apic_id
        .store(bsp_apic_id as u32, Ordering::Relaxed);
    PER_CPU[0].cpu_index.store(0, Ordering::Relaxed);

    let pml4_phys = mmu::kernel_cr3();
    if pml4_phys == 0 || pml4_phys > u32::MAX as u64 {
        uart16550::write_fmt(format_args!(
            "x86_64: smp skipped (invalid kernel_cr3={pml4_phys:#x})\n"
        ));
        return ONLINE_CPUS.load(Ordering::Acquire);
    }

    let tramp_start = &raw const _ap_trampoline_start as usize;
    let tramp_end = &raw const _ap_trampoline_end as usize;
    let tramp_len = tramp_end.saturating_sub(tramp_start);
    if tramp_len == 0 || tramp_len > MAX_TRAMPOLINE_BYTES {
        uart16550::write_fmt(format_args!(
            "x86_64: smp skipped (bad trampoline size={tramp_len})\n"
        ));
        return ONLINE_CPUS.load(Ordering::Acquire);
    }

    let tramp_dst = mmu::phys_to_virt(mmu::AP_TRAMPOLINE_PHYS) as *mut u8;
    // SAFETY: `mmu::init` maps physical `0x8000` RW+NX through the direct map (and R+X through
    // the low identity map). `tramp_len <= PAGE_SIZE` is checked above and source/dest do not
    // overlap.
    unsafe {
        core::ptr::copy_nonoverlapping(tramp_start as *const u8, tramp_dst, tramp_len);
    }
    cpu::mfence();

    let mb_virt = mmu::phys_to_virt(mmu::AP_MAILBOX_PHYS) as *mut ApMailbox;
    let ready_ptr = (mb_virt as *mut u8).wrapping_add(0x1C) as *mut u32;
    // SAFETY: `mmu::init` maps physical `0x9000` RW+NX and page-aligned; offset `0x1C` is valid
    // and 4-byte aligned for `AtomicU32`.
    let ready = unsafe { AtomicU32::from_ptr(ready_ptr) };

    let mut next_ap_index = 1usize;
    let count = madt.cpu_count.min(acpi::MAX_CPUS);
    for i in 0..count {
        let target_apic_id = madt.apic_ids[i];
        if target_apic_id == bsp_apic_id {
            continue;
        }
        let stack_slot = next_ap_index - 1;
        if stack_slot >= MAX_AP_STACKS {
            break;
        }

        let stack_base = (AP_STACKS.0.get() as *const u8).wrapping_add(stack_slot * AP_STACK_SIZE);
        let stack_top = ((stack_base as usize) + AP_STACK_SIZE) & !15usize;

        ready.store(0, Ordering::Release);
        // SAFETY: no AP is currently reading the mailbox (previous AP completed or timed out).
        unsafe {
            core::ptr::write_volatile(&raw mut (*mb_virt).pml4_phys, pml4_phys);
            core::ptr::write_volatile(
                &raw mut (*mb_virt).ap_entry,
                ap_rust_entry as *const () as usize as u64,
            );
            core::ptr::write_volatile(&raw mut (*mb_virt).stack_top, stack_top as u64);
            core::ptr::write_volatile(&raw mut (*mb_virt).ap_index, next_ap_index as u32);
        }
        cpu::mfence();

        apic::send_init_ipi(target_apic_id);
        delay_spins(INIT_DELAY_SPINS);
        apic::send_sipi(target_apic_id, SIPI_VECTOR);

        // Wait after SIPI #1 before sending SIPI #2 so an already-running AP is not reset.
        let mut started = poll_ready(ready, SIPI1_POLL_SPINS);
        if !started {
            apic::send_sipi(target_apic_id, SIPI_VECTOR);
            started = poll_ready(ready, SIPI2_POLL_SPINS);
        }

        if started {
            next_ap_index += 1;
        } else {
            uart16550::write_fmt(format_args!(
                "x86_64: smp AP apic_id={target_apic_id} did not report ready\n"
            ));
        }
    }

    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Returns the number of CPUs currently online (including the BSP).
pub fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}
