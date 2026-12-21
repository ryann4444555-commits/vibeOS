//! x86_64 boot entry using the **Xen PVH direct boot ABI** (`XEN_ELFNOTE_PHYS32_ENTRY = 18`).
//!
//! Why PVH over Multiboot2:
//! * `qemu-system-x86_64 -machine q35 -cpu qemu64 -kernel <elf>` natively boots ELF64 kernels
//!   carrying a `PT_NOTE` with `XEN_ELFNOTE_PHYS32_ENTRY` without needing GRUB or a disk image.
//!   (QEMU `-kernel` does NOT directly boot Multiboot2 ELF64 images.)
//! * PVH enters directly in flat 32-bit protected mode (`CR0.PE = 1`, `CR0.PG = 0`, flat 4 GiB
//!   segments, `%ebx` = physical address of `hvm_start_info`).
//!
//! Boot flow:
//! 1. Save `%ebx` (`hvm_start_info` phys addr) in `%ebp`; verify CPUID long mode + NX support.
//! 2. Zero and populate the 7 static 4-level page-table pages in `.boot_pt`:
//!    * Identity map `0x0000_0000 .. +1 GiB` (2 MiB huge pages, RW) for the trampoline.
//!    * Direct map `0xFFFF_8880_0000_0000 .. +1 GiB` (2 MiB huge pages, RW + NX).
//!    * Higher-half kernel `0xFFFF_FFFF_8000_0000 .. +64 MiB` -> `__kernel_phys_start`
//!      (2 MiB huge pages, RW; Phase 2 `mmu.rs` replaces this with strict 4 KiB W^X tables).
//! 3. Enable PAE (`CR4.PAE`), load `CR3`, set `EFER.LME | EFER.NXE`, enable paging and write
//!    protect (`CR0.PG | CR0.WP`), load the 64-bit boot GDT, and far-jump to `.code64`.
//! 4. Jump to higher-half `primary_high`, zero `.bss`, switch `%rsp` to `BOOT_STACK`, and call
//!    `kmain_x86_64(boot_info_phys)`.

use core::arch::global_asm;
use core::cell::UnsafeCell;

/// Size of CPU 0's higher-half boot stack (64 KiB).
pub const BOOT_STACK_SIZE: usize = 64 * 1024;

#[repr(C, align(4096))]
pub struct BootStack(UnsafeCell<[u8; BOOT_STACK_SIZE]>);

// SAFETY: only CPU 0 uses this stack as its stack pointer; never accessed as shared data.
unsafe impl Sync for BootStack {}

#[unsafe(no_mangle)]
pub static BOOT_STACK: BootStack = BootStack(UnsafeCell::new([0; BOOT_STACK_SIZE]));

unsafe extern "C" {
    fn kmain_x86_64(boot_info_phys: u64) -> !;
}

global_asm!(
    r#"
// ---- Xen PVH ELF note (PT_NOTE): declares 32-bit physical entry `_start32` ----
.section .note.Xen, "a", @note
.align 4
    .long 4                 // namesz ("Xen\0")
    .long 4                 // descsz (u32 physical address)
    .long 18                // XEN_ELFNOTE_PHYS32_ENTRY
    .asciz "Xen"
.align 4
    .long _start32
.align 4

// ---- Low physical 32-bit -> 64-bit trampoline (VMA = LMA at 0x0020_0000) ----
.section .text.boot, "ax", @progbits
.code32
.global _start32
_start32:
    cli
    cld
    movl %ebx, %ebp         // Save hvm_start_info physical address (preserved across CPUID).

    // Require extended CPUID leaf 0x8000_0001.
    movl $0x80000000, %eax
    cpuid
    cmpl $0x80000001, %eax
    jb .Lboot_hang32

    // Require Long Mode (EDX bit 29) and NX/XD (EDX bit 20).
    movl $0x80000001, %eax
    cpuid
    testl $(1 << 29), %edx
    jz .Lboot_hang32
    testl $(1 << 20), %edx
    jz .Lboot_hang32

    // Zero all 7 early page-table pages (7 * 4096 bytes = 7 * 1024 dwords).
    movl $boot_pml4, %edi
    xorl %eax, %eax
    movl $(7 * 1024), %ecx
    rep stosl

    // Wire PML4 entries (P | W = 0x03).
    movl $boot_pdpt_low, %eax
    orl $0x03, %eax
    movl %eax, boot_pml4 + (0 * 8)

    movl $boot_pdpt_direct, %eax
    orl $0x03, %eax
    movl %eax, boot_pml4 + (273 * 8)        // 0xFFFF_8880_0000_0000

    movl $boot_pdpt_kernel, %eax
    orl $0x03, %eax
    movl %eax, boot_pml4 + (511 * 8)        // 0xFFFF_FFFF_8000_0000

    // Wire PDPT entries (P | W = 0x03).
    movl $boot_pd_low, %eax
    orl $0x03, %eax
    movl %eax, boot_pdpt_low + (0 * 8)

    movl $boot_pd_direct, %eax
    orl $0x03, %eax
    movl %eax, boot_pdpt_direct + (0 * 8)

    movl $boot_pd_kernel, %eax
    orl $0x03, %eax
    movl %eax, boot_pdpt_kernel + (510 * 8) // 0xFFFF_FFFF_8000_0000

    // Identity-map 0..1 GiB with 2 MiB huge pages (P | W | PS = 0x83, exec allowed for trampoline).
    movl $boot_pd_low, %edi
    movl $0x83, %eax
    movl $512, %ecx
.Lmap_low:
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $0x200000, %eax
    addl $8, %edi
    decl %ecx
    jnz .Lmap_low

    // Direct-map 0xFFFF_8880_0000_0000 .. +1 GiB with 2 MiB huge pages (P | W | PS | NX).
    movl $boot_pd_direct, %edi
    movl $0x83, %eax
    movl $512, %ecx
.Lmap_direct:
    movl %eax, (%edi)
    movl $0x80000000, 4(%edi)               // NX (bit 63)
    addl $0x200000, %eax
    addl $8, %edi
    decl %ecx
    jnz .Lmap_direct

    // Map higher-half kernel 0xFFFF_FFFF_8000_0000 .. +64 MiB -> __kernel_phys_start.
    movl $boot_pd_kernel, %edi
    movl $__kernel_phys_start, %eax
    orl $0x83, %eax
    movl $32, %ecx
.Lmap_kernel:
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $0x200000, %eax
    addl $8, %edi
    decl %ecx
    jnz .Lmap_kernel

    // Enable PAE (CR4 bit 5).
    movl %cr4, %eax
    orl $(1 << 5), %eax
    movl %eax, %cr4

    // Load PML4 physical address into CR3.
    movl $boot_pml4, %eax
    movl %eax, %cr3

    // Enable Long Mode (EFER.LME bit 8) and No-Execute (EFER.NXE bit 11).
    movl $0xC0000080, %ecx
    rdmsr
    orl $((1 << 8) | (1 << 11)), %eax
    wrmsr

    // Enable Paging (CR0.PG bit 31), Write Protect (CR0.WP bit 16), ensure PE (bit 0).
    movl %cr0, %eax
    orl $((1 << 31) | (1 << 16) | (1 << 0)), %eax
    movl %eax, %cr0

    // Load 64-bit boot GDT and far-jump into 64-bit long mode.
    lgdt boot_gdtr
    ljmp $0x08, $boot_trampoline64

.Lboot_hang32:
    cli
    hlt
    jmp .Lboot_hang32

.code64
boot_trampoline64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    movl %ebp, %edi                         // Zero-extend hvm_start_info phys addr into %rdi.
    movabsq $primary_high, %rax
    jmpq *%rax

// ---- Higher-half 64-bit kernel entry (VMA = 0xFFFF_FFFF_8000_0000+) ----
.section .text.high, "ax", @progbits
.code64
primary_high:
    movq %rdi, %r12                         // Preserve boot_info_phys across rep stosb.

    // Zero .bss before using BOOT_STACK (which lives in .bss).
    movabsq $__bss_start, %rdi
    movabsq $__bss_end, %rcx
    subq %rdi, %rcx
    xorb %al, %al
    rep stosb

    // Switch to the 16-byte-aligned higher-half boot stack and enter Rust.
    movabsq ${boot_stack}, %rsp
    addq ${boot_stack_size}, %rsp
    andq $-16, %rsp
    xorl %ebp, %ebp

    movq %r12, %rdi
    movabsq ${kmain}, %rax
    callq *%rax

.Lboot_hang64:
    cli
    hlt
    jmp .Lboot_hang64

// ---- Boot GDT (writable so hardware may set the Accessed bit cleanly) ----
.section .data.boot, "aw", @progbits
.align 8
boot_gdt:
    .quad 0x0000000000000000                // 0x00: null
    .quad 0x00AF9A000000FFFF                // 0x08: 64-bit kernel code (ring 0, RX, L=1)
    .quad 0x00CF92000000FFFF                // 0x10: 64-bit kernel data (ring 0, RW)
boot_gdt_end:

.align 4
boot_gdtr:
    .word boot_gdt_end - boot_gdt - 1
    .long boot_gdt

// ---- Early 4-level page tables (7 * 4 KiB = 28 KiB, zeroed by `_start32`) ----
.section .boot_pt, "aw", @nobits
.align 4096
boot_pml4:
    .space 4096
boot_pdpt_low:
    .space 4096
boot_pd_low:
    .space 4096
boot_pdpt_direct:
    .space 4096
boot_pd_direct:
    .space 4096
boot_pdpt_kernel:
    .space 4096
boot_pd_kernel:
    .space 4096
"#,
    boot_stack = sym BOOT_STACK,
    boot_stack_size = const BOOT_STACK_SIZE,
    kmain = sym kmain_x86_64,
    options(att_syntax),
);
