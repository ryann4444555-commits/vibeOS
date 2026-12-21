/*
 * vibeOS x86_64 kernel linker script (Xen PVH direct boot, ELF64).
 *
 * Boot protocol: Xen PVH (`XEN_ELFNOTE_PHYS32_ENTRY = 18` in PT_NOTE).
 * QEMU's `-machine q35 -cpu qemu64 -kernel <elf>` natively loads ELF64 PVH kernels,
 * sets up flat 32-bit protected mode (CR0.PE=1, CR0.PG=0, EBX = hvm_start_info phys),
 * and jumps directly to the 32-bit physical entry `_start32`.
 *
 * Layout:
 *   - Low physical boot trampoline (.boot_rx, .boot_ro, .boot_rw) at 0x0020_0000 (LMA = VMA),
 *     accessible before paging is enabled.
 *   - Higher-half kernel (.text, .rodata, .data, .bss) at 0xFFFF_FFFF_8000_0000,
 *     loaded physically starting at 0x0040_0000 (2 MiB aligned).
 *   - Every PT_LOAD segment is 4 KiB page aligned with strict W^X permissions.
 */
ENTRY(_start32)

BOOT_PHYS_BASE   = 0x0000000000200000;
KERNEL_PHYS_BASE = 0x0000000000400000;
KERNEL_VBASE     = 0xFFFFFFFF80000000;
KERNEL_OFFSET    = KERNEL_VBASE - KERNEL_PHYS_BASE;

PHDRS
{
    boot_rx PT_LOAD FLAGS(5); /* R | X */
    boot_ro PT_LOAD FLAGS(4); /* R */
    boot_rw PT_LOAD FLAGS(6); /* R | W */
    text    PT_LOAD FLAGS(5); /* R | X */
    rodata  PT_LOAD FLAGS(4); /* R */
    data    PT_LOAD FLAGS(6); /* R | W */
    note    PT_NOTE FLAGS(4); /* R */
}

SECTIONS
{
    /* ---- Low physical boot sections (VMA = LMA, identity-mapped during trampoline) ---- */
    . = BOOT_PHYS_BASE;
    __boot_start = .;

    .text.boot : AT(ADDR(.text.boot)) {
        KEEP(*(.text.boot))
    } :boot_rx

    . = ALIGN(4096);

    .note.Xen : AT(ADDR(.note.Xen)) {
        KEEP(*(.note.Xen))
    } :boot_ro :note

    .rodata.boot : AT(ADDR(.rodata.boot)) {
        *(.rodata.boot .rodata.boot.*)
    } :boot_ro

    . = ALIGN(4096);

    .data.boot : AT(ADDR(.data.boot)) {
        *(.data.boot .data.boot.*)
    } :boot_rw

    . = ALIGN(4096);
    __boot_pt_start = .;
    .boot_pt (NOLOAD) : AT(ADDR(.boot_pt)) {
        KEEP(*(.boot_pt))
    } :boot_rw
    . = ALIGN(4096);
    __boot_pt_end = .;
    __boot_end = .;

    /* ---- Higher-half kernel sections (VMA = 0xFFFFFFFF80000000+, LMA = 0x00400000+) ---- */
    . = KERNEL_VBASE;
    __kernel_start = .;
    __kernel_phys_start = KERNEL_PHYS_BASE;

    __text_start = .;
    .text : AT(ADDR(.text) - KERNEL_OFFSET) {
        KEEP(*(.text.high))
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    __rodata_start = .;
    .rodata : AT(ADDR(.rodata) - KERNEL_OFFSET) {
        *(.rodata .rodata.*)
        . = ALIGN(8);
        __ktests_start = .;
        KEEP(*(.ktests))
        __ktests_end = .;
    } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    __data_start = .;
    .data : AT(ADDR(.data) - KERNEL_OFFSET) {
        *(.data .data.*)
        *(.got .got.*)
    } :data
    __data_end = .;

    . = ALIGN(16);
    __bss_start = .;
    .bss (NOLOAD) : AT(ADDR(.bss) - KERNEL_OFFSET) {
        *(.bss .bss.*)
        *(COMMON)
    } :data
    . = ALIGN(4096);
    __bss_end = .;

    __kernel_end = .;
    __kernel_size = __kernel_end - __kernel_start;

    /DISCARD/ : {
        *(.comment*)
        *(.eh_frame*)
        *(.note.gnu.*)
        *(.note.GNU-stack)
    }
}

ASSERT(__boot_end <= KERNEL_PHYS_BASE, "x86_64 .boot sections overlap KERNEL_PHYS_BASE")
