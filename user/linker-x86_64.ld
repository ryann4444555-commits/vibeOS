/*
 * vibeOS x86_64 userspace linker script (static ELF64, ET_EXEC).
 *
 * Layout:
 *   - Canonical lower-half base address 0x0000_0000_0040_0000 (4 KiB aligned).
 *   - Strict W^X PT_LOAD segments, each 4 KiB page-aligned:
 *       text   : PF_R | PF_X (5)  -- .text._start first, then .text*
 *       rodata : PF_R        (4)  -- .rodata*, .data.rel.ro*
 *       data   : PF_R | PF_W (6)  -- .data*, .got*, .bss* (NOLOAD)
 *   - Note: `rust-lld` requires ASSERT(...) outside SECTIONS with no trailing semicolon.
 */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

USER_BASE = 0x0000000000400000;

PHDRS
{
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS
{
    . = USER_BASE;
    __user_start = .;

    __text_start = .;
    .text : ALIGN(4096) {
        KEEP(*(.text._start))
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    __rodata_start = .;
    .rodata : ALIGN(4096) {
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
    } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    __data_start = .;
    .data : ALIGN(4096) {
        *(.data .data.*)
        *(.got .got.*)
    } :data
    __data_end = .;

    . = ALIGN(16);
    __bss_start = .;
    .bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
    } :data
    . = ALIGN(4096);
    __bss_end = .;

    __user_end = .;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note.*)
        *(.ARM.*)
    }
}

ASSERT(__user_end <= 0x0000800000000000, "x86_64 user image exceeds canonical lower half")
