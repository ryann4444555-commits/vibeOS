/*
 * vibeOS x86_64 kernel linker script (Limine v8/v9 Legacy BIOS + UEFI, ELF64).
 *
 * Higher-half ONLY: Limine requires all PT_LOAD segments to reside in the upper
 * canonical half (>= 0xFFFFFFFF80000000). No low physical .boot_* or .note.Xen
 * sections are emitted.
 *
 * Layout:
 *   - limine_requests : PT_LOAD FLAGS(6) (R | W) -- starts at 0xFFFFFFFF80000000
 *                       so Limine finds markers immediately; RW because Limine
 *                       patches response pointers inside `.limine_requests`.
 *   - text            : PT_LOAD FLAGS(5) (R | X) -- 4 KiB aligned
 *   - rodata          : PT_LOAD FLAGS(4) (R)     -- 4 KiB aligned
 *   - data            : PT_LOAD FLAGS(6) (R | W) -- 4 KiB aligned (.data, .got, .bss)
 *
 * Note: `rust-lld` requires ASSERT(...) outside SECTIONS with no trailing semicolon.
 */
ENTRY(limine_entry)

KERNEL_VBASE = 0xFFFFFFFF80000000;

PHDRS
{
    limine_requests PT_LOAD FLAGS(6); /* R | W */
    text            PT_LOAD FLAGS(5); /* R | X */
    rodata          PT_LOAD FLAGS(4); /* R */
    data            PT_LOAD FLAGS(6); /* R | W */
}

SECTIONS
{
    . = KERNEL_VBASE;
    __kernel_start = .;

    /* Must be first and writable (Limine patches response pointers). */
    __limine_requests_start = .;
    .limine_requests : ALIGN(4096) {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    } :limine_requests
    . = ALIGN(4096);
    __limine_requests_end = .;

    __text_start = .;
    .text : ALIGN(4096) {
        *(.text .text.*)
    } :text
    . = ALIGN(4096);
    __text_end = .;

    __rodata_start = .;
    .rodata : ALIGN(4096) {
        *(.rodata .rodata.*)
        . = ALIGN(8);
        __ktests_start = .;
        KEEP(*(.ktests))
        __ktests_end = .;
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

    __kernel_end = .;
    __kernel_size = __kernel_end - __kernel_start;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment*)
        *(.note.gnu.*)
        *(.note.GNU-stack)
        *(.note.Xen)
    }
}

ASSERT(__kernel_start >= 0xFFFFFFFF80000000, "Limine kernel must start in higher half")
ASSERT(__kernel_end > __kernel_start, "Limine kernel image is empty")
