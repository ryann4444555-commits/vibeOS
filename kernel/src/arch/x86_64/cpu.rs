//! Thin wrappers around x86_64 instructions, port I/O, MSRs, and control registers.

use core::arch::asm;

/// RFLAGS.IF — maskable interrupt enable bit.
pub const RFLAGS_IF: u64 = 1 << 9;

/// Result of a `cpuid` instruction.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Executes `cpuid` for `(leaf, subleaf)`.
#[inline]
pub fn cpuid(leaf: u32, subleaf: u32) -> CpuidResult {
    let eax: u32;
    let ebx: u64;
    let ecx: u32;
    let edx: u32;
    // SAFETY: CPUID is always available on x86_64 and has no memory side effects; rbx is
    // preserved via a scratch 64-bit register because LLVM may reserve rbx.
    unsafe {
        asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            tmp = out(reg) ebx,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    CpuidResult {
        eax,
        ebx: ebx as u32,
        ecx,
        edx,
    }
}

/// Returns the 12-byte CPU vendor string from CPUID leaf 0 (e.g. `b"GenuineIntel"`).
pub fn cpu_vendor() -> [u8; 12] {
    let res = cpuid(0, 0);
    let mut out = [0u8; 12];
    out[0..4].copy_from_slice(&res.ebx.to_le_bytes());
    out[4..8].copy_from_slice(&res.edx.to_le_bytes());
    out[8..12].copy_from_slice(&res.ecx.to_le_bytes());
    out
}

/// Halts the CPU until the next enabled interrupt (no busy-wait).
#[inline(always)]
pub fn hlt() {
    // SAFETY: kernel runs in ring 0; HLT pauses the CPU until the next interrupt.
    unsafe { asm!("hlt", options(nomem, nostack, preserves_flags)) };
}

/// Disables maskable interrupts (`cli`).
#[inline(always)]
pub fn cli() {
    // SAFETY: kernel runs in ring 0; clearing IF masks maskable interrupts on this CPU.
    unsafe { asm!("cli", options(nomem, nostack)) };
}

/// Enables maskable interrupts (`sti`).
#[inline(always)]
pub fn sti() {
    // SAFETY: kernel runs in ring 0; caller must ensure IDT/handlers are ready.
    unsafe { asm!("sti", options(nomem, nostack)) };
}

/// Disables interrupts and halts forever.
#[inline(always)]
pub fn hlt_forever() -> ! {
    cli();
    loop {
        hlt();
    }
}

/// Emits a `pause` hint for short spin loops.
#[inline(always)]
pub fn pause() {
    core::hint::spin_loop();
}

/// Reads the current `RFLAGS` register.
#[inline(always)]
pub fn read_rflags() -> u64 {
    let flags: u64;
    // SAFETY: reading RFLAGS via pushfq/pop only uses the active kernel stack.
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

/// Saves `RFLAGS`, masks maskable interrupts (`cli`), and returns the saved `RFLAGS`.
#[inline(always)]
pub fn irq_save() -> u64 {
    let flags: u64;
    // SAFETY: saves RFLAGS and clears IF on the current CPU; omitting `nomem` keeps memory
    // accesses ordered inside the critical section.
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) flags,
        );
    }
    flags
}

/// Restores the interrupt flag from a value returned by [`irq_save`].
#[inline(always)]
pub fn irq_restore(flags: u64) {
    if flags & RFLAGS_IF != 0 {
        sti();
    }
}

/// Reads `CR2` (the faulting linear address on `#PF`).
#[inline(always)]
pub fn read_cr2() -> u64 {
    let value: u64;
    // SAFETY: kernel runs in ring 0; reading CR2 has no side effects.
    unsafe { asm!("mov {0}, cr2", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Reads `CR0`.
#[inline(always)]
pub fn read_cr0() -> u64 {
    let value: u64;
    // SAFETY: kernel runs in ring 0; reading CR0 has no side effects.
    unsafe { asm!("mov {0}, cr0", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Writes `CR0`.
///
/// # Safety
/// Caller must ensure the resulting control bits keep paging, protection, and execution mode valid.
#[inline(always)]
pub unsafe fn write_cr0(value: u64) {
    // SAFETY: caller guarantees `value` is a valid CR0 configuration for ring 0.
    unsafe { asm!("mov cr0, {0}", in(reg) value, options(nostack, preserves_flags)) };
}

/// Reads `CR3` (physical address of the active PML4, plus PCID flags if enabled).
#[inline(always)]
pub fn read_cr3() -> u64 {
    let value: u64;
    // SAFETY: kernel runs in ring 0; reading CR3 has no side effects.
    unsafe { asm!("mov {0}, cr3", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Writes `CR3` (switches the active page-table root and flushes non-global TLB entries).
///
/// # Safety
/// `value` must hold the 4 KiB-aligned physical address of a valid PML4 mapping the executing
/// kernel code, stack, and active descriptor tables.
#[inline(always)]
pub unsafe fn write_cr3(value: u64) {
    // SAFETY: caller guarantees `value` points to a valid active kernel PML4.
    unsafe { asm!("mov cr3, {0}", in(reg) value, options(nostack, preserves_flags)) };
}

/// Reads `CR4`.
#[inline(always)]
pub fn read_cr4() -> u64 {
    let value: u64;
    // SAFETY: kernel runs in ring 0; reading CR4 has no side effects.
    unsafe { asm!("mov {0}, cr4", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Writes `CR4`.
///
/// # Safety
/// Caller must ensure requested features are supported by the CPU and valid in long mode.
#[inline(always)]
pub unsafe fn write_cr4(value: u64) {
    // SAFETY: caller guarantees `value` is a valid CR4 configuration for ring 0.
    unsafe { asm!("mov cr4, {0}", in(reg) value, options(nostack, preserves_flags)) };
}

/// Invalidates the TLB entry for virtual address `addr` (`invlpg`).
#[inline(always)]
pub fn invlpg(addr: u64) {
    // SAFETY: INVLPG is valid in ring 0 and only invalidates cached address translations.
    unsafe { asm!("invlpg [{0}]", in(reg) addr, options(nostack, preserves_flags)) };
}

/// Reads the Time-Stamp Counter (`rdtsc`).
#[inline(always)]
pub fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: RDTSC is allowed in ring 0 and has no memory side effects.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Load memory fence (`lfence`).
#[inline(always)]
pub fn lfence() {
    // SAFETY: LFENCE is always supported on x86_64 and only orders instructions/loads.
    unsafe { asm!("lfence", options(nostack, preserves_flags)) };
}

/// Store memory fence (`sfence`).
#[inline(always)]
pub fn sfence() {
    // SAFETY: SFENCE is always supported on x86_64 and only orders stores.
    unsafe { asm!("sfence", options(nostack, preserves_flags)) };
}

/// Full memory fence (`mfence`).
#[inline(always)]
pub fn mfence() {
    // SAFETY: MFENCE is always supported on x86_64 and only orders memory accesses.
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}

/// Reads extended control register `xcr` (`xgetbv`).
///
/// # Safety
/// Caller must ensure `CR4.OSXSAVE == 1` and `xcr` is a supported extended control register.
#[inline(always)]
pub unsafe fn xgetbv(xcr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: caller guarantees OSXSAVE is enabled and `xcr` is valid.
    unsafe {
        asm!(
            "xgetbv",
            in("ecx") xcr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Writes extended control register `xcr` (`xsetbv`).
///
/// # Safety
/// Caller must ensure `CR4.OSXSAVE == 1`, `xcr` is valid, and `value` enables only CPU-supported
/// state components.
#[inline(always)]
pub unsafe fn xsetbv(xcr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    // SAFETY: caller guarantees OSXSAVE is enabled and `xcr`/`value` are valid.
    unsafe {
        asm!(
            "xsetbv",
            in("ecx") xcr,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
}

/// Reads a model-specific register (`rdmsr`).
///
/// # Safety
/// Caller must pass a valid, implemented MSR address; an invalid MSR raises `#GP`.
#[inline(always)]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: caller guarantees `msr` is valid and readable in ring 0.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Writes a model-specific register (`wrmsr`).
///
/// # Safety
/// Caller must pass a valid MSR address and a legal value for that MSR.
#[inline(always)]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    // SAFETY: caller guarantees `msr` and `value` are valid for writing in ring 0.
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
}

/// Reads one byte from I/O port `port` (`in al, dx`).
///
/// # Safety
/// Caller must ensure `port` is safe to read on the current platform.
#[inline(always)]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    // SAFETY: caller guarantees port access is valid in ring 0.
    unsafe {
        asm!(
            "in al, dx",
            in("dx") port,
            out("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Writes one byte to I/O port `port` (`out dx, al`).
///
/// # Safety
/// Caller must ensure `port` and `value` are safe to write on the current platform.
#[inline(always)]
pub unsafe fn outb(port: u16, value: u8) {
    // SAFETY: caller guarantees port access is valid in ring 0.
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads a 16-bit word from I/O port `port` (`in ax, dx`).
///
/// # Safety
/// Caller must ensure `port` is safe to read on the current platform.
#[inline(always)]
pub unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    // SAFETY: caller guarantees port access is valid in ring 0.
    unsafe {
        asm!(
            "in ax, dx",
            in("dx") port,
            out("ax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}

/// Writes a 16-bit word to I/O port `port` (`out dx, ax`).
///
/// # Safety
/// Caller must ensure `port` and `value` are safe to write on the current platform.
#[inline(always)]
pub unsafe fn outw(port: u16, value: u16) {
    // SAFETY: caller guarantees port access is valid in ring 0.
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}
