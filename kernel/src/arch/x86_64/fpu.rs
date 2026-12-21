//! x87/SSE/FXSAVE initialization and state save/restore helpers.
//!
//! The `x86_64-unknown-none` kernel target uses soft-float so kernel Rust code never emits
//! SSE/MMX instructions; enabling OSFXSR/OSXMMEXCPT prepares FXSAVE/FXRSTOR for context switches
//! and future user threads.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpu;

const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_NE: u64 = 1 << 5;

const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;

const CPUID1_EDX_FXSR: u32 = 1 << 24;
const CPUID1_EDX_SSE: u32 = 1 << 25;
const CPUID1_ECX_XSAVE: u32 = 1 << 26;

static FXSR_READY: AtomicBool = AtomicBool::new(false);

/// Detected FPU/SIMD capabilities reported by `CPUID(1, 0)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FpuInfo {
    pub has_fxsr: bool,
    pub has_sse: bool,
    pub has_xsave: bool,
}

/// 512-byte FXSAVE/FXRSTOR register state buffer (16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct FxSaveArea {
    pub data: [u8; 512],
}

impl FxSaveArea {
    /// Returns a zeroed [`FxSaveArea`].
    pub const fn zeroed() -> Self {
        Self { data: [0; 512] }
    }
}

impl Default for FxSaveArea {
    fn default() -> Self {
        Self::zeroed()
    }
}

#[inline(always)]
fn read_cr0() -> u64 {
    let v: u64;
    // SAFETY: kernel runs in ring 0; reading CR0 has no side effects.
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline(always)]
unsafe fn write_cr0(v: u64) {
    // SAFETY: caller ensures valid ring-0 CR0 flags (keeping PE/PG/WP intact).
    unsafe { asm!("mov cr0, {}", in(reg) v, options(nostack, preserves_flags)) };
}

#[inline(always)]
fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: kernel runs in ring 0; reading CR4 has no side effects.
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

#[inline(always)]
unsafe fn write_cr4(v: u64) {
    // SAFETY: caller ensures valid ring-0 CR4 flags supported by CPUID.
    unsafe { asm!("mov cr4, {}", in(reg) v, options(nostack, preserves_flags)) };
}

/// Initializes x87/SSE control bits on the calling CPU and returns detected capabilities.
pub fn init() -> FpuInfo {
    let max_leaf = cpu::cpuid(0, 0).eax;
    if max_leaf < 1 {
        return FpuInfo::default();
    }

    let leaf1 = cpu::cpuid(1, 0);
    let info = FpuInfo {
        has_fxsr: leaf1.edx & CPUID1_EDX_FXSR != 0,
        has_sse: leaf1.edx & CPUID1_EDX_SSE != 0,
        has_xsave: leaf1.ecx & CPUID1_ECX_XSAVE != 0,
    };

    // Clear CR0.EM, enable CR0.MP and CR0.NE (native x87 error reporting).
    let cr0 = (read_cr0() & !CR0_EM) | CR0_MP | CR0_NE;
    // SAFETY: preserves PE/PG/WP/etc.; configures standard x87/SSE execution bits.
    unsafe { write_cr0(cr0) };

    let mut cr4 = read_cr4();
    if info.has_fxsr {
        cr4 |= CR4_OSFXSR;
    }
    if info.has_sse {
        cr4 |= CR4_OSXMMEXCPT;
    }
    // SAFETY: OSFXSR and OSXMMEXCPT are set only when advertised by CPUID(1).
    unsafe { write_cr4(cr4) };

    if info.has_fxsr {
        FXSR_READY.store(true, Ordering::Release);
    }

    info
}

/// Saves x87/SSE state into `area` using `fxsave64` (no-op if FXSR is unavailable/uninitialized).
pub fn save(area: &mut FxSaveArea) {
    if !FXSR_READY.load(Ordering::Acquire) {
        return;
    }
    let ptr = area.data.as_mut_ptr();
    // SAFETY: `FxSaveArea` is 512 bytes and 16-byte aligned, and `FXSR_READY` confirms
    // CPUID.FXSR + CR4.OSFXSR are enabled.
    unsafe {
        asm!("fxsave64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
    }
}

/// Restores x87/SSE state from `area` using `fxrstor64` (no-op if FXSR is unavailable/uninitialized).
pub fn restore(area: &FxSaveArea) {
    if !FXSR_READY.load(Ordering::Acquire) {
        return;
    }
    let ptr = area.data.as_ptr();
    // SAFETY: `FxSaveArea` is 512 bytes and 16-byte aligned, and `FXSR_READY` confirms
    // CPUID.FXSR + CR4.OSFXSR are enabled.
    unsafe {
        asm!("fxrstor64 [{}]", in(reg) ptr, options(nostack, preserves_flags));
    }
}
