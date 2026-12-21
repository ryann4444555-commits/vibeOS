//! Kernel virtual address space layout (upper half, 48-bit).
//!
//! `aarch64` (TTBR1):
//! ```text
//! 0x0000_0000_0000_0000 .. 0x0000_ffff_ffff_ffff   user (TTBR0, per process, ASID-tagged)
//! 0xffff_0000_0000_0000 .. +128 TiB                 direct map of all RAM (PA + base), RW, XN
//! 0xffff_8000_0000_0000 .. +1 TiB                   ioremap window (device MMIO)
//! 0xffff_9000_0000_0000 .. +1 TiB                   kernel stacks (64 KiB slots, 32 KiB guard)
//! 0xffff_a000_0000_0000 .. +1 TiB                   vmap window (general kernel mappings)
//! 0xffff_ffff_8000_0000 .. +1 GiB                   kernel image (W^X per section)
//! ```
//!
//! `x86_64` (canonical 48-bit PML4):
//! ```text
//! 0x0000_0000_0000_0000 .. 0x0000_7fff_ffff_ffff   user (lower canonical half)
//! 0xffff_8880_0000_0000 .. +64 TiB                  direct map of all RAM (PA + base), RW, NX
//! 0xffff_c900_0000_0000 .. +1 TiB                   ioremap window (device MMIO)
//! 0xffff_ca00_0000_0000 .. +1 TiB                   kernel stacks (64 KiB slots, 32 KiB guard)
//! 0xffff_cb00_0000_0000 .. +1 TiB                   vmap window (general kernel mappings)
//! 0xffff_ffff_8000_0000 .. +1 GiB                   kernel image (W^X per section)
//! ```

#[cfg(target_arch = "aarch64")]
pub const DIRECT_MAP_BASE: usize = 0xffff_0000_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const DIRECT_MAP_SIZE: usize = 0x0000_8000_0000_0000;

#[cfg(target_arch = "aarch64")]
pub const IOREMAP_BASE: usize = 0xffff_8000_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const IOREMAP_SIZE: usize = 1 << 40;

#[cfg(target_arch = "aarch64")]
pub const KSTACK_BASE: usize = 0xffff_9000_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const KSTACK_AREA_SIZE: usize = 1 << 40;

#[cfg(target_arch = "aarch64")]
pub const VMAP_BASE: usize = 0xffff_a000_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const VMAP_SIZE: usize = 1 << 40;

/// Top of the user half (exclusive).
#[cfg(target_arch = "aarch64")]
pub const USER_END: usize = 0x0001_0000_0000_0000;

#[cfg(target_arch = "x86_64")]
pub const DIRECT_MAP_BASE: usize = 0xffff_8880_0000_0000;
#[cfg(target_arch = "x86_64")]
pub const DIRECT_MAP_SIZE: usize = 0x0000_4000_0000_0000;

#[cfg(target_arch = "x86_64")]
pub const IOREMAP_BASE: usize = 0xffff_c900_0000_0000;
#[cfg(target_arch = "x86_64")]
pub const IOREMAP_SIZE: usize = 1 << 40;

#[cfg(target_arch = "x86_64")]
pub const KSTACK_BASE: usize = 0xffff_ca00_0000_0000;
#[cfg(target_arch = "x86_64")]
pub const KSTACK_AREA_SIZE: usize = 1 << 40;

#[cfg(target_arch = "x86_64")]
pub const VMAP_BASE: usize = 0xffff_cb00_0000_0000;
#[cfg(target_arch = "x86_64")]
pub const VMAP_SIZE: usize = 1 << 40;

/// Top of the user half (exclusive, canonical 48-bit lower half ends at `0x0000_7fff_ffff_ffff`).
#[cfg(target_arch = "x86_64")]
pub const USER_END: usize = 0x0000_8000_0000_0000;

/// Each kernel stack slot: lower half unmapped guard, upper half stack. 64 KiB alignment is
/// relied upon by the exception-entry overflow check (bit 15 of SP).
pub const KSTACK_SLOT: usize = 64 * 1024;
pub const KSTACK_SIZE: usize = 32 * 1024;

pub const KERNEL_VBASE: usize = 0xffff_ffff_8000_0000;

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(USER_END == 0x0000_8000_0000_0000);
    assert!(DIRECT_MAP_BASE >= 0xffff_8000_0000_0000);
    assert!(DIRECT_MAP_BASE + DIRECT_MAP_SIZE <= IOREMAP_BASE);
    assert!(IOREMAP_BASE + IOREMAP_SIZE <= KSTACK_BASE);
    assert!(KSTACK_BASE + KSTACK_AREA_SIZE <= VMAP_BASE);
    assert!(VMAP_BASE + VMAP_SIZE <= KERNEL_VBASE);
};
