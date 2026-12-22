//! Xen PVH `hvm_start_info` and memory map parser (no heap allocation).
//!
//! Layout per Xen `xen/include/public/arch-x86/hvm/start_info.h`:
//! - `0x00`: `magic` (`0x336e_c578`)
//! - `0x04`: `version` (`>= 1` provides `memmap_paddr` and `memmap_entries`)
//! - `0x08`: `flags`
//! - `0x0c`: `nr_modules`
//! - `0x10`: `modlist_paddr`
//! - `0x18`: `cmdline_paddr`
//! - `0x20`: `rsdp_paddr`
//! - `0x28`: `memmap_paddr`
//! - `0x30`: `memmap_entries`
//! - `0x34`: `reserved`

use core::mem::size_of;
use core::ptr::read_unaligned;

use crate::mm::layout::DIRECT_MAP_BASE;

/// Magic value identifying a Xen PVH `hvm_start_info` structure.
pub const HVM_START_MAGIC_VALUE: u32 = 0x336e_c578;
/// `hvm_memmap_table_entry.type` value for usable RAM.
pub const MEMMAP_TYPE_RAM: u32 = 1;
/// Maximum number of usable RAM regions retained without heap allocation.
pub const MAX_RAM_REGIONS: usize = 32;
/// Limit mapped by the early boot direct map (1 GiB).
const BOOT_DIRECT_MAP_LIMIT: u64 = 0x4000_0000;
/// Defensive upper bound on memmap entries iterated during parsing.
const MAX_MEMMAP_SCAN: usize = 256;

#[repr(C)]
#[derive(Clone, Copy)]
struct HvmStartInfo {
    magic: u32,
    version: u32,
    flags: u32,
    nr_modules: u32,
    modlist_paddr: u64,
    cmdline_paddr: u64,
    rsdp_paddr: u64,
    memmap_paddr: u64,
    memmap_entries: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<HvmStartInfo>() == 0x38);

#[repr(C)]
#[derive(Clone, Copy)]
struct HvmMemmapEntry {
    addr: u64,
    size: u64,
    type_: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<HvmMemmapEntry>() == 0x18);

#[repr(C)]
#[derive(Clone, Copy)]
struct HvmModlistEntry {
    paddr: u64,
    size: u64,
    cmdline_paddr: u64,
    reserved: u64,
}

const _: () = assert!(size_of::<HvmModlistEntry>() == 0x20);

/// Bootloader-provided module (e.g. QEMU `-initrd` `VIBEIMG1` system image).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BootModule {
    pub paddr: u64,
    pub size: u64,
}

/// A usable physical RAM range reported by the bootloader.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RamRegion {
    pub start: u64,
    pub len: u64,
}

/// Parsed PVH boot information passed from `boot.rs` into `kmain_x86_64`.
#[derive(Clone, Copy, Debug)]
pub struct BootInfo {
    pub ram_regions: [RamRegion; MAX_RAM_REGIONS],
    pub ram_region_count: usize,
    pub total_ram_bytes: u64,
    pub rsdp_paddr: u64,
    pub version: u32,
    pub nr_modules: u32,
    pub cmdline_paddr: u64,
    pub modlist_paddr: u64,
}

impl BootInfo {
    /// Returns the populated slice of usable RAM regions.
    pub fn ram(&self) -> &[RamRegion] {
        &self.ram_regions[..self.ram_region_count]
    }
}

fn check_boot_range(phys: u64, len: usize) -> Result<*const u8, &'static str> {
    if phys == 0 {
        return Err("PVH pointer is null");
    }
    let end = phys
        .checked_add(len as u64)
        .ok_or("PVH address overflow")?;
    if end > BOOT_DIRECT_MAP_LIMIT {
        return Err("PVH structure outside 1 GiB boot direct map");
    }
    Ok((DIRECT_MAP_BASE as u64 + phys) as *const u8)
}

/// Parses a Xen PVH `hvm_start_info` structure using the early direct map.
pub fn parse(boot_info_phys: u64) -> Result<BootInfo, &'static str> {
    let info_ptr = check_boot_range(boot_info_phys, size_of::<HvmStartInfo>())?;
    // SAFETY: `check_boot_range` confirmed the struct lies within the mapped boot direct map,
    // and `read_unaligned` avoids alignment assumptions on firmware-provided memory.
    let info = unsafe { read_unaligned(info_ptr.cast::<HvmStartInfo>()) };

    if info.magic != HVM_START_MAGIC_VALUE {
        return Err("invalid PVH hvm_start_info magic");
    }
    if info.version < 1 {
        return Err("PVH hvm_start_info version < 1 has no memmap");
    }
    if info.memmap_paddr == 0 || info.memmap_entries == 0 {
        return Err("PVH memmap is missing or empty");
    }

    let count = (info.memmap_entries as usize).min(MAX_MEMMAP_SCAN);
    let table_bytes = count
        .checked_mul(size_of::<HvmMemmapEntry>())
        .ok_or("PVH memmap size overflow")?;
    let table_ptr = check_boot_range(info.memmap_paddr, table_bytes)?.cast::<HvmMemmapEntry>();

    let mut ram_regions = [RamRegion::default(); MAX_RAM_REGIONS];
    let mut ram_region_count = 0usize;
    let mut total_ram_bytes = 0u64;

    for i in 0..count {
        // SAFETY: `check_boot_range` verified all `count` entries lie inside the boot direct map,
        // and `read_unaligned` handles arbitrary firmware alignment.
        let entry = unsafe { read_unaligned(table_ptr.add(i)) };
        if entry.type_ == MEMMAP_TYPE_RAM && entry.size > 0 {
            total_ram_bytes = total_ram_bytes.saturating_add(entry.size);
            if ram_region_count < MAX_RAM_REGIONS {
                ram_regions[ram_region_count] = RamRegion {
                    start: entry.addr,
                    len: entry.size,
                };
                ram_region_count += 1;
            }
        }
    }

    if ram_region_count == 0 {
        return Err("PVH memmap contained no usable RAM regions");
    }

    Ok(BootInfo {
        ram_regions,
        ram_region_count,
        total_ram_bytes,
        rsdp_paddr: info.rsdp_paddr,
        version: info.version,
        nr_modules: info.nr_modules,
        cmdline_paddr: info.cmdline_paddr,
        modlist_paddr: info.modlist_paddr,
    })
}

/// Reads PVH module `index` (`0..boot_info.nr_modules`) from `boot_info.modlist_paddr`.
pub fn module_at(boot_info: &BootInfo, index: u32) -> Option<BootModule> {
    if index >= boot_info.nr_modules || boot_info.modlist_paddr == 0 {
        return None;
    }
    let off = (index as u64).checked_mul(size_of::<HvmModlistEntry>() as u64)?;
    let entry_paddr = boot_info.modlist_paddr.checked_add(off)?;
    let ptr = check_boot_range(entry_paddr, size_of::<HvmModlistEntry>()).ok()?;
    // SAFETY: `check_boot_range` confirmed the 32-byte entry lies within the direct map.
    let entry = unsafe { read_unaligned(ptr.cast::<HvmModlistEntry>()) };
    if entry.paddr == 0 || entry.size == 0 {
        return None;
    }
    Some(BootModule {
        paddr: entry.paddr,
        size: entry.size,
    })
}

/// Returns the first PVH module (typically QEMU `-initrd`), if present.
pub fn first_module(boot_info: &BootInfo) -> Option<BootModule> {
    module_at(boot_info, 0)
}

/// Returns a `'static` byte slice referencing a PVH module through the kernel direct map.
pub fn module_slice(m: BootModule) -> Result<&'static [u8], &'static str> {
    if m.paddr == 0 || m.size == 0 {
        return Err("pvh: empty module");
    }
    let end = m
        .paddr
        .checked_add(m.size)
        .ok_or("pvh: module address overflow")?;
    let limit = super::mmu::direct_map_end().max(BOOT_DIRECT_MAP_LIMIT);
    if end > limit {
        return Err("pvh: module extends beyond direct map");
    }
    let len = usize::try_from(m.size).map_err(|_| "pvh: module too large")?;
    let ptr = (DIRECT_MAP_BASE as u64 + m.paddr) as *const u8;
    // SAFETY: module physical range is reserved by `mmu::init`, non-zero, and checked to lie
    // within the active direct map; the initrd stays immutable for kernel lifetime.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}
