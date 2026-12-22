//! Zero-crate **Limine Base Revision 3** boot protocol frontend (Legacy BIOS + UEFI hybrid ISO).
//!
//! Only compiled when `--features limine` is enabled. Uses `#[unsafe(link_section = ...)]`
//! sections matching `kernel/linker-x86_64-limine.ld` and reads bootloader-patched response
//! pointers via `core::ptr::read_volatile`.

#![cfg(feature = "limine")]

use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::ptr::read_volatile;

use super::fbcon::FbInfo;
use super::pvh::{BootInfo, MAX_RAM_REGIONS, RamRegion};

const LIMINE_COMMON_MAGIC_0: u64 = 0xc7b1_dd30_df4c_8b88;
const LIMINE_COMMON_MAGIC_1: u64 = 0x0a82_e883_a194_f07b;

const LIMINE_MEMMAP_USABLE: u64 = 0;
const LIMINE_MEMMAP_ACPI_RECLAIMABLE: u64 = 2;
const LIMINE_MEMMAP_ACPI_NVS: u64 = 3;

/// Maximum number of ACPI reclaimable/NVS physical ranges collected from Limine memmap.
pub const MAX_ACPI_RANGES: usize = 16;

/// Wrapper permitting Limine request structs containing raw response pointers in statics
/// without `static mut`.
#[repr(transparent)]
struct LimineReq<T>(UnsafeCell<T>);

// SAFETY: Limine patches `.limine_requests` responses before transferring control to
// `limine_entry`; kernel code only performs volatile reads afterwards.
unsafe impl<T> Sync for LimineReq<T> {}

impl<T> LimineReq<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }
}

#[repr(C)]
struct HhdmResponse {
    revision: u64,
    offset: u64,
}

#[repr(C)]
struct HhdmRequest {
    id: [u64; 4],
    revision: u64,
    response: *const HhdmResponse,
}

#[repr(C)]
struct MemmapEntry {
    base: u64,
    length: u64,
    entry_type: u64,
}

#[repr(C)]
struct MemmapResponse {
    revision: u64,
    entry_count: u64,
    entries: *const *const MemmapEntry,
}

#[repr(C)]
struct MemmapRequest {
    id: [u64; 4],
    revision: u64,
    response: *const MemmapResponse,
}

#[repr(C)]
struct LimineFramebuffer {
    address: *mut u8,
    width: u64,
    height: u64,
    pitch: u64,
    bpp: u16,
    memory_model: u8,
    red_mask_size: u8,
    red_mask_shift: u8,
    green_mask_size: u8,
    green_mask_shift: u8,
    blue_mask_size: u8,
    blue_mask_shift: u8,
    unused: [u8; 7],
    edid_size: u64,
    edid: *mut u8,
    mode_count: u64,
    modes: *const u64,
}

#[repr(C)]
struct FramebufferResponse {
    revision: u64,
    framebuffer_count: u64,
    framebuffers: *const *const LimineFramebuffer,
}

#[repr(C)]
struct FramebufferRequest {
    id: [u64; 4],
    revision: u64,
    response: *const FramebufferResponse,
}

#[repr(C)]
struct RsdpResponse {
    revision: u64,
    address: u64,
}

#[repr(C)]
struct RsdpRequest {
    id: [u64; 4],
    revision: u64,
    response: *const RsdpResponse,
}

#[repr(C)]
struct LimineFile {
    revision: u64,
    address: *mut u8,
    size: u64,
    path: *const u8,
    cmdline: *const u8,
    media_type: u32,
    unused: u32,
    tftp_ip: u32,
    tftp_port: u32,
    partition_index: u32,
    mbr_disk_id: u32,
    gpt_disk_uuid: [u8; 16],
    gpt_part_uuid: [u8; 16],
    part_uuid: [u8; 16],
}

#[repr(C)]
struct ModuleResponse {
    revision: u64,
    module_count: u64,
    modules: *const *const LimineFile,
}

#[repr(C)]
struct ModuleRequest {
    id: [u64; 4],
    revision: u64,
    response: *const ModuleResponse,
}

#[repr(C)]
struct ExecutableAddressResponse {
    revision: u64,
    physical_base: u64,
    virtual_base: u64,
}

#[repr(C)]
struct ExecutableAddressRequest {
    id: [u64; 4],
    revision: u64,
    response: *const ExecutableAddressResponse,
}

#[unsafe(link_section = ".limine_requests_start")]
#[unsafe(no_mangle)]
static LIMINE_START_MARKER: [u64; 4] = [
    0xf6b8_f4b3_9de7_d1ae,
    0xfab9_1a69_40fc_b9cf,
    0x785c_6ed0_15d3_e316,
    0x181e_920a_7852_b9d9,
];

#[unsafe(link_section = ".limine_requests")]
#[unsafe(no_mangle)]
static LIMINE_BASE_REVISION: [u64; 3] = [0xf956_2b2d_5c95_a6c8, 0x6a7b_3849_4453_6bdc, 3];

#[unsafe(link_section = ".limine_requests")]
static HHDM_REQ: LimineReq<HhdmRequest> = LimineReq::new(HhdmRequest {
    id: [
        LIMINE_COMMON_MAGIC_0,
        LIMINE_COMMON_MAGIC_1,
        0x48dc_f1cb_8ad2_b852,
        0x6398_4e95_9a98_244b,
    ],
    revision: 0,
    response: core::ptr::null(),
});

#[unsafe(link_section = ".limine_requests")]
static MEMMAP_REQ: LimineReq<MemmapRequest> = LimineReq::new(MemmapRequest {
    id: [
        LIMINE_COMMON_MAGIC_0,
        LIMINE_COMMON_MAGIC_1,
        0x67cf_3d9d_378a_806f,
        0xe304_acdf_c50c_3c62,
    ],
    revision: 0,
    response: core::ptr::null(),
});

#[unsafe(link_section = ".limine_requests")]
static FB_REQ: LimineReq<FramebufferRequest> = LimineReq::new(FramebufferRequest {
    id: [
        LIMINE_COMMON_MAGIC_0,
        LIMINE_COMMON_MAGIC_1,
        0x9d58_27dc_d881_dd75,
        0xa314_8604_f6fa_b11b,
    ],
    revision: 0,
    response: core::ptr::null(),
});

#[unsafe(link_section = ".limine_requests")]
static RSDP_REQ: LimineReq<RsdpRequest> = LimineReq::new(RsdpRequest {
    id: [
        LIMINE_COMMON_MAGIC_0,
        LIMINE_COMMON_MAGIC_1,
        0xc5e7_7b6b_397e_7b43,
        0x2763_7845_accd_cf3c,
    ],
    revision: 0,
    response: core::ptr::null(),
});

#[unsafe(link_section = ".limine_requests")]
static MODULE_REQ: LimineReq<ModuleRequest> = LimineReq::new(ModuleRequest {
    id: [
        LIMINE_COMMON_MAGIC_0,
        LIMINE_COMMON_MAGIC_1,
        0x3e7e_2797_02be_32af,
        0xca1c_4f3b_d128_0cee,
    ],
    revision: 0,
    response: core::ptr::null(),
});

#[unsafe(link_section = ".limine_requests")]
static EXEC_ADDR_REQ: LimineReq<ExecutableAddressRequest> = LimineReq::new(ExecutableAddressRequest {
    id: [
        LIMINE_COMMON_MAGIC_0,
        LIMINE_COMMON_MAGIC_1,
        0x71ba_7686_3cc5_5f63,
        0xb264_4a48_c516_a487,
    ],
    revision: 0,
    response: core::ptr::null(),
});

#[unsafe(link_section = ".limine_requests_end")]
#[unsafe(no_mangle)]
static LIMINE_END_MARKER: [u64; 2] = [0xadc0_e053_1bb1_0d03, 0x9572_709f_3176_4c62];

/// Dedicated 64 KiB higher-half boot stack for Limine entry.
pub const LIMINE_BOOT_STACK_SIZE: usize = 64 * 1024;

#[repr(C, align(4096))]
pub struct LimineBootStack(UnsafeCell<[u8; LIMINE_BOOT_STACK_SIZE]>);

// SAFETY: used exclusively by the BSP on entry from Limine.
unsafe impl Sync for LimineBootStack {}

#[unsafe(no_mangle)]
pub static LIMINE_BOOT_STACK: LimineBootStack =
    LimineBootStack(UnsafeCell::new([0; LIMINE_BOOT_STACK_SIZE]));

unsafe extern "C" {
    fn kmain_limine() -> !;
}

global_asm!(
    r#"
.section .text, "ax", @progbits
.code64
.global limine_entry
limine_entry:
    cli
    cld
    movabsq ${stack}, %rsp
    addq ${stack_size}, %rsp
    andq $-16, %rsp
    xorl %ebp, %ebp
    movabsq ${kmain}, %rax
    callq *%rax
.Llimine_hang:
    cli
    hlt
    jmp .Llimine_hang
"#,
    stack = sym LIMINE_BOOT_STACK,
    stack_size = const LIMINE_BOOT_STACK_SIZE,
    kmain = sym kmain_limine,
    options(att_syntax),
);

/// Collected boot information provided by Limine.
pub struct LimineBootData {
    pub boot_info: BootInfo,
    pub hhdm_offset: u64,
    pub fb: Option<FbInfo>,
    pub kernel_phys_base: u64,
    pub initrd_virt: Option<&'static [u8]>,
    pub initrd_phys_range: Option<(u64, u64)>,
    pub acpi_ranges: [(u64, u64); MAX_ACPI_RANGES],
    pub acpi_range_count: usize,
}

/// Validates and collects Limine base-revision-3 boot responses.
pub fn collect() -> Result<LimineBootData, &'static str> {
    // SAFETY: volatile read prevents LLVM from folding the bootloader-patched revision word.
    let base_rev = unsafe { read_volatile(&raw const LIMINE_BASE_REVISION[2]) };
    if base_rev != 0 {
        return Err("limine: unsupported base revision (expected 0 after loader patch)");
    }

    // SAFETY: volatile read of bootloader-patched HHDM response pointer.
    let hhdm_resp = unsafe { read_volatile(&raw const (*HHDM_REQ.0.get()).response) };
    if hhdm_resp.is_null() {
        return Err("limine: missing HHDM response");
    }
    // SAFETY: `hhdm_resp` is non-null and populated by Limine in valid memory.
    let hhdm_offset = unsafe { read_volatile(&raw const (*hhdm_resp).offset) };

    // SAFETY: volatile read of bootloader-patched memmap response pointer.
    let mm_resp = unsafe { read_volatile(&raw const (*MEMMAP_REQ.0.get()).response) };
    if mm_resp.is_null() {
        return Err("limine: missing memmap response");
    }
    // SAFETY: `mm_resp` is non-null and populated by Limine.
    let (entry_count, entries_ptr) = unsafe {
        (
            read_volatile(&raw const (*mm_resp).entry_count),
            read_volatile(&raw const (*mm_resp).entries),
        )
    };
    if entry_count == 0 || entries_ptr.is_null() {
        return Err("limine: empty memmap");
    }

    let mut ram_regions = [RamRegion::default(); MAX_RAM_REGIONS];
    let mut ram_region_count = 0usize;
    let mut total_ram_bytes = 0u64;
    let mut acpi_ranges = [(0u64, 0u64); MAX_ACPI_RANGES];
    let mut acpi_range_count = 0usize;

    let scan = (entry_count as usize).min(256);
    for i in 0..scan {
        // SAFETY: `i < entry_count` inside Limine-provided memmap pointer array.
        let ep = unsafe { read_volatile(entries_ptr.add(i)) };
        if ep.is_null() {
            continue;
        }
        // SAFETY: `ep` is a valid `MemmapEntry` pointer populated by Limine.
        let (base, length, entry_type) = unsafe {
            (
                read_volatile(&raw const (*ep).base),
                read_volatile(&raw const (*ep).length),
                read_volatile(&raw const (*ep).entry_type),
            )
        };
        if entry_type == LIMINE_MEMMAP_USABLE && length > 0 {
            total_ram_bytes = total_ram_bytes.saturating_add(length);
            if ram_region_count < MAX_RAM_REGIONS {
                ram_regions[ram_region_count] = RamRegion { start: base, len: length };
                ram_region_count += 1;
            }
        } else if (entry_type == LIMINE_MEMMAP_ACPI_RECLAIMABLE
            || entry_type == LIMINE_MEMMAP_ACPI_NVS)
            && length > 0
            && acpi_range_count < MAX_ACPI_RANGES
        {
            acpi_ranges[acpi_range_count] = (base, length);
            acpi_range_count += 1;
        }
    }
    if ram_region_count == 0 {
        return Err("limine: no usable RAM regions");
    }

    // RSDP address may be HHDM-virtual or physical depending on Limine version/revision.
    // SAFETY: volatile read of bootloader-patched RSDP response pointer.
    let rsdp_resp = unsafe { read_volatile(&raw const (*RSDP_REQ.0.get()).response) };
    let rsdp_paddr = if rsdp_resp.is_null() {
        0
    } else {
        // SAFETY: `rsdp_resp` is non-null.
        let addr = unsafe { read_volatile(&raw const (*rsdp_resp).address) };
        if addr >= hhdm_offset {
            addr - hhdm_offset
        } else {
            addr
        }
    };

    // Framebuffer (optional — headless QEMU may omit or provide none).
    // SAFETY: volatile read of bootloader-patched framebuffer response pointer.
    let fb_resp = unsafe { read_volatile(&raw const (*FB_REQ.0.get()).response) };
    let fb = if fb_resp.is_null() {
        None
    } else {
        // SAFETY: `fb_resp` is non-null.
        let (count, list) = unsafe {
            (
                read_volatile(&raw const (*fb_resp).framebuffer_count),
                read_volatile(&raw const (*fb_resp).framebuffers),
            )
        };
        if count > 0 && !list.is_null() {
            // SAFETY: `count > 0` guarantees entry 0 exists.
            let fp = unsafe { read_volatile(list) };
            if !fp.is_null() {
                // SAFETY: `fp` points to a valid `LimineFramebuffer`.
                unsafe {
                    Some(FbInfo {
                        base_virt: read_volatile(&raw const (*fp).address) as u64,
                        width: read_volatile(&raw const (*fp).width) as u32,
                        height: read_volatile(&raw const (*fp).height) as u32,
                        pitch_bytes: read_volatile(&raw const (*fp).pitch) as u32,
                        bpp: read_volatile(&raw const (*fp).bpp),
                        red_shift: read_volatile(&raw const (*fp).red_mask_shift),
                        green_shift: read_volatile(&raw const (*fp).green_mask_shift),
                        blue_shift: read_volatile(&raw const (*fp).blue_mask_shift),
                    })
                }
            } else {
                None
            }
        } else {
            None
        }
    };

    // Executable physical load base (for reserving the kernel image).
    // SAFETY: volatile read of bootloader-patched executable address response pointer.
    let exec_resp = unsafe { read_volatile(&raw const (*EXEC_ADDR_REQ.0.get()).response) };
    let kernel_phys_base = if exec_resp.is_null() {
        0x0040_0000
    } else {
        // SAFETY: `exec_resp` is non-null.
        unsafe { read_volatile(&raw const (*exec_resp).physical_base) }
    };

    // Optional initrd module 0 (`VIBEIMG1`).
    // SAFETY: volatile read of bootloader-patched module response pointer.
    let mod_resp = unsafe { read_volatile(&raw const (*MODULE_REQ.0.get()).response) };
    let (initrd_virt, initrd_phys_range) = if mod_resp.is_null() {
        (None, None)
    } else {
        // SAFETY: `mod_resp` is non-null.
        let (count, list) = unsafe {
            (
                read_volatile(&raw const (*mod_resp).module_count),
                read_volatile(&raw const (*mod_resp).modules),
            )
        };
        if count > 0 && !list.is_null() {
            // SAFETY: `count > 0` guarantees module 0 exists.
            let mp = unsafe { read_volatile(list) };
            if !mp.is_null() {
                // SAFETY: `mp` points to a valid `LimineFile` mapped via HHDM.
                let (addr, size) = unsafe {
                    (
                        read_volatile(&raw const (*mp).address),
                        read_volatile(&raw const (*mp).size),
                    )
                };
                if !addr.is_null() && size > 0 {
                    let virt = addr as u64;
                    let phys_range = if virt >= hhdm_offset {
                        Some((virt - hhdm_offset, size))
                    } else {
                        Some((virt, size))
                    };
                    // SAFETY: Limine maps module bytes at `addr..addr+size` for kernel lifetime.
                    let slice = unsafe { core::slice::from_raw_parts(addr, size as usize) };
                    (Some(slice), phys_range)
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        } else {
            (None, None)
        }
    };

    let boot_info = BootInfo {
        ram_regions,
        ram_region_count,
        total_ram_bytes,
        rsdp_paddr,
        version: 3,
        nr_modules: u32::from(initrd_virt.is_some()),
        cmdline_paddr: 0,
        modlist_paddr: 0,
    };

    Ok(LimineBootData {
        boot_info,
        hhdm_offset,
        fb,
        kernel_phys_base,
        initrd_virt,
        initrd_phys_range,
        acpi_ranges,
        acpi_range_count,
    })
}
