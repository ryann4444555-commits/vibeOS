//! Minimal ACPI RSDP / RSDT / XSDT / MADT (`APIC`) parser for x86_64 platform discovery.
//!
//! Zero-allocation parser that reads ACPI tables through the kernel direct map
//! ([`mmu::phys_to_virt`]). Discovers LAPIC base, processor APIC IDs, IOAPICs, and Interrupt
//! Source Overrides (ISOs).

use core::mem::size_of;
use core::ptr::read_unaligned;

use super::mmu;

/// Maximum number of logical CPU APIC IDs recorded from the MADT.
pub const MAX_CPUS: usize = 16;
/// Maximum number of IOAPIC descriptors recorded from the MADT.
pub const MAX_IOAPICS: usize = 4;
/// Maximum number of Interrupt Source Overrides recorded from the MADT.
pub const MAX_ISOS: usize = 16;
/// Maximum number of PCIe ECAM allocation entries recorded from the ACPI `MCFG` table.
pub const MAX_MCFG: usize = 8;

const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
const RSDP_V1_LEN: usize = 20;
const RSDP_V2_LEN: usize = 36;
const EBDA_PTR_PHYS: u64 = 0x040E;
const EBDA_SCAN_LEN: usize = 1024;
const BIOS_ROM_START: u64 = 0x000E_0000;
const BIOS_ROM_END: u64 = 0x0010_0000;
const MAX_TABLE_LEN: usize = 1024 * 1024; // 1 MiB sanity cap.
const MAX_ACPI_PHYS: u64 = 4 * 1024 * 1024 * 1024; // Stay within typical direct map cap (4 GiB).

const MADT_FLAG_PCAT_COMPAT: u32 = 1 << 0;
const MADT_ENTRY_LAPIC: u8 = 0;
const MADT_ENTRY_IOAPIC: u8 = 1;
const MADT_ENTRY_ISO: u8 = 2;
const MADT_ENTRY_LAPIC_OVERRIDE: u8 = 5;

const LAPIC_FLAG_ENABLED: u32 = 1 << 0;
const LAPIC_FLAG_ONLINE_CAPABLE: u32 = 1 << 1;

/// Parsed IOAPIC entry from the MADT (type 1).
#[derive(Clone, Copy, Debug, Default)]
pub struct IoApicInfo {
    pub id: u8,
    pub address: u64,
    pub gsi_base: u32,
}

/// Parsed Interrupt Source Override entry from the MADT (type 2).
#[derive(Clone, Copy, Debug, Default)]
pub struct IsoInfo {
    pub bus_source: u8,
    pub irq_source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// Parsed PCIe Enhanced Configuration Access Mechanism (ECAM) entry from ACPI `MCFG`.
#[derive(Clone, Copy, Debug, Default)]
pub struct McfgEntry {
    pub base: u64,
    pub segment: u16,
    pub bus_start: u8,
    pub bus_end: u8,
}

/// Summary of the ACPI `MCFG` table.
#[derive(Clone, Copy, Debug)]
pub struct McfgInfo {
    pub entries: [McfgEntry; MAX_MCFG],
    pub count: usize,
}

impl McfgInfo {
    const fn empty() -> Self {
        Self {
            entries: [McfgEntry {
                base: 0,
                segment: 0,
                bus_start: 0,
                bus_end: 0,
            }; MAX_MCFG],
            count: 0,
        }
    }
}

/// Summary of the ACPI MADT (`APIC`) table.
#[derive(Clone, Copy, Debug)]
pub struct MadtInfo {
    pub lapic_base: u64,
    pub apic_ids: [u8; MAX_CPUS],
    pub cpu_count: usize,
    pub ioapic_base: u64,
    pub ioapic_id: u8,
    pub ioapic_gsi_base: u32,
    pub has_ioapic: bool,
    pub has_pic_8259: bool,
    pub ioapics: [IoApicInfo; MAX_IOAPICS],
    pub ioapic_count: usize,
    pub isos: [IsoInfo; MAX_ISOS],
    pub iso_count: usize,
}

impl MadtInfo {
    const fn empty() -> Self {
        Self {
            lapic_base: 0,
            apic_ids: [0; MAX_CPUS],
            cpu_count: 0,
            ioapic_base: 0,
            ioapic_id: 0,
            ioapic_gsi_base: 0,
            has_ioapic: false,
            has_pic_8259: false,
            ioapics: [IoApicInfo {
                id: 0,
                address: 0,
                gsi_base: 0,
            }; MAX_IOAPICS],
            ioapic_count: 0,
            isos: [IsoInfo {
                bus_source: 0,
                irq_source: 0,
                gsi: 0,
                flags: 0,
            }; MAX_ISOS],
            iso_count: 0,
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Rsdp {
    signature: [u8; 8],
    checksum: u8,
    oem_id: [u8; 6],
    revision: u8,
    rsdt_address: u32,
    // ACPI 2.0+ extension fields (valid only when `revision >= 2`).
    length: u32,
    xsdt_address: u64,
    extended_checksum: u8,
    reserved: [u8; 3],
}

const _: () = assert!(size_of::<Rsdp>() == RSDP_V2_LEN);

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct SdtHeader {
    signature: [u8; 4],
    length: u32,
    revision: u8,
    checksum: u8,
    oem_id: [u8; 6],
    oem_table_id: [u8; 8],
    oem_revision: u32,
    creator_id: u32,
    creator_revision: u32,
}

const _: () = assert!(size_of::<SdtHeader>() == 36);

#[inline]
fn checksum_ok(bytes: &[u8]) -> bool {
    let mut sum: u8 = 0;
    for &b in bytes {
        sum = sum.wrapping_add(b);
    }
    sum == 0
}

#[inline]
fn is_readable_phys(phys: u64, len: usize) -> bool {
    if phys == 0 || len == 0 {
        return false;
    }
    match phys.checked_add(len as u64) {
        Some(end) => end <= MAX_ACPI_PHYS,
        None => false,
    }
}

fn validate_rsdp_at(phys: u64) -> Option<Rsdp> {
    if !is_readable_phys(phys, RSDP_V1_LEN) {
        return None;
    }
    mmu::ensure_hhdm_mapped(phys, RSDP_V1_LEN as u64).ok()?;
    let ptr = mmu::phys_to_virt(phys) as *const u8;
    // SAFETY: `phys` is non-zero, low physical memory, and checked to fit within `MAX_ACPI_PHYS`
    // in the direct map. We read only the 20-byte v1 prefix before checking `revision`.
    let v1_bytes = unsafe { core::slice::from_raw_parts(ptr, RSDP_V1_LEN) };
    if &v1_bytes[0..8] != RSDP_SIGNATURE || !checksum_ok(v1_bytes) {
        return None;
    }

    let revision = v1_bytes[15];
    if revision >= 2 {
        if !is_readable_phys(phys, RSDP_V2_LEN) {
            return None;
        }
        mmu::ensure_hhdm_mapped(phys, RSDP_V2_LEN as u64).ok()?;
        // SAFETY: `phys..phys + 36` is bounds-checked above and mapped via the direct map.
        let v2_bytes = unsafe { core::slice::from_raw_parts(ptr, RSDP_V2_LEN) };
        if !checksum_ok(v2_bytes) {
            return None;
        }
        // SAFETY: `Rsdp` is `#[repr(C, packed)]` and `v2_bytes` covers all 36 bytes.
        let rsdp = unsafe { read_unaligned(ptr.cast::<Rsdp>()) };
        let declared_len = rsdp.length as usize;
        if declared_len < RSDP_V2_LEN {
            return None;
        }
        Some(rsdp)
    } else {
        // Construct an `Rsdp` without reading beyond the validated 20-byte v1 structure.
        let mut rsdp = Rsdp {
            signature: *RSDP_SIGNATURE,
            checksum: v1_bytes[8],
            oem_id: [0; 6],
            revision,
            rsdt_address: 0,
            length: RSDP_V1_LEN as u32,
            xsdt_address: 0,
            extended_checksum: 0,
            reserved: [0; 3],
        };
        rsdp.oem_id.copy_from_slice(&v1_bytes[9..15]);
        // SAFETY: `v1_bytes[16..20]` is in bounds for a 4-byte `u32` read.
        rsdp.rsdt_address = unsafe { read_unaligned(ptr.add(16).cast::<u32>()) };
        Some(rsdp)
    }
}

fn find_rsdp_scan() -> Option<Rsdp> {
    // 1. Scan first 1 KiB of EBDA (segment pointer lives at physical 0x040E).
    let ebda_ptr = mmu::phys_to_virt(EBDA_PTR_PHYS) as *const u16;
    // SAFETY: physical address 0x040E is in the mapped low BIOS Data Area.
    let ebda_seg = unsafe { read_unaligned(ebda_ptr) } as u64;
    let ebda_base = ebda_seg << 4;
    if ebda_base != 0 && ebda_base + (EBDA_SCAN_LEN as u64) <= 0x000A_0000 {
        let start = ebda_base & !0xFu64;
        let end = ebda_base + (EBDA_SCAN_LEN as u64);
        let mut phys = start;
        while phys + (RSDP_V1_LEN as u64) <= end {
            if let Some(rsdp) = validate_rsdp_at(phys) {
                return Some(rsdp);
            }
            phys += 16;
        }
    }

    // 2. Scan main BIOS ROM area 0x000E_0000..0x0010_0000 on 16-byte boundaries.
    let mut phys = BIOS_ROM_START;
    while phys + (RSDP_V1_LEN as u64) <= BIOS_ROM_END {
        if let Some(rsdp) = validate_rsdp_at(phys) {
            return Some(rsdp);
        }
        phys += 16;
    }

    None
}

fn read_validated_table(phys: u64) -> Result<(SdtHeader, *const u8), &'static str> {
    let hdr_len = size_of::<SdtHeader>();
    if !is_readable_phys(phys, hdr_len) {
        return Err("acpi: SDT header address out of range");
    }
    mmu::ensure_hhdm_mapped(phys, hdr_len as u64)?;
    let ptr = mmu::phys_to_virt(phys) as *const u8;
    // SAFETY: `phys..phys + 36` is validated within `MAX_ACPI_PHYS` and mapped in the direct map.
    let hdr = unsafe { read_unaligned(ptr.cast::<SdtHeader>()) };
    let total_len = hdr.length as usize;
    if total_len < hdr_len || total_len > MAX_TABLE_LEN {
        return Err("acpi: invalid SDT table length");
    }
    if !is_readable_phys(phys, total_len) {
        return Err("acpi: SDT table extends beyond direct map limit");
    }
    mmu::ensure_hhdm_mapped(phys, total_len as u64)?;
    // SAFETY: `phys..phys + total_len` is validated within `MAX_ACPI_PHYS` and `MAX_TABLE_LEN`.
    let bytes = unsafe { core::slice::from_raw_parts(ptr, total_len) };
    if !checksum_ok(bytes) {
        return Err("acpi: SDT checksum mismatch");
    }
    Ok((hdr, ptr))
}

fn find_table_in_sdt(
    sdt_phys: u64,
    expected_sig: &[u8; 4],
    entry_size: usize,
    target_sig: &[u8; 4],
) -> Result<Option<u64>, &'static str> {
    let (hdr, ptr) = read_validated_table(sdt_phys)?;
    if &hdr.signature != expected_sig {
        return Err("acpi: unexpected root SDT signature");
    }
    let hdr_len = size_of::<SdtHeader>();
    let payload_len = (hdr.length as usize) - hdr_len;
    let count = payload_len / entry_size;
    for i in 0..count {
        let entry_offset = hdr_len + i * entry_size;
        let table_phys = if entry_size == 8 {
            // SAFETY: `entry_offset + 8 <= hdr.length` and table memory is validated mapped.
            unsafe { read_unaligned(ptr.add(entry_offset).cast::<u64>()) }
        } else {
            // SAFETY: `entry_offset + 4 <= hdr.length` and table memory is validated mapped.
            unsafe { read_unaligned(ptr.add(entry_offset).cast::<u32>()) as u64 }
        };
        if !is_readable_phys(table_phys, hdr_len) {
            continue;
        }
        if mmu::ensure_hhdm_mapped(table_phys, 4).is_err() {
            continue;
        }
        let t_ptr = mmu::phys_to_virt(table_phys) as *const u8;
        // SAFETY: `table_phys..table_phys + 4` is within `MAX_ACPI_PHYS` and mapped in direct map.
        let sig = unsafe { core::slice::from_raw_parts(t_ptr, 4) };
        if sig == target_sig {
            return Ok(Some(table_phys));
        }
    }
    Ok(None)
}

fn find_table_by_sig(rsdp: &Rsdp, target_sig: &[u8; 4]) -> Result<Option<u64>, &'static str> {
    if rsdp.revision >= 2 && rsdp.xsdt_address != 0 {
        match find_table_in_sdt(rsdp.xsdt_address, b"XSDT", 8, target_sig) {
            Ok(Some(p)) => return Ok(Some(p)),
            Ok(None) => {}
            Err(e) if rsdp.rsdt_address == 0 => return Err(e),
            Err(_) => {}
        }
    }
    if rsdp.rsdt_address != 0 {
        return find_table_in_sdt(rsdp.rsdt_address as u64, b"RSDT", 4, target_sig);
    }
    Ok(None)
}

fn parse_mcfg(mcfg_phys: u64) -> Option<McfgInfo> {
    let (hdr, ptr) = read_validated_table(mcfg_phys).ok()?;
    if &hdr.signature != b"MCFG" {
        return None;
    }
    let total_len = hdr.length as usize;
    let mcfg_hdr_len = size_of::<SdtHeader>() + 8; // 36-byte SDT header + 8 reserved bytes
    if total_len < mcfg_hdr_len {
        return None;
    }

    let mut info = McfgInfo::empty();
    let mut offset = mcfg_hdr_len;
    while total_len - offset >= 16 && info.count < MAX_MCFG {
        // SAFETY: `offset + 16 <= total_len` and full table passed checksum/bounds validation.
        let base = unsafe { read_unaligned(ptr.add(offset).cast::<u64>()) };
        // SAFETY: `offset + 8..offset + 10` is within the validated 16-byte MCFG entry.
        let segment = unsafe { read_unaligned(ptr.add(offset + 8).cast::<u16>()) };
        // SAFETY: `offset + 10` is within the validated 16-byte MCFG entry.
        let bus_start = unsafe { ptr.add(offset + 10).read() };
        // SAFETY: `offset + 11` is within the validated 16-byte MCFG entry.
        let bus_end = unsafe { ptr.add(offset + 11).read() };
        if base != 0 && bus_start <= bus_end {
            info.entries[info.count] = McfgEntry {
                base,
                segment,
                bus_start,
                bus_end,
            };
            info.count += 1;
        }
        offset += 16;
    }

    if info.count > 0 { Some(info) } else { None }
}

/// Finds and parses the ACPI `MCFG` table starting from `rsdp_phys` (or EBDA/BIOS scan if `0`).
pub fn find_mcfg(rsdp_phys: u64) -> Option<McfgInfo> {
    let rsdp = if rsdp_phys != 0 {
        validate_rsdp_at(rsdp_phys)?
    } else {
        find_rsdp_scan()?
    };
    let mcfg_phys = find_table_by_sig(&rsdp, b"MCFG").ok()??;
    parse_mcfg(mcfg_phys)
}

fn parse_madt(madt_phys: u64) -> Result<MadtInfo, &'static str> {
    let (hdr, ptr) = read_validated_table(madt_phys)?;
    if &hdr.signature != b"APIC" {
        return Err("acpi: MADT signature mismatch");
    }
    let total_len = hdr.length as usize;
    let madt_hdr_len = size_of::<SdtHeader>() + 8;
    if total_len < madt_hdr_len {
        return Err("acpi: MADT table truncated");
    }

    let mut info = MadtInfo::empty();
    // SAFETY: `total_len >= 44` verified above and full table validated in `read_validated_table`.
    let lapic_addr32 = unsafe { read_unaligned(ptr.add(36).cast::<u32>()) };
    // SAFETY: offset 40..44 is within the validated 44-byte MADT header.
    let madt_flags = unsafe { read_unaligned(ptr.add(40).cast::<u32>()) };
    info.lapic_base = lapic_addr32 as u64;
    info.has_pic_8259 = (madt_flags & MADT_FLAG_PCAT_COMPAT) != 0;

    let mut offset = madt_hdr_len;
    while offset < total_len {
        if total_len - offset < 2 {
            return Err("acpi: truncated MADT entry header");
        }
        // SAFETY: `offset + 2 <= total_len` within validated MADT table.
        let entry_type = unsafe { ptr.add(offset).read() };
        // SAFETY: `offset + 2 <= total_len` within validated MADT table.
        let entry_len = unsafe { ptr.add(offset + 1).read() } as usize;
        if entry_len < 2 || entry_len > total_len - offset {
            return Err("acpi: invalid MADT entry length");
        }

        match entry_type {
            MADT_ENTRY_LAPIC if entry_len >= 8 => {
                // SAFETY: `entry_len >= 8` and `offset + entry_len <= total_len`.
                let apic_id = unsafe { ptr.add(offset + 3).read() };
                // SAFETY: `offset + 4..offset + 8` is within validated MADT entry.
                let flags = unsafe { read_unaligned(ptr.add(offset + 4).cast::<u32>()) };
                if (flags & (LAPIC_FLAG_ENABLED | LAPIC_FLAG_ONLINE_CAPABLE)) != 0
                    && info.cpu_count < MAX_CPUS
                    && !info.apic_ids[..info.cpu_count].contains(&apic_id)
                {
                    info.apic_ids[info.cpu_count] = apic_id;
                    info.cpu_count += 1;
                }
            }
            MADT_ENTRY_IOAPIC if entry_len >= 12 => {
                // SAFETY: `entry_len >= 12` and `offset + entry_len <= total_len`.
                let ioapic_id = unsafe { ptr.add(offset + 2).read() };
                // SAFETY: `offset + 4..offset + 8` is within validated MADT entry.
                let address = unsafe { read_unaligned(ptr.add(offset + 4).cast::<u32>()) } as u64;
                // SAFETY: `offset + 8..offset + 12` is within validated MADT entry.
                let gsi_base = unsafe { read_unaligned(ptr.add(offset + 8).cast::<u32>()) };
                if !info.has_ioapic {
                    info.has_ioapic = true;
                    info.ioapic_id = ioapic_id;
                    info.ioapic_base = address;
                    info.ioapic_gsi_base = gsi_base;
                }
                if info.ioapic_count < MAX_IOAPICS {
                    info.ioapics[info.ioapic_count] = IoApicInfo {
                        id: ioapic_id,
                        address,
                        gsi_base,
                    };
                    info.ioapic_count += 1;
                }
            }
            MADT_ENTRY_ISO if entry_len >= 10 => {
                // SAFETY: `entry_len >= 10` and `offset + entry_len <= total_len`.
                let bus_source = unsafe { ptr.add(offset + 2).read() };
                // SAFETY: `offset + 3` is within validated MADT entry.
                let irq_source = unsafe { ptr.add(offset + 3).read() };
                // SAFETY: `offset + 4..offset + 8` is within validated MADT entry.
                let gsi = unsafe { read_unaligned(ptr.add(offset + 4).cast::<u32>()) };
                // SAFETY: `offset + 8..offset + 10` is within validated MADT entry.
                let flags = unsafe { read_unaligned(ptr.add(offset + 8).cast::<u16>()) };
                if info.iso_count < MAX_ISOS {
                    info.isos[info.iso_count] = IsoInfo {
                        bus_source,
                        irq_source,
                        gsi,
                        flags,
                    };
                    info.iso_count += 1;
                }
            }
            MADT_ENTRY_LAPIC_OVERRIDE if entry_len >= 12 => {
                // SAFETY: `entry_len >= 12` and `offset + 4..offset + 12` is within entry.
                let override_addr = unsafe { read_unaligned(ptr.add(offset + 4).cast::<u64>()) };
                info.lapic_base = override_addr;
            }
            _ => {}
        }

        offset += entry_len;
    }

    if info.lapic_base == 0 {
        return Err("acpi: MADT did not report a LAPIC base address");
    }
    if info.cpu_count == 0 {
        return Err("acpi: MADT did not report any usable CPUs");
    }
    Ok(info)
}

/// Parses ACPI tables starting from `rsdp_paddr` (or scanning EBDA + BIOS ROM if `0`) and
/// returns the discovered [`MadtInfo`].
pub fn parse(rsdp_paddr: u64) -> Result<MadtInfo, &'static str> {
    let rsdp = if rsdp_paddr != 0 {
        validate_rsdp_at(rsdp_paddr)
            .ok_or("acpi: invalid RSDP at PVH-provided physical address")?
    } else {
        find_rsdp_scan().ok_or("acpi: RSDP not found in EBDA or BIOS ROM")?
    };

    let madt_phys = find_table_by_sig(&rsdp, b"APIC")?
        .ok_or("acpi: MADT (APIC) table not found in RSDT/XSDT")?;

    parse_madt(madt_phys)
}
