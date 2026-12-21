//! x86_64 PCI configuration-space discovery and modern VirtIO-PCI probe.
//!
//! Uses ACPI `MCFG` ECAM (mapped uncacheable per active bus via `mmu::map_mmio_uc`) when
//! available, with automatic fallback to legacy Type-1 configuration ports `0xCF8`/`0xCFC`.
//! Discovers VirtIO-PCI devices (`vendor == 0x1AF4`), walks capability `0x09` for
//! `COMMON_CFG`/`NOTIFY_CFG`/`ISR_CFG`/`DEVICE_CFG`, safely probes `COMMON_CFG` (reset ->
//! `ACKNOWLEDGE | DRIVER` -> read `num_queues` & features -> reset), and leaves each device
//! reset cleanly.

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::{acpi, cpu, mmu, uart16550};

const PCI_CONFIG_ADDR: u16 = 0xCF8;
const PCI_CONFIG_DATA: u16 = 0xCFC;

const PCI_CMD_OFFSET: u16 = 0x04;
const PCI_STATUS_OFFSET: u16 = 0x06;
const PCI_CMD_MEM: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_STATUS_CAP_LIST: u16 = 1 << 4;

const PCI_CAP_PTR_OFFSET: u16 = 0x34;
const PCI_CAP_ID_VENDOR: u8 = 0x09;
const MAX_CAP_WALK: usize = 48;

const VIRTIO_VENDOR_ID: u16 = 0x1AF4;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

const VIRTIO_STATUS_ACK: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_RESET_SPINS: usize = 2000;

const ECAM_BUS_BYTES: usize = 32 * 8 * 4096; // 1 MiB per bus.
const MAX_BUSES: usize = 256;

static LEGACY_LOCK: AtomicBool = AtomicBool::new(false);
static ECAM_BUS_VIRT: [AtomicU64; MAX_BUSES] = [const { AtomicU64::new(0) }; MAX_BUSES];

/// Summary returned by [`probe_and_log`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PciSummary {
    pub total_devs: usize,
    pub virtio_devs: usize,
    pub virtio_rng: usize,
    pub virtio_gpu: usize,
    pub ecam: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct VirtioCaps {
    has_common: bool,
    common_bar: u8,
    common_off: u32,
    common_len: u32,
    has_notify: bool,
    has_isr: bool,
    has_device: bool,
}

struct LegacyLockGuard {
    flags: u64,
}

impl LegacyLockGuard {
    fn lock() -> Self {
        let flags = cpu::irq_save();
        while LEGACY_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            cpu::pause();
        }
        Self { flags }
    }
}

impl Drop for LegacyLockGuard {
    fn drop(&mut self) {
        LEGACY_LOCK.store(false, Ordering::Release);
        cpu::irq_restore(self.flags);
    }
}

#[inline(always)]
unsafe fn inl(port: u16) -> u32 {
    let val: u32;
    // SAFETY: caller ensures port access is valid in ring 0.
    unsafe {
        asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") val,
            options(nomem, nostack, preserves_flags),
        );
    }
    val
}

#[inline(always)]
unsafe fn outl(port: u16, val: u32) {
    // SAFETY: caller ensures port access is valid in ring 0.
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") val,
            options(nomem, nostack, preserves_flags),
        );
    }
}

struct PciConfig {
    mcfg: Option<acpi::McfgInfo>,
    use_ecam: bool,
}

impl PciConfig {
    fn new(rsdp_phys: u64) -> Self {
        let mcfg = acpi::find_mcfg(rsdp_phys);
        let mut cfg = Self {
            mcfg,
            use_ecam: false,
        };
        if mcfg.is_some() {
            // Confirm bus 0 ECAM maps cleanly and host bridge 00:00.0 responds.
            if cfg.map_ecam_bus(0).is_some() {
                cfg.use_ecam = true;
                if cfg.read_u16(0, 0, 0, 0x00) == 0xFFFF {
                    cfg.use_ecam = false;
                }
            }
        }
        cfg
    }

    fn find_mcfg_for_bus(&self, bus: u8) -> Option<acpi::McfgEntry> {
        let mcfg = self.mcfg?;
        for i in 0..mcfg.count {
            let e = mcfg.entries[i];
            if e.segment == 0 && bus >= e.bus_start && bus <= e.bus_end {
                return Some(e);
            }
        }
        None
    }

    fn map_ecam_bus(&self, bus: u8) -> Option<u64> {
        let cached = ECAM_BUS_VIRT[bus as usize].load(Ordering::Acquire);
        if cached != 0 {
            return Some(cached);
        }
        let entry = self.find_mcfg_for_bus(bus)?;
        let phys = entry
            .base
            .checked_add(((bus - entry.bus_start) as u64) << 20)?;
        let virt = mmu::map_mmio_uc(phys, ECAM_BUS_BYTES).ok()?;
        ECAM_BUS_VIRT[bus as usize].store(virt, Ordering::Release);
        Some(virt)
    }

    fn ecam_ptr(&self, bus: u8, dev: u8, func: u8, offset: u16) -> Option<*mut u8> {
        if !self.use_ecam || offset >= 4096 {
            return None;
        }
        let base = self.map_ecam_bus(bus)?;
        let off = ((dev as usize) << 15) | ((func as usize) << 12) | (offset as usize);
        Some((base as *mut u8).wrapping_add(off))
    }

    fn legacy_addr(bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
        (1u32 << 31)
            | ((bus as u32) << 16)
            | ((dev as u32) << 11)
            | ((func as u32) << 8)
            | ((offset as u32) & 0xFC)
    }

    fn read_u32(&self, bus: u8, dev: u8, func: u8, offset: u16) -> u32 {
        let aligned = offset & !3;
        if let Some(ptr) = self.ecam_ptr(bus, dev, func, aligned) {
            // SAFETY: `ptr` points into the uncacheable ECAM mapping for this BDF at aligned offset.
            return unsafe { read_volatile(ptr.cast::<u32>()) };
        }
        if aligned >= 256 {
            return 0xFFFF_FFFF;
        }
        let _guard = LegacyLockGuard::lock();
        // SAFETY: legacy PCI Type-1 configuration ports 0xCF8/0xCFC in ring 0 under `LEGACY_LOCK`.
        unsafe {
            outl(PCI_CONFIG_ADDR, Self::legacy_addr(bus, dev, func, aligned));
            inl(PCI_CONFIG_DATA)
        }
    }

    fn read_u16(&self, bus: u8, dev: u8, func: u8, offset: u16) -> u16 {
        let word = self.read_u32(bus, dev, func, offset & !3);
        ((word >> ((offset & 2) * 8)) & 0xFFFF) as u16
    }

    fn read_u8(&self, bus: u8, dev: u8, func: u8, offset: u16) -> u8 {
        let word = self.read_u32(bus, dev, func, offset & !3);
        ((word >> ((offset & 3) * 8)) & 0xFF) as u8
    }

    fn write_u16(&self, bus: u8, dev: u8, func: u8, offset: u16, value: u16) {
        if let Some(ptr) = self.ecam_ptr(bus, dev, func, offset & !1) {
            // SAFETY: `ptr` points into the uncacheable ECAM mapping for this BDF.
            unsafe { write_volatile(ptr.cast::<u16>(), value) };
            return;
        }
        if offset >= 256 {
            return;
        }
        let _guard = LegacyLockGuard::lock();
        let data_port = PCI_CONFIG_DATA + (offset & 2);
        // SAFETY: legacy PCI Type-1 configuration ports under `LEGACY_LOCK`.
        unsafe {
            outl(PCI_CONFIG_ADDR, Self::legacy_addr(bus, dev, func, offset & !3));
            cpu::outw(data_port, value);
        }
    }

    fn read_bar_mmio(&self, bus: u8, dev: u8, func: u8, bar_idx: u8) -> Option<u64> {
        if bar_idx >= 6 {
            return None;
        }
        let off = 0x10 + (bar_idx as u16) * 4;
        let lo = self.read_u32(bus, dev, func, off);
        if lo == 0 || (lo & 1) != 0 {
            return None; // Unassigned or I/O-space BAR.
        }
        let bar_type = (lo >> 1) & 0x3;
        let addr_lo = (lo & !0xFu32) as u64;
        if bar_type == 0 {
            if addr_lo == 0 { None } else { Some(addr_lo) }
        } else if bar_type == 2 && bar_idx < 5 {
            let hi = self.read_u32(bus, dev, func, off + 4) as u64;
            let addr = (hi << 32) | addr_lo;
            if addr == 0 { None } else { Some(addr) }
        } else {
            None
        }
    }
}

fn virtio_device_type(cfg: &PciConfig, bus: u8, dev: u8, func: u8, device_id: u16) -> Option<u16> {
    if (0x1040..=0x107F).contains(&device_id) {
        Some(device_id - 0x1040)
    } else if (0x1000..=0x103F).contains(&device_id) {
        let subsys = cfg.read_u16(bus, dev, func, 0x2E);
        if subsys != 0 {
            Some(subsys)
        } else {
            match device_id {
                0x1000 => Some(1),  // net
                0x1001 => Some(2),  // blk
                0x1003 => Some(3),  // console
                0x1005 => Some(4),  // rng
                _ => None,
            }
        }
    } else {
        None
    }
}

fn virtio_type_name(vtype: u16) -> &'static str {
    match vtype {
        1 => "net",
        2 => "blk",
        3 => "console",
        4 => "rng",
        16 => "gpu",
        18 => "input",
        _ => "other",
    }
}

fn parse_virtio_caps(cfg: &PciConfig, bus: u8, dev: u8, func: u8) -> VirtioCaps {
    let mut out = VirtioCaps::default();
    let status = cfg.read_u16(bus, dev, func, PCI_STATUS_OFFSET);
    if (status & PCI_STATUS_CAP_LIST) == 0 {
        return out;
    }

    let mut ptr = cfg.read_u8(bus, dev, func, PCI_CAP_PTR_OFFSET) & 0xFC;
    for _ in 0..MAX_CAP_WALK {
        if ptr < 0x40 {
            break;
        }
        let cap_id = cfg.read_u8(bus, dev, func, ptr as u16);
        let cap_next = cfg.read_u8(bus, dev, func, (ptr + 1) as u16) & 0xFC;
        let cap_len = cfg.read_u8(bus, dev, func, (ptr + 2) as u16);
        if cap_id == PCI_CAP_ID_VENDOR && cap_len >= 16 {
            let cfg_type = cfg.read_u8(bus, dev, func, (ptr + 3) as u16);
            match cfg_type {
                VIRTIO_PCI_CAP_COMMON_CFG => {
                    out.has_common = true;
                    out.common_bar = cfg.read_u8(bus, dev, func, (ptr + 4) as u16);
                    out.common_off = cfg.read_u32(bus, dev, func, (ptr + 8) as u16);
                    out.common_len = cfg.read_u32(bus, dev, func, (ptr + 12) as u16);
                }
                VIRTIO_PCI_CAP_NOTIFY_CFG => out.has_notify = true,
                VIRTIO_PCI_CAP_ISR_CFG => out.has_isr = true,
                VIRTIO_PCI_CAP_DEVICE_CFG => out.has_device = true,
                _ => {}
            }
        }
        if cap_next == ptr {
            break;
        }
        ptr = cap_next;
    }
    out
}

fn probe_virtio_common(
    cfg: &PciConfig,
    bus: u8,
    dev: u8,
    func: u8,
    vtype: u16,
    caps: &VirtioCaps,
) {
    if !caps.has_common || caps.common_len < 0x16 {
        uart16550::write_fmt(format_args!(
            "x86_64: pci {bus:02x}:{dev:02x}.{func} virtio-{} (no modern COMMON_CFG)\n",
            virtio_type_name(vtype)
        ));
        return;
    }

    let Some(bar_addr) = cfg.read_bar_mmio(bus, dev, func, caps.common_bar) else {
        uart16550::write_fmt(format_args!(
            "x86_64: pci {bus:02x}:{dev:02x}.{func} virtio-{} bar{} unassigned\n",
            virtio_type_name(vtype),
            caps.common_bar
        ));
        return;
    };

    let Some(common_phys) = bar_addr.checked_add(caps.common_off as u64) else {
        return;
    };

    // Enable memory decoding + bus mastering before accessing the mapped BAR.
    let cmd = cfg.read_u16(bus, dev, func, PCI_CMD_OFFSET);
    cfg.write_u16(
        bus,
        dev,
        func,
        PCI_CMD_OFFSET,
        cmd | PCI_CMD_MEM | PCI_CMD_BUS_MASTER,
    );

    let Ok(common_virt) = mmu::map_mmio_uc(common_phys, 0x40) else {
        uart16550::write_fmt(format_args!(
            "x86_64: pci {bus:02x}:{dev:02x}.{func} virtio-{} map failed\n",
            virtio_type_name(vtype)
        ));
        return;
    };

    let base = common_virt as *mut u8;
    // SAFETY: `common_virt` maps the 64-byte modern `virtio_pci_common_cfg` region as UC MMIO.
    // Offsets per VirtIO 1.2 spec 4.1.4.3: 0x00 feat_sel, 0x04 feat, 0x12 num_queues, 0x14 status.
    let (num_queues, feat_lo, feat_hi) = unsafe {
        let status_ptr = base.add(0x14);
        write_volatile(status_ptr, 0);
        for _ in 0..VIRTIO_RESET_SPINS {
            if read_volatile(status_ptr) == 0 {
                break;
            }
            cpu::pause();
        }

        write_volatile(status_ptr, VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);
        write_volatile(base.add(0x00).cast::<u32>(), 0);
        let flo = read_volatile(base.add(0x04).cast::<u32>());
        write_volatile(base.add(0x00).cast::<u32>(), 1);
        let fhi = read_volatile(base.add(0x04).cast::<u32>());
        let nq = read_volatile(base.add(0x12).cast::<u16>());

        // Cleanly reset the device so later drivers start from a fresh state.
        write_volatile(status_ptr, 0);
        for _ in 0..VIRTIO_RESET_SPINS {
            if read_volatile(status_ptr) == 0 {
                break;
            }
            cpu::pause();
        }
        (nq, flo, fhi)
    };

    uart16550::write_fmt(format_args!(
        "x86_64: pci {bus:02x}:{dev:02x}.{func} virtio-{} queues={num_queues} feat={feat_hi:#x}_{feat_lo:08x} caps=[c:{} n:{} i:{} d:{}]\n",
        virtio_type_name(vtype),
        u8::from(caps.has_common),
        u8::from(caps.has_notify),
        u8::from(caps.has_isr),
        u8::from(caps.has_device),
    ));
}

/// Enumerates PCI buses (using ACPI `MCFG` ECAM when available, falling back to legacy ports
/// `0xCF8`/`0xCFC`), safely probes modern VirtIO-PCI devices, and logs discoveries to COM1.
pub fn probe_and_log(rsdp_phys: u64) -> Result<PciSummary, &'static str> {
    let cfg = PciConfig::new(rsdp_phys);
    let mut summary = PciSummary {
        total_devs: 0,
        virtio_devs: 0,
        virtio_rng: 0,
        virtio_gpu: 0,
        ecam: cfg.use_ecam,
    };

    let mut visited = [false; MAX_BUSES];
    let mut queue = [0u8; MAX_BUSES];
    let mut q_head = 0usize;
    let mut q_tail = 1usize;
    queue[0] = 0;
    visited[0] = true;

    while q_head < q_tail {
        let bus = queue[q_head];
        q_head += 1;

        for dev in 0..32u8 {
            let vendor0 = cfg.read_u16(bus, dev, 0, 0x00);
            if vendor0 == 0xFFFF {
                continue;
            }
            let header0 = cfg.read_u8(bus, dev, 0, 0x0E);
            let max_func = if (header0 & 0x80) != 0 { 8u8 } else { 1u8 };

            for func in 0..max_func {
                let vendor = if func == 0 {
                    vendor0
                } else {
                    cfg.read_u16(bus, dev, func, 0x00)
                };
                if vendor == 0xFFFF {
                    continue;
                }
                summary.total_devs += 1;

                let device_id = cfg.read_u16(bus, dev, func, 0x02);
                let subclass = cfg.read_u8(bus, dev, func, 0x0A);
                let class_code = cfg.read_u8(bus, dev, func, 0x0B);
                let hdr_type = cfg.read_u8(bus, dev, func, 0x0E) & 0x7F;

                // Follow PCI-to-PCI bridges (class 0x06, subclass 0x04, header type 1).
                if class_code == 0x06 && subclass == 0x04 && hdr_type == 1 {
                    let sec_bus = cfg.read_u8(bus, dev, func, 0x19);
                    if !visited[sec_bus as usize] && q_tail < MAX_BUSES {
                        visited[sec_bus as usize] = true;
                        queue[q_tail] = sec_bus;
                        q_tail += 1;
                    }
                }

                if vendor == VIRTIO_VENDOR_ID {
                    if let Some(vtype) = virtio_device_type(&cfg, bus, dev, func, device_id) {
                        summary.virtio_devs += 1;
                        if vtype == 4 {
                            summary.virtio_rng += 1;
                        } else if vtype == 16 {
                            summary.virtio_gpu += 1;
                        }
                        let caps = parse_virtio_caps(&cfg, bus, dev, func);
                        probe_virtio_common(&cfg, bus, dev, func, vtype, &caps);
                    }
                }
            }
        }
    }

    uart16550::write_fmt(format_args!(
        "x86_64: pci scan ecam={} total={} virtio={} (rng={} gpu={})\n",
        summary.ecam, summary.total_devs, summary.virtio_devs, summary.virtio_rng, summary.virtio_gpu
    ));

    Ok(summary)
}
