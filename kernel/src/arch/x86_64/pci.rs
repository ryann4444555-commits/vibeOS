//! x86_64 PCI configuration-space discovery and modern VirtIO 1.0 split-virtqueue transactions.
//!
//! Uses ACPI `MCFG` ECAM (mapped uncacheable per active bus via `mmu::map_mmio_uc`) when
//! available, with automatic fallback to legacy Type-1 configuration ports `0xCF8`/`0xCFC`.
//! Discovers VirtIO-PCI devices (`vendor == 0x1AF4`), walks capability `0x09` for
//! `COMMON_CFG`/`NOTIFY_CFG`/`ISR_CFG`/`DEVICE_CFG`, and runs real DMA split-virtqueue
//! transactions on `virtio-rng-pci` (entropy read) and `virtio-gpu-pci` (`GET_DISPLAY_INFO`).

use core::arch::asm;
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering, fence};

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
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

const VIRTIO_F_VERSION_1_HI: u32 = 1 << 0; // Bit 32 overall.
const VIRTIO_MSI_NO_VECTOR: u16 = 0xFFFF;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;
const MAX_QUEUE_SIZE: usize = 16;

const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;
const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;

const VIRTIO_RESET_SPINS: usize = 2000;
const VIRTIO_IO_SPINS: usize = 5_000_000;

const ECAM_BUS_BYTES: usize = 32 * 8 * 4096; // 1 MiB per bus.
const MAX_BUSES: usize = 256;

// Single 4 KiB DMA page layout (zeroed by `mmu::alloc_frame()`):
// - 0x000..0x100: VirtqDesc[16] (256 B, 16-byte aligned)
// - 0x200..0x226: VirtqAvail    (38 B, 2-byte aligned)
// - 0x400..0x488: VirtqUsed     (136 B, 4-byte aligned; 2B tail padding)
// - 0x800..0x818: Request header (GPU 24 B) / RNG output (16 B)
// - 0x900..0xA98: Response buffer (GPU 408 B)
const DMA_OFF_DESC: usize = 0x000;
const DMA_OFF_AVAIL: usize = 0x200;
const DMA_OFF_USED: usize = 0x400;
const DMA_OFF_REQ: usize = 0x800;
const DMA_OFF_RESP: usize = 0x900;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; MAX_QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; MAX_QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuCtrlHdr {
    cmd_type: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
    ring_idx: u8,
    padding: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuDisplayOne {
    rect: VirtioGpuRect,
    enabled: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuRespDisplayInfo {
    hdr: VirtioGpuCtrlHdr,
    pmodes: [VirtioGpuDisplayOne; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuResourceCreate2d {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuResourceAttachBacking {
    hdr: VirtioGpuCtrlHdr,
    resource_id: u32,
    nr_entries: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuMemEntry {
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuSetScanout {
    hdr: VirtioGpuCtrlHdr,
    rect: VirtioGpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuTransferToHost2d {
    hdr: VirtioGpuCtrlHdr,
    rect: VirtioGpuRect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct VirtioGpuResourceFlush {
    hdr: VirtioGpuCtrlHdr,
    rect: VirtioGpuRect,
    resource_id: u32,
    padding: u32,
}

const _: () = {
    assert!(size_of::<VirtqDesc>() == 16);
    assert!(size_of::<VirtqAvail>() == 38);
    assert!(size_of::<VirtqUsedElem>() == 8);
    assert!(size_of::<VirtqUsed>() == 136);
    assert!(core::mem::offset_of!(VirtqUsed, ring) == 4);
    assert!(core::mem::offset_of!(VirtqUsed, avail_event) == 132);
    assert!(size_of::<VirtioGpuCtrlHdr>() == 24);
    assert!(size_of::<VirtioGpuRect>() == 16);
    assert!(size_of::<VirtioGpuDisplayOne>() == 24);
    assert!(size_of::<VirtioGpuRespDisplayInfo>() == 408);
    assert!(size_of::<VirtioGpuResourceCreate2d>() == 40);
    assert!(size_of::<VirtioGpuResourceAttachBacking>() == 32);
    assert!(size_of::<VirtioGpuMemEntry>() == 16);
    assert!(size_of::<VirtioGpuSetScanout>() == 48);
    assert!(size_of::<VirtioGpuTransferToHost2d>() == 56);
    assert!(size_of::<VirtioGpuResourceFlush>() == 48);
    assert!(DMA_OFF_RESP + size_of::<VirtioGpuRespDisplayInfo>() <= 4096);
};

/// Summary returned by [`probe_and_log`] and cached by [`last_summary`].
#[derive(Clone, Copy, Debug, Default)]
pub struct PciSummary {
    pub total_devs: usize,
    pub virtio_devs: usize,
    pub virtio_rng: usize,
    pub virtio_gpu: usize,
    pub ecam: bool,
    pub rng_ok: bool,
    pub rng_bytes_len: usize,
    pub rng_sample: [u8; 16],
    pub gpu_ok: bool,
    pub gpu_width: u32,
    pub gpu_height: u32,
    pub gpu_fb_ok: bool,
    pub gpu_fb_width: u32,
    pub gpu_fb_height: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct VirtioCaps {
    has_common: bool,
    common_bar: u8,
    common_off: u32,
    common_len: u32,
    has_notify: bool,
    notify_bar: u8,
    notify_off: u32,
    notify_len: u32,
    notify_off_mul: u32,
    has_isr: bool,
    has_device: bool,
}

struct SummaryCell {
    locked: AtomicBool,
    value: UnsafeCell<Option<PciSummary>>,
}

// SAFETY: reads/writes are serialized by `locked` with local interrupts masked.
unsafe impl Sync for SummaryCell {}

static LEGACY_LOCK: AtomicBool = AtomicBool::new(false);
static ECAM_BUS_VIRT: [AtomicU64; MAX_BUSES] = [const { AtomicU64::new(0) }; MAX_BUSES];
static LAST_SUMMARY: SummaryCell = SummaryCell {
    locked: AtomicBool::new(false),
    value: UnsafeCell::new(None),
};

fn store_last_summary(summary: PciSummary) {
    let flags = cpu::irq_save();
    while LAST_SUMMARY
        .locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        cpu::pause();
    }
    // SAFETY: `LAST_SUMMARY.locked` grants exclusive access with local interrupts masked.
    unsafe {
        *LAST_SUMMARY.value.get() = Some(summary);
    }
    LAST_SUMMARY.locked.store(false, Ordering::Release);
    cpu::irq_restore(flags);
}

/// Returns the cached [`PciSummary`] produced by the most recent [`probe_and_log`] call.
pub fn last_summary() -> Option<PciSummary> {
    let flags = cpu::irq_save();
    while LAST_SUMMARY
        .locked
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        cpu::pause();
    }
    // SAFETY: `LAST_SUMMARY.locked` grants exclusive access with local interrupts masked.
    let res = unsafe { *LAST_SUMMARY.value.get() };
    LAST_SUMMARY.locked.store(false, Ordering::Release);
    cpu::irq_restore(flags);
    res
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
        if mcfg.is_some() && cfg.map_ecam_bus(0).is_some() {
            cfg.use_ecam = true;
            if cfg.read_u16(0, 0, 0, 0x00) == 0xFFFF {
                cfg.use_ecam = false;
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
                0x1000 => Some(1),
                0x1001 => Some(2),
                0x1003 => Some(3),
                0x1005 => Some(4),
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
                VIRTIO_PCI_CAP_NOTIFY_CFG if cap_len >= 20 => {
                    out.has_notify = true;
                    out.notify_bar = cfg.read_u8(bus, dev, func, (ptr + 4) as u16);
                    out.notify_off = cfg.read_u32(bus, dev, func, (ptr + 8) as u16);
                    out.notify_len = cfg.read_u32(bus, dev, func, (ptr + 12) as u16);
                    out.notify_off_mul = cfg.read_u32(bus, dev, func, (ptr + 16) as u16);
                }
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

unsafe fn reset_device(base: *mut u8) {
    // SAFETY: caller ensures `base` maps `virtio_pci_common_cfg` (`status` at offset `0x14`).
    unsafe {
        let status_ptr = base.add(0x14);
        write_volatile(status_ptr, 0);
        for _ in 0..VIRTIO_RESET_SPINS {
            if read_volatile(status_ptr) == 0 {
                break;
            }
            cpu::pause();
        }
    }
}

unsafe fn write_u64_split(base: *mut u8, offset: usize, value: u64) {
    // SAFETY: caller ensures `base + offset..+8` lies within mapped `virtio_pci_common_cfg`.
    unsafe {
        write_volatile(base.add(offset).cast::<u32>(), value as u32);
        write_volatile(base.add(offset + 4).cast::<u32>(), (value >> 32) as u32);
    }
}

/// Initializes a modern VirtIO 1.0 device and queue 0 in `dma_phys`, returning
/// `(num_queues, feat_lo, feat_hi, notify_virt)` on success (leaving `DRIVER_OK` set).
unsafe fn setup_modern_queue0(
    common_base: *mut u8,
    common_phys: u64,
    notify_bar_phys: u64,
    caps: &VirtioCaps,
    dma_phys: u64,
) -> Result<(u16, u32, u32, *mut u16), &'static str> {
    // SAFETY: caller guarantees `common_base` maps at least 0x40 bytes of `virtio_pci_common_cfg`
    // and `dma_phys` is an exclusively owned, zeroed 4 KiB physical RAM frame.
    unsafe {
        reset_device(common_base);

        let status_ptr = common_base.add(0x14);
        write_volatile(status_ptr, VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);

        write_volatile(common_base.add(0x00).cast::<u32>(), 0);
        let feat_lo = read_volatile(common_base.add(0x04).cast::<u32>());
        write_volatile(common_base.add(0x00).cast::<u32>(), 1);
        let feat_hi = read_volatile(common_base.add(0x04).cast::<u32>());

        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            reset_device(common_base);
            return Err("device does not offer VIRTIO_F_VERSION_1");
        }

        // Negotiate VIRTIO_F_VERSION_1 only (minimal clean probe).
        write_volatile(common_base.add(0x08).cast::<u32>(), 0);
        write_volatile(common_base.add(0x0C).cast::<u32>(), 0);
        write_volatile(common_base.add(0x08).cast::<u32>(), 1);
        write_volatile(common_base.add(0x0C).cast::<u32>(), VIRTIO_F_VERSION_1_HI);

        let feat_status = VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
        write_volatile(status_ptr, feat_status);
        if (read_volatile(status_ptr) & VIRTIO_STATUS_FEATURES_OK) == 0 {
            reset_device(common_base);
            return Err("device rejected FEATURES_OK");
        }

        write_volatile(common_base.add(0x10).cast::<u16>(), VIRTIO_MSI_NO_VECTOR);
        let num_queues = read_volatile(common_base.add(0x12).cast::<u16>());
        if num_queues == 0 {
            reset_device(common_base);
            return Err("device reported 0 queues");
        }

        write_volatile(common_base.add(0x16).cast::<u16>(), 0); // queue_select = 0
        let hw_qsize = read_volatile(common_base.add(0x18).cast::<u16>());
        if hw_qsize == 0 {
            reset_device(common_base);
            return Err("queue 0 size is 0");
        }
        let qsize = hw_qsize.min(MAX_QUEUE_SIZE as u16);
        write_volatile(common_base.add(0x18).cast::<u16>(), qsize);
        write_volatile(common_base.add(0x1A).cast::<u16>(), VIRTIO_MSI_NO_VECTOR);

        write_u64_split(common_base, 0x20, dma_phys + DMA_OFF_DESC as u64);
        write_u64_split(common_base, 0x28, dma_phys + DMA_OFF_AVAIL as u64);
        write_u64_split(common_base, 0x30, dma_phys + DMA_OFF_USED as u64);

        let notify_off_idx = read_volatile(common_base.add(0x1E).cast::<u16>()) as u64;
        write_volatile(common_base.add(0x1C).cast::<u16>(), 1); // queue_enable = 1

        let notify_rel = (caps.notify_off as u64)
            .checked_add(notify_off_idx.saturating_mul(caps.notify_off_mul as u64))
            .ok_or("notify offset overflow")?;
        let notify_phys = notify_bar_phys
            .checked_add(notify_rel)
            .ok_or("notify physical address overflow")?;

        let notify_virt = if notify_phys >= common_phys && notify_phys + 2 <= common_phys + 0x40 {
            (common_base.add((notify_phys - common_phys) as usize)).cast::<u16>()
        } else {
            let mapped = mmu::map_mmio_uc(notify_phys, 4)
                .map_err(|_| "failed to map NOTIFY_CFG MMIO")?;
            mapped as *mut u16
        };

        // Per VirtIO 1.0 spec, DRIVER_OK MUST be set before notifying the queue.
        write_volatile(status_ptr, feat_status | VIRTIO_STATUS_DRIVER_OK);

        Ok((num_queues, feat_lo, feat_hi, notify_virt))
    }
}

fn wait_used(used: *const VirtqUsed, last_idx: u16) -> Option<u32> {
    for _ in 0..VIRTIO_IO_SPINS {
        // SAFETY: `used` points to our DMA frame inside the direct map.
        let idx = unsafe { read_volatile(&raw const (*used).idx) };
        if idx != last_idx {
            fence(Ordering::Acquire);
            // SAFETY: device incremented `used.idx`, publishing `used.ring[0]`.
            return Some(unsafe { read_volatile(&raw const (*used).ring[0].len) });
        }
        cpu::pause();
    }
    None
}

fn probe_virtio_rng_io(
    common_base: *mut u8,
    common_phys: u64,
    notify_bar_phys: u64,
    caps: &VirtioCaps,
    summary: &mut PciSummary,
) {
    let Some(dma_phys) = mmu::alloc_frame() else {
        uart16550::write_str("x86_64: virtio-rng dma alloc failed\n");
        return;
    };
    let dma_virt = mmu::phys_to_virt(dma_phys) as *mut u8;

    // SAFETY: `common_base` maps `COMMON_CFG` and `dma_phys` is a freshly zeroed 4 KiB frame.
    let (num_queues, feat_lo, feat_hi, notify_virt) =
        match unsafe { setup_modern_queue0(common_base, common_phys, notify_bar_phys, caps, dma_phys) }
        {
            Ok(v) => v,
            Err(e) => {
                uart16550::write_fmt(format_args!("x86_64: virtio-rng setup failed: {e}\n"));
                return;
            }
        };

    let desc = dma_virt.wrapping_add(DMA_OFF_DESC).cast::<VirtqDesc>();
    let avail = dma_virt.wrapping_add(DMA_OFF_AVAIL).cast::<VirtqAvail>();
    let used = dma_virt.wrapping_add(DMA_OFF_USED).cast::<VirtqUsed>();
    let buf_phys = dma_phys + DMA_OFF_REQ as u64;
    let buf_virt = dma_virt.wrapping_add(DMA_OFF_REQ);

    // SAFETY: `desc`, `avail`, `used`, and `buf_virt` lie within the owned 4 KiB DMA page.
    let used_len = unsafe {
        write_volatile(
            desc,
            VirtqDesc {
                addr: buf_phys,
                len: 16,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        write_volatile(&raw mut (*avail).ring[0], 0);
        fence(Ordering::Release);
        write_volatile(&raw mut (*avail).idx, 1);
        fence(Ordering::Release);
        write_volatile(notify_virt, 0);
        wait_used(used, 0)
    };

    if let Some(ulen) = used_len {
        let count = (ulen as usize).min(16);
        if count > 0 {
            // SAFETY: device completed DMA into `buf_virt..buf_virt+count` (`count <= 16`).
            unsafe {
                core::ptr::copy_nonoverlapping(buf_virt, summary.rng_sample.as_mut_ptr(), count);
            }
            summary.rng_ok = true;
            summary.rng_bytes_len = count;
            uart16550::write_fmt(format_args!(
                "x86_64: virtio-rng queues={num_queues} feat={feat_hi:#x}_{feat_lo:08x} entropy({count}B)="
            ));
            for &b in &summary.rng_sample[..count] {
                uart16550::write_fmt(format_args!("{b:02x}"));
            }
            uart16550::write_str("\n");
        }
    } else {
        uart16550::write_str("x86_64: virtio-rng DMA timed out\n");
    }

    // SAFETY: `common_base` maps `COMMON_CFG`; reset leaves device clean.
    unsafe { reset_device(common_base) };
}

/// Submits a descriptor chain on queue 0 using `avail_idx` and waits for `used.idx != avail_idx`.
unsafe fn submit_and_wait(
    avail: *mut VirtqAvail,
    used: *const VirtqUsed,
    notify_virt: *mut u16,
    avail_idx: &mut u16,
    head: u16,
) -> Option<u32> {
    let slot = (*avail_idx as usize) % MAX_QUEUE_SIZE;
    let next_idx = avail_idx.wrapping_add(1);
    // SAFETY: caller owns the queue DMA frame and populated the descriptor chain at `head`.
    unsafe {
        write_volatile(&raw mut (*avail).ring[slot], head);
        fence(Ordering::Release);
        write_volatile(&raw mut (*avail).idx, next_idx);
        fence(Ordering::Release);
        write_volatile(notify_virt, 0);
    }
    let res = wait_used(used, *avail_idx);
    *avail_idx = next_idx;
    res
}

unsafe fn gpu_cmd_nodata(
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *const VirtqUsed,
    notify_virt: *mut u16,
    avail_idx: &mut u16,
    req_phys: u64,
    req_len: u32,
    resp_phys: u64,
    resp_hdr: *mut VirtioGpuCtrlHdr,
) -> bool {
    // SAFETY: caller guarantees `req_phys..+req_len` and `resp_phys..+24` lie in the owned DMA page.
    unsafe {
        write_volatile(resp_hdr, VirtioGpuCtrlHdr::default());
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: req_phys,
                len: req_len,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: resp_phys,
                len: size_of::<VirtioGpuCtrlHdr>() as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        let Some(ulen) = submit_and_wait(avail, used, notify_virt, avail_idx, 0) else {
            return false;
        };
        if (ulen as usize) < size_of::<VirtioGpuCtrlHdr>() {
            return false;
        }
        read_volatile(resp_hdr).cmd_type == VIRTIO_GPU_RESP_OK_NODATA
    }
}

fn fill_vibeos_boot_fb(fb_frames: &[u64], fb_w: u32, fb_h: u32) {
    let w = fb_w as usize;
    let h = fb_h as usize;
    let total_pixels = w * h;
    let header_h = 36usize.min(h);
    let panel_x0 = w / 8;
    let panel_x1 = w.saturating_sub(w / 8);
    let panel_y0 = h / 4;
    let panel_y1 = h.saturating_sub(h / 6);

    for p in 0..total_pixels {
        let x = p % w;
        let y = p / w;
        // Dark-slate vertical gradient (#0B1220 -> #172554) in B8G8R8X8.
        let t = (y * 255) / h.max(1);
        let mut r = 0x0B + ((0x17 - 0x0B) * t) / 255;
        let mut g = 0x12 + ((0x25 - 0x12) * t) / 255;
        let mut b = 0x20 + ((0x54 - 0x20) * t) / 255;

        // Top accent bar (#38BDF8).
        if y < header_h {
            r = 0x10;
            g = 0x1A;
            b = 0x2E;
            if y + 2 >= header_h {
                r = 0x38;
                g = 0xBD;
                b = 0xF8;
            }
            // Three window status dots.
            if y >= 12 && y <= 22 {
                if (16..=26).contains(&x) {
                    r = 0xF8;
                    g = 0x71;
                    b = 0x71;
                } else if (34..=44).contains(&x) {
                    r = 0xFB;
                    g = 0xBF;
                    b = 0x24;
                } else if (52..=62).contains(&x) {
                    r = 0x34;
                    g = 0xD3;
                    b = 0x99;
                }
            }
        } else if x >= panel_x0 && x < panel_x1 && y >= panel_y0 && y < panel_y1 {
            // Subtle center card with cyan top border.
            if y < panel_y0 + 3 || x == panel_x0 || x + 1 == panel_x1 || y + 1 == panel_y1 {
                r = 0x38;
                g = 0xBD;
                b = 0xF8;
            } else {
                r = 0x0F;
                g = 0x17;
                b = 0x2A;
            }
        }

        let px = ((b as u32) | ((g as u32) << 8) | ((r as u32) << 16) | 0xFF00_0000).to_le_bytes();
        let byte_off = p * 4;
        let frame_idx = byte_off / 4096;
        let in_page = byte_off % 4096;
        if let Some(&phys) = fb_frames.get(frame_idx) {
            let dst = (mmu::phys_to_virt(phys) as *mut u8).wrapping_add(in_page);
            // SAFETY: `phys` is an exclusively allocated 4 KiB framebuffer frame mapped RW+NX
            // in the direct map, and `in_page` is 4-byte aligned with `in_page + 4 <= 4096`.
            unsafe {
                core::ptr::write_volatile(dst.cast::<u32>(), u32::from_le_bytes(px));
            }
        }
    }
}

fn render_virtio_gpu_boot_fb(
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *const VirtqUsed,
    notify_virt: *mut u16,
    avail_idx: &mut u16,
    dma_phys: u64,
    dma_virt: *mut u8,
    disp_w: u32,
    disp_h: u32,
    summary: &mut PciSummary,
) {
    // Cap to 640x480 (300 4 KiB pages = 1.2 MiB, fits in 2 chained mem_entry pages).
    let fb_w = disp_w.min(640);
    let fb_h = disp_h.min(480);
    if fb_w == 0 || fb_h == 0 {
        return;
    }
    const MAX_FB_PAGES: usize = 300;
    const ENTRIES_PER_PAGE: usize = 256; // 256 * 16B = 4096B

    let fb_bytes = (fb_w as usize) * (fb_h as usize) * 4;
    let fb_pages = (fb_bytes + 4095) / 4096;
    if fb_pages == 0 || fb_pages > MAX_FB_PAGES {
        return;
    }

    let mut fb_frames = [0u64; MAX_FB_PAGES];
    for i in 0..fb_pages {
        let Some(f) = mmu::alloc_frame() else {
            uart16550::write_str("x86_64: virtio-gpu fb alloc failed\n");
            return;
        };
        fb_frames[i] = f;
    }

    // Allocate up to 2 pages for `VirtioGpuMemEntry[]` descriptors.
    let entry_pages = (fb_pages + ENTRIES_PER_PAGE - 1) / ENTRIES_PER_PAGE;
    let mut ent_frames = [0u64; 2];
    for p in 0..entry_pages {
        let Some(f) = mmu::alloc_frame() else {
            uart16550::write_str("x86_64: virtio-gpu mem_entry alloc failed\n");
            return;
        };
        ent_frames[p] = f;
    }

    // Populate backing entries for every 4 KiB framebuffer page.
    for i in 0..fb_pages {
        let pg = i / ENTRIES_PER_PAGE;
        let idx = i % ENTRIES_PER_PAGE;
        let entry_ptr = (mmu::phys_to_virt(ent_frames[pg]) as *mut VirtioGpuMemEntry).wrapping_add(idx);
        let len = if i + 1 == fb_pages && (fb_bytes % 4096) != 0 {
            (fb_bytes % 4096) as u32
        } else {
            4096
        };
        // SAFETY: `ent_frames[pg]` is an owned 4 KiB frame holding up to 256 16-byte entries.
        unsafe {
            write_volatile(
                entry_ptr,
                VirtioGpuMemEntry {
                    addr: fb_frames[i],
                    length: len,
                    padding: 0,
                },
            );
        }
    }

    fill_vibeos_boot_fb(&fb_frames[..fb_pages], fb_w, fb_h);

    let req_phys = dma_phys + DMA_OFF_REQ as u64;
    let resp_phys = dma_phys + DMA_OFF_RESP as u64;
    let resp_hdr = dma_virt.wrapping_add(DMA_OFF_RESP).cast::<VirtioGpuCtrlHdr>();
    let rect = VirtioGpuRect {
        x: 0,
        y: 0,
        width: fb_w,
        height: fb_h,
    };

    // 1. RESOURCE_CREATE_2D (resource_id = 1, B8G8R8X8_UNORM).
    // SAFETY: `DMA_OFF_REQ` fits up to 256 bytes inside the owned 4 KiB DMA page.
    let create_ok = unsafe {
        let cmd = dma_virt.wrapping_add(DMA_OFF_REQ).cast::<VirtioGpuResourceCreate2d>();
        write_volatile(
            cmd,
            VirtioGpuResourceCreate2d {
                hdr: VirtioGpuCtrlHdr {
                    cmd_type: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
                    ..VirtioGpuCtrlHdr::default()
                },
                resource_id: 1,
                format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                width: fb_w,
                height: fb_h,
            },
        );
        gpu_cmd_nodata(
            desc,
            avail,
            used,
            notify_virt,
            avail_idx,
            req_phys,
            size_of::<VirtioGpuResourceCreate2d>() as u32,
            resp_phys,
            resp_hdr,
        )
    };
    if !create_ok {
        uart16550::write_str("x86_64: virtio-gpu RESOURCE_CREATE_2D failed\n");
        return;
    }

    // 2. RESOURCE_ATTACH_BACKING with chained mem_entry pages.
    // SAFETY: descriptor chain uses slots 0..(entry_pages + 2) <= 4 (< MAX_QUEUE_SIZE).
    let attach_ok = unsafe {
        let cmd = dma_virt
            .wrapping_add(DMA_OFF_REQ)
            .cast::<VirtioGpuResourceAttachBacking>();
        write_volatile(
            cmd,
            VirtioGpuResourceAttachBacking {
                hdr: VirtioGpuCtrlHdr {
                    cmd_type: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
                    ..VirtioGpuCtrlHdr::default()
                },
                resource_id: 1,
                nr_entries: fb_pages as u32,
            },
        );
        write_volatile(resp_hdr, VirtioGpuCtrlHdr::default());
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: req_phys,
                len: size_of::<VirtioGpuResourceAttachBacking>() as u32,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        let mut remaining = fb_pages;
        for p in 0..entry_pages {
            let chunk = remaining.min(ENTRIES_PER_PAGE);
            remaining -= chunk;
            write_volatile(
                desc.add(1 + p),
                VirtqDesc {
                    addr: ent_frames[p],
                    len: (chunk * size_of::<VirtioGpuMemEntry>()) as u32,
                    flags: VRING_DESC_F_NEXT,
                    next: (2 + p) as u16,
                },
            );
        }
        write_volatile(
            desc.add(1 + entry_pages),
            VirtqDesc {
                addr: resp_phys,
                len: size_of::<VirtioGpuCtrlHdr>() as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        match submit_and_wait(avail, used, notify_virt, avail_idx, 0) {
            Some(ulen) if (ulen as usize) >= size_of::<VirtioGpuCtrlHdr>() => {
                read_volatile(resp_hdr).cmd_type == VIRTIO_GPU_RESP_OK_NODATA
            }
            _ => false,
        }
    };
    if !attach_ok {
        uart16550::write_str("x86_64: virtio-gpu RESOURCE_ATTACH_BACKING failed\n");
        return;
    }

    // 3. SET_SCANOUT (scanout_id = 0, resource_id = 1).
    // SAFETY: `DMA_OFF_REQ` fits `VirtioGpuSetScanout` (48B).
    let scanout_ok = unsafe {
        let cmd = dma_virt.wrapping_add(DMA_OFF_REQ).cast::<VirtioGpuSetScanout>();
        write_volatile(
            cmd,
            VirtioGpuSetScanout {
                hdr: VirtioGpuCtrlHdr {
                    cmd_type: VIRTIO_GPU_CMD_SET_SCANOUT,
                    ..VirtioGpuCtrlHdr::default()
                },
                rect,
                scanout_id: 0,
                resource_id: 1,
            },
        );
        gpu_cmd_nodata(
            desc,
            avail,
            used,
            notify_virt,
            avail_idx,
            req_phys,
            size_of::<VirtioGpuSetScanout>() as u32,
            resp_phys,
            resp_hdr,
        )
    };
    if !scanout_ok {
        uart16550::write_str("x86_64: virtio-gpu SET_SCANOUT failed\n");
        return;
    }

    // 4. TRANSFER_TO_HOST_2D.
    // SAFETY: `DMA_OFF_REQ` fits `VirtioGpuTransferToHost2d` (56B).
    let transfer_ok = unsafe {
        let cmd = dma_virt
            .wrapping_add(DMA_OFF_REQ)
            .cast::<VirtioGpuTransferToHost2d>();
        write_volatile(
            cmd,
            VirtioGpuTransferToHost2d {
                hdr: VirtioGpuCtrlHdr {
                    cmd_type: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                    ..VirtioGpuCtrlHdr::default()
                },
                rect,
                offset: 0,
                resource_id: 1,
                padding: 0,
            },
        );
        gpu_cmd_nodata(
            desc,
            avail,
            used,
            notify_virt,
            avail_idx,
            req_phys,
            size_of::<VirtioGpuTransferToHost2d>() as u32,
            resp_phys,
            resp_hdr,
        )
    };
    if !transfer_ok {
        uart16550::write_str("x86_64: virtio-gpu TRANSFER_TO_HOST_2D failed\n");
        return;
    }

    // 5. RESOURCE_FLUSH.
    // SAFETY: `DMA_OFF_REQ` fits `VirtioGpuResourceFlush` (48B).
    let flush_ok = unsafe {
        let cmd = dma_virt
            .wrapping_add(DMA_OFF_REQ)
            .cast::<VirtioGpuResourceFlush>();
        write_volatile(
            cmd,
            VirtioGpuResourceFlush {
                hdr: VirtioGpuCtrlHdr {
                    cmd_type: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
                    ..VirtioGpuCtrlHdr::default()
                },
                rect,
                resource_id: 1,
                padding: 0,
            },
        );
        gpu_cmd_nodata(
            desc,
            avail,
            used,
            notify_virt,
            avail_idx,
            req_phys,
            size_of::<VirtioGpuResourceFlush>() as u32,
            resp_phys,
            resp_hdr,
        )
    };
    if !flush_ok {
        uart16550::write_str("x86_64: virtio-gpu RESOURCE_FLUSH failed\n");
        return;
    }

    summary.gpu_fb_ok = true;
    summary.gpu_fb_width = fb_w;
    summary.gpu_fb_height = fb_h;
}

fn probe_virtio_gpu_io(
    common_base: *mut u8,
    common_phys: u64,
    notify_bar_phys: u64,
    caps: &VirtioCaps,
    summary: &mut PciSummary,
) {
    let Some(dma_phys) = mmu::alloc_frame() else {
        uart16550::write_str("x86_64: virtio-gpu dma alloc failed\n");
        return;
    };
    let dma_virt = mmu::phys_to_virt(dma_phys) as *mut u8;

    // SAFETY: `common_base` maps `COMMON_CFG` and `dma_phys` is a freshly zeroed 4 KiB frame.
    let (num_queues, feat_lo, feat_hi, notify_virt) =
        match unsafe { setup_modern_queue0(common_base, common_phys, notify_bar_phys, caps, dma_phys) }
        {
            Ok(v) => v,
            Err(e) => {
                uart16550::write_fmt(format_args!("x86_64: virtio-gpu setup failed: {e}\n"));
                return;
            }
        };

    let desc = dma_virt.wrapping_add(DMA_OFF_DESC).cast::<VirtqDesc>();
    let avail = dma_virt.wrapping_add(DMA_OFF_AVAIL).cast::<VirtqAvail>();
    let used = dma_virt.wrapping_add(DMA_OFF_USED).cast::<VirtqUsed>();
    let req_phys = dma_phys + DMA_OFF_REQ as u64;
    let req_virt = dma_virt.wrapping_add(DMA_OFF_REQ).cast::<VirtioGpuCtrlHdr>();
    let resp_phys = dma_phys + DMA_OFF_RESP as u64;
    let resp_virt = dma_virt
        .wrapping_add(DMA_OFF_RESP)
        .cast::<VirtioGpuRespDisplayInfo>();
    let mut avail_idx = 0u16;

    // SAFETY: all structs fit inside the owned 4 KiB DMA page (checked by const asserts).
    let used_len = unsafe {
        write_volatile(
            req_virt,
            VirtioGpuCtrlHdr {
                cmd_type: VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
                flags: 0,
                fence_id: 0,
                ctx_id: 0,
                ring_idx: 0,
                padding: [0; 3],
            },
        );
        write_volatile(
            desc.add(0),
            VirtqDesc {
                addr: req_phys,
                len: size_of::<VirtioGpuCtrlHdr>() as u32,
                flags: VRING_DESC_F_NEXT,
                next: 1,
            },
        );
        write_volatile(
            desc.add(1),
            VirtqDesc {
                addr: resp_phys,
                len: size_of::<VirtioGpuRespDisplayInfo>() as u32,
                flags: VRING_DESC_F_WRITE,
                next: 0,
            },
        );
        submit_and_wait(avail, used, notify_virt, &mut avail_idx, 0)
    };

    if let Some(ulen) = used_len {
        if ulen as usize >= size_of::<VirtioGpuCtrlHdr>() {
            // SAFETY: device completed DMA into `resp_virt` (408 bytes inside DMA frame).
            let resp = unsafe { read_volatile(resp_virt) };
            if resp.hdr.cmd_type == VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
                let mut picked = resp.pmodes[0];
                for p in &resp.pmodes {
                    if p.enabled != 0 && p.rect.width > 0 && p.rect.height > 0 {
                        picked = *p;
                        break;
                    }
                }
                summary.gpu_ok = true;
                summary.gpu_width = picked.rect.width;
                summary.gpu_height = picked.rect.height;
                uart16550::write_fmt(format_args!(
                    "x86_64: virtio-gpu queues={num_queues} feat={feat_hi:#x}_{feat_lo:08x} display={}x{} (enabled={})\n",
                    picked.rect.width, picked.rect.height, picked.enabled
                ));

                // Render live boot screen and keep device active when successful.
                render_virtio_gpu_boot_fb(
                    desc,
                    avail,
                    used,
                    notify_virt,
                    &mut avail_idx,
                    dma_phys,
                    dma_virt,
                    picked.rect.width,
                    picked.rect.height,
                    summary,
                );
            } else {
                uart16550::write_fmt(format_args!(
                    "x86_64: virtio-gpu unexpected resp type={:#x}\n",
                    resp.hdr.cmd_type
                ));
            }
        }
    } else {
        uart16550::write_str("x86_64: virtio-gpu DMA timed out\n");
    }

    // Leave virtio-gpu active if the boot framebuffer rendered successfully so it stays on screen.
    if !summary.gpu_fb_ok {
        // SAFETY: `common_base` maps `COMMON_CFG`; reset on failure leaves device clean.
        unsafe { reset_device(common_base) };
    }
}

fn probe_virtio_common(
    cfg: &PciConfig,
    bus: u8,
    dev: u8,
    func: u8,
    vtype: u16,
    caps: &VirtioCaps,
    summary: &mut PciSummary,
) {
    if !caps.has_common || caps.common_len < 0x38 {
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
    let common_base = common_virt as *mut u8;

    let notify_bar_phys = if caps.has_notify {
        cfg.read_bar_mmio(bus, dev, func, caps.notify_bar)
    } else {
        None
    };

    if vtype == 4 && let Some(nbar) = notify_bar_phys {
        probe_virtio_rng_io(common_base, common_phys, nbar, caps, summary);
        return;
    }
    if vtype == 16 && let Some(nbar) = notify_bar_phys {
        probe_virtio_gpu_io(common_base, common_phys, nbar, caps, summary);
        return;
    }

    // Fallback metadata probe for other VirtIO device classes.
    // SAFETY: `common_base` maps `COMMON_CFG` (0x40 bytes).
    let (num_queues, feat_lo, feat_hi) = unsafe {
        reset_device(common_base);
        write_volatile(common_base.add(0x14), VIRTIO_STATUS_ACK | VIRTIO_STATUS_DRIVER);
        write_volatile(common_base.add(0x00).cast::<u32>(), 0);
        let flo = read_volatile(common_base.add(0x04).cast::<u32>());
        write_volatile(common_base.add(0x00).cast::<u32>(), 1);
        let fhi = read_volatile(common_base.add(0x04).cast::<u32>());
        let nq = read_volatile(common_base.add(0x12).cast::<u16>());
        reset_device(common_base);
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

/// Enumerates PCI buses (ACPI `MCFG` ECAM with legacy `0xCF8`/`0xCFC` fallback), executes real
/// VirtIO 1.0 split-virtqueue transactions on `virtio-rng-pci` and `virtio-gpu-pci`, caches the
/// result for [`last_summary`], and logs discoveries to COM1.
pub fn probe_and_log(rsdp_phys: u64) -> Result<PciSummary, &'static str> {
    let cfg = PciConfig::new(rsdp_phys);
    let mut summary = PciSummary {
        ecam: cfg.use_ecam,
        ..PciSummary::default()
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
                        probe_virtio_common(&cfg, bus, dev, func, vtype, &caps, &mut summary);
                    }
                }
            }
        }
    }

    uart16550::write_fmt(format_args!(
        "x86_64: pci scan ecam={} total={} virtio={} (rng={} gpu={} rng_ok={} gpu_ok={})\n",
        summary.ecam,
        summary.total_devs,
        summary.virtio_devs,
        summary.virtio_rng,
        summary.virtio_gpu,
        summary.rng_ok,
        summary.gpu_ok
    ));

    store_last_summary(summary);
    Ok(summary)
}
