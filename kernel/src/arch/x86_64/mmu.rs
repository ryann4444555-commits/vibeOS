//! 4-level x86_64 paging (`PML4 -> PDPT -> PD -> PT`), strict 4 KiB W^X kernel mappings,
//! lock-protected early physical frame allocator, and uncacheable MMIO mapping (`IOREMAP_BASE`).
//!
//! Layout installed by [`init`]:
//! - Higher-half kernel (`0xFFFF_FFFF_8000_0000+`, 4 KiB strict W^X pages):
//!   - `[__text_start, __text_end)` -> `PRESENT` (R+X)
//!   - `[__rodata_start, __rodata_end)` -> `PRESENT | NX` (R+NX)
//!   - `[__data_start, __kernel_end)` -> `PRESENT | WRITABLE | NX` (RW+NX)
//! - Direct map (`DIRECT_MAP_BASE = 0xFFFF_8880_0000_0000`, 2 MiB huge pages, RW+NX):
//!   - Covers `0 .. max(max_ram_end, rsdp_end, 1 GiB)` capped at `4 GiB`.
//! - Low identity map for SMP AP bring-up (4 KiB strict W^X pages):
//!   - `0x8000..0x9000` -> `PRESENT` (R+X trampoline code; BSP writes via direct map)
//!   - `0x9000..0xA000` -> `PRESENT | WRITABLE | NX` (RW+NX mailbox/parameters)
//! - `IOREMAP_BASE` (`0xFFFF_C900_0000_0000`) bump-mapped on demand via [`map_mmio_uc`].

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::ptr::addr_of;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::mm::layout::{DIRECT_MAP_BASE, IOREMAP_BASE, IOREMAP_SIZE};

use super::cpu;
use super::pvh::{BootInfo, MAX_RAM_REGIONS, RamRegion};

/// Standard x86_64 4 KiB page size.
pub const PAGE_SIZE: u64 = 4096;
/// Standard x86_64 2 MiB huge page size.
const HUGE_PAGE_2M: u64 = 2 * 1024 * 1024;
/// Physical load base of the higher-half kernel (must match `KERNEL_PHYS_BASE` in `linker-x86_64.ld`).
pub const KERNEL_PHYS_BASE: u64 = 0x0040_0000;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_PS: u64 = 1 << 7;
pub const PTE_GLOBAL: u64 = 1 << 8;
pub const PTE_NX: u64 = 1 << 63;

const PTE_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical page holding the SMP AP real-mode -> long-mode trampoline (SIPI vector `0x08`).
pub const AP_TRAMPOLINE_PHYS: u64 = 0x8000;
/// Physical page holding the SMP AP mailbox / parameter block.
pub const AP_MAILBOX_PHYS: u64 = 0x9000;

/// Early boot direct map spans 0..1 GiB; allocations made before `CR3` switch stay below this.
const BOOT_DIRECT_MAP_LIMIT: u64 = 0x4000_0000;
/// Cap on the direct map built in Phase 2 (4 GiB).
const MAX_DIRECT_MAP_BYTES: u64 = 0x1_0000_0000;

unsafe extern "C" {
    static __kernel_start: u8;
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __kernel_end: u8;
}

/// Self-contained IRQ-safe spinlock (no `static mut`).
struct IrqSpinLock<T> {
    locked: AtomicBool,
    data: UnsafeCell<T>,
}

// SAFETY: exclusive access to `data` is enforced by the atomic acquire/release lock with local
// interrupts masked, so sharing `&IrqSpinLock<T>` across CPUs is sound when `T: Send`.
unsafe impl<T: Send> Sync for IrqSpinLock<T> {}

struct IrqSpinLockGuard<'a, T> {
    lock: &'a IrqSpinLock<T>,
    flags: u64,
}

impl<T> IrqSpinLock<T> {
    const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            data: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> IrqSpinLockGuard<'_, T> {
        let flags = cpu::irq_save();
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            cpu::pause();
        }
        IrqSpinLockGuard { lock: self, flags }
    }
}

impl<T> Deref for IrqSpinLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: the guard holds `locked == true`, granting exclusive access.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for IrqSpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: the guard holds `locked == true`, granting exclusive access.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for IrqSpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
        cpu::irq_restore(self.flags);
    }
}

struct FrameAllocator {
    regions: [RamRegion; MAX_RAM_REGIONS],
    count: usize,
    cursor_idx: usize,
    cursor_phys: u64,
    alloc_limit: u64,
    free_frames: usize,
}

impl FrameAllocator {
    const fn empty() -> Self {
        Self {
            regions: [RamRegion { start: 0, len: 0 }; MAX_RAM_REGIONS],
            count: 0,
            cursor_idx: 0,
            cursor_phys: 0,
            alloc_limit: BOOT_DIRECT_MAP_LIMIT,
            free_frames: 0,
        }
    }

    fn seed(&mut self, boot_info: &BootInfo, reserved_below: u64) {
        let reserved = align_up(reserved_below, PAGE_SIZE);
        let mut count = 0usize;
        let mut free_frames = 0usize;

        for region in boot_info.ram() {
            let start = align_up(region.start, PAGE_SIZE);
            let end = align_down(region.start.saturating_add(region.len), PAGE_SIZE)
                .min(MAX_DIRECT_MAP_BYTES);
            let clipped_start = start.max(reserved);
            if clipped_start < end && count < MAX_RAM_REGIONS {
                let len = end - clipped_start;
                self.regions[count] = RamRegion {
                    start: clipped_start,
                    len,
                };
                free_frames = free_frames.saturating_add((len / PAGE_SIZE) as usize);
                count += 1;
            }
        }

        self.count = count;
        self.cursor_idx = 0;
        self.cursor_phys = if count > 0 { self.regions[0].start } else { 0 };
        self.alloc_limit = BOOT_DIRECT_MAP_LIMIT;
        self.free_frames = free_frames;
    }

    /// Reserves `[start, start + len)` (page-aligned outward) out of usable RAM regions so
    /// boot modules / initrd are never overwritten by `alloc_frame()`.
    fn reserve_range(&mut self, start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let r_start = align_down(start, PAGE_SIZE);
        let r_end = match start.checked_add(len) {
            Some(e) => align_up(e, PAGE_SIZE),
            None => u64::MAX,
        };
        if r_start >= r_end {
            return;
        }

        let mut i = 0usize;
        while i < self.count {
            let reg = self.regions[i];
            let reg_start = reg.start;
            let reg_end = reg.start.saturating_add(reg.len);
            if r_end <= reg_start || r_start >= reg_end {
                i += 1;
                continue;
            }
            if r_start <= reg_start && r_end >= reg_end {
                // Entire region covered: remove by shifting left.
                let mut j = i;
                while j + 1 < self.count {
                    self.regions[j] = self.regions[j + 1];
                    j += 1;
                }
                self.count -= 1;
                continue;
            } else if r_start <= reg_start {
                self.regions[i] = RamRegion {
                    start: r_end,
                    len: reg_end - r_end,
                };
            } else if r_end >= reg_end {
                self.regions[i] = RamRegion {
                    start: reg_start,
                    len: r_start - reg_start,
                };
            } else if self.count < MAX_RAM_REGIONS {
                // Split into [reg_start, r_start) and [r_end, reg_end).
                self.regions[i] = RamRegion {
                    start: reg_start,
                    len: r_start - reg_start,
                };
                let mut j = self.count;
                while j > i + 1 {
                    self.regions[j] = self.regions[j - 1];
                    j -= 1;
                }
                self.regions[i + 1] = RamRegion {
                    start: r_end,
                    len: reg_end - r_end,
                };
                self.count += 1;
                i += 1;
            } else {
                // Out of split slots: keep the larger half conservatively.
                let left = r_start - reg_start;
                let right = reg_end - r_end;
                self.regions[i] = if left >= right {
                    RamRegion {
                        start: reg_start,
                        len: left,
                    }
                } else {
                    RamRegion {
                        start: r_end,
                        len: right,
                    }
                };
            }
            i += 1;
        }

        // Recompute cursor and free frame count.
        let mut total = 0usize;
        for idx in 0..self.count {
            total = total.saturating_add((self.regions[idx].len / PAGE_SIZE) as usize);
        }
        self.free_frames = total;
        self.cursor_idx = 0;
        self.cursor_phys = if self.count > 0 {
            self.regions[0].start
        } else {
            0
        };
    }

    fn alloc_frame(&mut self) -> Option<u64> {
        while self.cursor_idx < self.count {
            let r = self.regions[self.cursor_idx];
            let end = r.start.saturating_add(r.len).min(self.alloc_limit);
            let next = align_up(self.cursor_phys.max(r.start), PAGE_SIZE);
            if next.saturating_add(PAGE_SIZE) <= end {
                self.cursor_phys = next + PAGE_SIZE;
                self.free_frames = self.free_frames.saturating_sub(1);
                return Some(next);
            }
            self.cursor_idx += 1;
            if self.cursor_idx < self.count {
                self.cursor_phys = self.regions[self.cursor_idx].start;
            }
        }
        None
    }
}

static FRAME_ALLOC: IrqSpinLock<FrameAllocator> = IrqSpinLock::new(FrameAllocator::empty());
static PT_LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
static KERNEL_CR3: AtomicU64 = AtomicU64::new(0);
static IOREMAP_NEXT: AtomicU64 = AtomicU64::new(IOREMAP_BASE as u64);
static PT_PAGES_ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static DIRECT_MAP_OFFSET: AtomicU64 = AtomicU64::new(DIRECT_MAP_BASE as u64);
static DIRECT_MAP_END: AtomicU64 = AtomicU64::new(BOOT_DIRECT_MAP_LIMIT);

#[inline]
const fn align_up(val: u64, align: u64) -> u64 {
    (val + (align - 1)) & !(align - 1)
}

#[inline]
const fn align_down(val: u64, align: u64) -> u64 {
    val & !(align - 1)
}

#[inline]
const fn is_canonical(virt: u64) -> bool {
    let top = virt >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Converts a physical address within the direct map to its kernel virtual address.
#[inline]
pub fn phys_to_virt(phys: u64) -> u64 {
    DIRECT_MAP_OFFSET.load(Ordering::Relaxed).wrapping_add(phys)
}

/// Returns the active kernel PML4 physical address (used by APs and user PML4 cloning).
#[inline]
pub fn kernel_cr3() -> u64 {
    KERNEL_CR3.load(Ordering::Acquire)
}

/// Returns the exclusive physical end address of the active direct map.
#[inline]
pub fn direct_map_end() -> u64 {
    DIRECT_MAP_END.load(Ordering::Acquire)
}

/// Allocates a fresh isolated user PML4 with the kernel upper half (`256..512`) cloned from
/// `kernel_cr3()` and the user lower half (`0..256`) zeroed.
pub fn create_user_pml4() -> Result<u64, &'static str> {
    let kcr3 = kernel_cr3();
    if kcr3 == 0 {
        return Err("mmu: kernel CR3 not initialized");
    }
    let user_pml4 = alloc_frame().ok_or("mmu: out of frames for user PML4")?;
    let src = phys_to_virt(kcr3) as *const u64;
    let dst = phys_to_virt(user_pml4) as *mut u64;
    // SAFETY: both `kcr3` and `user_pml4` are valid 4 KiB-aligned PML4 frames mapped via the
    // direct map. Lower half (`0..256`) remains zeroed from `alloc_frame()`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.add(256), dst.add(256), 256);
    }
    Ok(user_pml4)
}

/// Switches the active address space by writing `pml4_phys` to `CR3`.
///
/// # Safety
/// `pml4_phys` must be a valid 4 KiB-aligned PML4 physical address whose upper half identically
/// maps the executing kernel, stacks, descriptor tables, and direct map.
#[inline]
pub unsafe fn switch_cr3(pml4_phys: u64) {
    // SAFETY: caller guarantees `pml4_phys` shares the active kernel upper-half mappings.
    unsafe { cpu::write_cr3(pml4_phys) };
}

/// Clears the lower-half user entries (`0..256`) of an isolated user PML4.
pub fn free_user_pml4_lower(pml4_phys: u64) {
    if pml4_phys == 0 || pml4_phys == kernel_cr3() {
        return;
    }
    let pml4 = phys_to_virt(pml4_phys) as *mut u64;
    // SAFETY: `pml4_phys` is a distinct user PML4 allocated by `create_user_pml4()`, mapped via
    // the direct map; clearing entries `0..256` leaves kernel upper-half entries untouched.
    unsafe {
        core::ptr::write_bytes(pml4, 0, 256);
    }
}

/// Allocates one zeroed 4 KiB physical frame from the early frame allocator.
pub fn alloc_frame() -> Option<u64> {
    let frame = FRAME_ALLOC.lock().alloc_frame()?;
    let ptr = phys_to_virt(frame) as *mut u8;
    // SAFETY: `frame` was just exclusively allocated from usable RAM covered by the direct map.
    unsafe { core::ptr::write_bytes(ptr, 0, PAGE_SIZE as usize) };
    Some(frame)
}

/// Approximate count of remaining unallocated 4 KiB frames.
pub fn free_frames_approx() -> usize {
    FRAME_ALLOC.lock().free_frames
}

/// Returns `true` if `virt` currently has a valid present mapping in `pml4_phys` (4 KiB, 2 MiB, or 1 GiB).
fn is_mapped(pml4_phys: u64, virt: u64) -> bool {
    if !is_canonical(virt) {
        return false;
    }
    let indices = [
        ((virt >> 39) & 0x1FF) as usize,
        ((virt >> 30) & 0x1FF) as usize,
        ((virt >> 21) & 0x1FF) as usize,
        ((virt >> 12) & 0x1FF) as usize,
    ];
    let mut table_phys = pml4_phys;
    for (level, &idx) in indices.iter().enumerate() {
        let ptr = phys_to_virt(table_phys) as *const u64;
        // SAFETY: `table_phys` is a valid 4 KiB-aligned page-table frame mapped via HHDM/direct
        // map, and `idx < 512`.
        let entry = unsafe { ptr.add(idx).read() };
        if (entry & PTE_PRESENT) == 0 {
            return false;
        }
        // PDPT (level 1) 1 GiB huge page or PD (level 2) 2 MiB huge page covers `virt`.
        if (level == 1 || level == 2) && (entry & PTE_PS) != 0 {
            return true;
        }
        table_phys = entry & PTE_ADDR_MASK;
    }
    true
}

/// Ensures physical range `[phys, phys + len)` is mapped read-only + NX (`PTE_PRESENT | PTE_NX`)
/// in the active HHDM/direct map without replacing existing mappings (handles Limine Base Rev 3,
/// which omits BIOS ROM / ACPI holes from HHDM).
pub fn ensure_hhdm_mapped(phys: u64, len: u64) -> Result<(), &'static str> {
    if len == 0 {
        return Ok(());
    }
    let start = align_down(phys, PAGE_SIZE);
    let end = align_up(
        phys.checked_add(len)
            .ok_or("mmu: ensure_hhdm_mapped address overflow")?,
        PAGE_SIZE,
    );
    if start >= end {
        return Ok(());
    }
    if end > MAX_DIRECT_MAP_BYTES {
        return Err("mmu: ensure_hhdm_mapped range exceeds 4 GiB cap");
    }

    let _guard = PT_LOCK.lock();
    let cr3 = kernel_cr3();
    if cr3 == 0 {
        return Err("mmu: kernel CR3 not initialized");
    }

    let mut pa = start;
    while pa < end {
        let va = phys_to_virt(pa);
        if !is_mapped(cr3, va) {
            map_4k_in(cr3, va, pa, PTE_PRESENT | PTE_NX)?;
            invlpg(va);
        }
        pa += PAGE_SIZE;
    }
    Ok(())
}

/// Invalidates the TLB entry for virtual address `virt`.
#[inline]
pub fn invlpg(virt: u64) {
    cpu::invlpg(virt);
}

/// Flushes all non-global TLB entries by reloading `CR3`.
#[inline]
pub fn flush_tlb_all() {
    let cr3 = cpu::read_cr3();
    // SAFETY: reloading the current CR3 preserves the active page tables and flushes TLB entries.
    unsafe { cpu::write_cr3(cr3) };
}

fn alloc_pt_frame() -> Result<u64, &'static str> {
    let frame = alloc_frame().ok_or("out of physical frames for page tables")?;
    PT_PAGES_ALLOCATED.fetch_add(1, Ordering::Relaxed);
    Ok(frame)
}

fn table_mut(phys: u64) -> *mut u64 {
    phys_to_virt(phys) as *mut u64
}

fn next_table(parent_phys: u64, index: usize, user: bool) -> Result<u64, &'static str> {
    let parent = table_mut(parent_phys);
    // SAFETY: `parent_phys` is a valid, 4 KiB-aligned page-table page mapped via the direct map,
    // and `index < 512`.
    let entry = unsafe { parent.add(index).read() };
    if entry & PTE_PRESENT != 0 {
        if entry & PTE_PS != 0 {
            return Err("encountered huge page while walking 4 KiB table");
        }
        return Ok(entry & PTE_ADDR_MASK);
    }

    let child = alloc_pt_frame()?;
    let mut flags = PTE_PRESENT | PTE_WRITABLE;
    if user {
        flags |= PTE_USER;
    }
    // SAFETY: `parent_phys` is exclusively owned by the caller during page-table construction.
    unsafe { parent.add(index).write((child & PTE_ADDR_MASK) | flags) };
    Ok(child)
}

/// Maps a single 4 KiB virtual page `virt` -> `phys` with `flags` in `pml4_phys`.
pub fn map_4k_in(pml4_phys: u64, virt: u64, phys: u64, flags: u64) -> Result<(), &'static str> {
    if !is_canonical(virt) {
        return Err("non-canonical virtual address");
    }
    if virt & (PAGE_SIZE - 1) != 0 || phys & (PAGE_SIZE - 1) != 0 {
        return Err("unaligned address passed to map_4k_in");
    }

    let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt >> 12) & 0x1FF) as usize;
    let user = flags & PTE_USER != 0;

    let pdpt = next_table(pml4_phys, pml4_idx, user)?;
    let pd = next_table(pdpt, pdpt_idx, user)?;
    let pt = next_table(pd, pd_idx, user)?;

    let pt_ptr = table_mut(pt);
    // SAFETY: `pt` is a valid page table allocated for leaf entries, and `pt_idx < 512`.
    unsafe {
        pt_ptr
            .add(pt_idx)
            .write((phys & PTE_ADDR_MASK) | flags);
    }
    Ok(())
}

fn map_2m_in(pml4_phys: u64, virt: u64, phys: u64, flags: u64) -> Result<(), &'static str> {
    if !is_canonical(virt) {
        return Err("non-canonical virtual address");
    }
    if virt & (HUGE_PAGE_2M - 1) != 0 || phys & (HUGE_PAGE_2M - 1) != 0 {
        return Err("unaligned address passed to map_2m_in");
    }

    let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt >> 21) & 0x1FF) as usize;

    let pdpt = next_table(pml4_phys, pml4_idx, false)?;
    let pd = next_table(pdpt, pdpt_idx, false)?;

    let pd_ptr = table_mut(pd);
    // SAFETY: `pd` is a valid page directory mapped via the direct map, and `pd_idx < 512`.
    unsafe {
        pd_ptr
            .add(pd_idx)
            .write((phys & PTE_ADDR_MASK) | flags | PTE_PS);
    }
    Ok(())
}

fn map_kernel_range_4k(
    pml4_phys: u64,
    v_start: u64,
    v_end: u64,
    kernel_vstart: u64,
    kernel_pstart: u64,
    flags: u64,
) -> Result<usize, &'static str> {
    let start = align_down(v_start, PAGE_SIZE);
    let end = align_up(v_end, PAGE_SIZE);
    let mut mapped = 0usize;
    let mut va = start;
    while va < end {
        let pa = kernel_pstart + (va - kernel_vstart);
        map_4k_in(pml4_phys, va, pa, flags)?;
        va += PAGE_SIZE;
        mapped += 1;
    }
    Ok(mapped)
}

/// Toggles executable permission on the low identity-mapped AP trampoline page (`0x8000`).
pub fn set_trampoline_exec(enabled: bool) -> Result<(), &'static str> {
    let _guard = PT_LOCK.lock();
    let cr3 = kernel_cr3();
    if cr3 == 0 {
        return Err("kernel CR3 not initialized");
    }
    let flags = if enabled {
        PTE_PRESENT
    } else {
        PTE_PRESENT | PTE_NX
    };
    map_4k_in(cr3, AP_TRAMPOLINE_PHYS, AP_TRAMPOLINE_PHYS, flags)?;
    invlpg(AP_TRAMPOLINE_PHYS);
    Ok(())
}

/// Maps `size` bytes starting at physical address `phys` into `IOREMAP_BASE` as uncacheable
/// (`PTE_PRESENT | PTE_WRITABLE | PTE_PWT | PTE_PCD | PTE_NX`), returning the virtual address.
pub fn map_mmio_uc(phys: u64, size: usize) -> Result<u64, &'static str> {
    if size == 0 {
        return Err("MMIO mapping size is zero");
    }
    let _guard = PT_LOCK.lock();
    let cr3 = kernel_cr3();
    if cr3 == 0 {
        return Err("kernel CR3 not initialized");
    }

    let offset = phys & (PAGE_SIZE - 1);
    let phys_base = align_down(phys, PAGE_SIZE);
    let total_len = align_up(offset.saturating_add(size as u64), PAGE_SIZE);
    let ioremap_limit = (IOREMAP_BASE as u64).saturating_add(IOREMAP_SIZE as u64);

    let virt_base = IOREMAP_NEXT.fetch_add(total_len, Ordering::AcqRel);
    if virt_base.saturating_add(total_len) > ioremap_limit {
        return Err("IOREMAP window exhausted");
    }

    let flags = PTE_PRESENT | PTE_WRITABLE | PTE_PWT | PTE_PCD | PTE_NX;
    let mut off = 0u64;
    while off < total_len {
        let va = virt_base + off;
        let pa = phys_base + off;
        map_4k_in(cr3, va, pa, flags)?;
        invlpg(va);
        off += PAGE_SIZE;
    }

    Ok(virt_base + offset)
}

/// Builds strict 4 KiB W^X kernel page tables, switches `CR3`, and returns the number of
/// page-table pages allocated.
pub fn init(boot_info: &BootInfo) -> Result<usize, &'static str> {
    let k_vstart = addr_of!(__kernel_start) as u64;
    let k_pstart = KERNEL_PHYS_BASE;
    let k_end = addr_of!(__kernel_end) as u64;
    let k_phys_end = align_up(k_pstart.saturating_add(k_end - k_vstart), PAGE_SIZE);

    let text_start = addr_of!(__text_start) as u64;
    let text_end = addr_of!(__text_end) as u64;
    let rodata_start = addr_of!(__rodata_start) as u64;
    let rodata_end = addr_of!(__rodata_end) as u64;
    let data_start = addr_of!(__data_start) as u64;

    if text_start >= text_end || rodata_start >= rodata_end || data_start >= k_end {
        return Err("invalid kernel section boundaries");
    }

    // Seed early frame allocator from PVH RAM regions, reserving everything up to `k_phys_end`
    // (covers IVT/BDA/EBDA, PVH structures, AP trampoline/mailbox, .boot, and the kernel image),
    // plus the PVH modlist table and every boot module (initrd) so `alloc_frame` never overwrites them.
    {
        let mut fa = FRAME_ALLOC.lock();
        fa.seed(boot_info, k_phys_end);
        if boot_info.modlist_paddr != 0 && boot_info.nr_modules > 0 {
            let modlist_len = (boot_info.nr_modules as u64).saturating_mul(32);
            fa.reserve_range(boot_info.modlist_paddr, modlist_len);
            let mut idx = 0u32;
            while idx < boot_info.nr_modules {
                if let Some(m) = super::pvh::module_at(boot_info, idx) {
                    fa.reserve_range(m.paddr, m.size);
                }
                idx += 1;
            }
        }
    }
    PT_PAGES_ALLOCATED.store(0, Ordering::Relaxed);

    let pml4_phys = alloc_pt_frame()?;

    // 1. Direct map covering all usable RAM (plus at least 1 GiB for low BIOS/ACPI and any PVH
    //    modules), capped at 4 GiB, mapped RW+NX with 2 MiB huge pages.
    let mut max_end = BOOT_DIRECT_MAP_LIMIT;
    for r in boot_info.ram() {
        max_end = max_end.max(r.start.saturating_add(r.len));
    }
    if boot_info.rsdp_paddr != 0 {
        max_end = max_end.max(boot_info.rsdp_paddr.saturating_add(PAGE_SIZE));
    }
    let mut mod_idx = 0u32;
    while mod_idx < boot_info.nr_modules {
        if let Some(m) = super::pvh::module_at(boot_info, mod_idx) {
            max_end = max_end.max(m.paddr.saturating_add(m.size));
        }
        mod_idx += 1;
    }
    let dm_end = align_up(max_end, HUGE_PAGE_2M).min(MAX_DIRECT_MAP_BYTES);

    let mut pa = 0u64;
    while pa < dm_end {
        map_2m_in(
            pml4_phys,
            phys_to_virt(pa),
            pa,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX,
        )?;
        pa += HUGE_PAGE_2M;
    }

    // 2. Higher-half kernel: strict 4 KiB W^X per section.
    map_kernel_range_4k(pml4_phys, text_start, text_end, k_vstart, k_pstart, PTE_PRESENT)?;
    map_kernel_range_4k(
        pml4_phys,
        rodata_start,
        rodata_end,
        k_vstart,
        k_pstart,
        PTE_PRESENT | PTE_NX,
    )?;
    map_kernel_range_4k(
        pml4_phys,
        data_start,
        k_end,
        k_vstart,
        k_pstart,
        PTE_PRESENT | PTE_WRITABLE | PTE_NX,
    )?;

    // 3. Low identity map strictly for SMP AP bring-up (leaving page 0 unmapped):
    //    - 0x8000..0x9000: R+X trampoline code (BSP writes via direct map)
    //    - 0x9000..0xA000: RW+NX mailbox / boot parameters
    map_4k_in(pml4_phys, AP_TRAMPOLINE_PHYS, AP_TRAMPOLINE_PHYS, PTE_PRESENT)?;
    map_4k_in(
        pml4_phys,
        AP_MAILBOX_PHYS,
        AP_MAILBOX_PHYS,
        PTE_PRESENT | PTE_WRITABLE | PTE_NX,
    )?;

    // Ensure `CR0.WP` is set so ring-0 cannot accidentally write through R/O kernel pages.
    let cr0 = cpu::read_cr0() | (1 << 16);
    // SAFETY: enabling CR0.WP enforces write protection in ring 0 without altering mode.
    unsafe { cpu::write_cr0(cr0) };

    KERNEL_CR3.store(pml4_phys, Ordering::Release);
    DIRECT_MAP_END.store(dm_end, Ordering::Release);

    // SAFETY: `pml4_phys` maps the executing kernel (`.text` RX, `.rodata` R+NX, `.data`/`.bss`
    // RW+NX), the direct map (RW+NX), and the AP trampoline pages (`0x8000` RX, `0x9000` RW+NX).
    unsafe { cpu::write_cr3(pml4_phys) };

    // After switching CR3, the full direct map up to `dm_end` is active for future allocations.
    FRAME_ALLOC.lock().alloc_limit = dm_end;

    Ok(PT_PAGES_ALLOCATED.load(Ordering::Relaxed))
}

/// Adopts the bootloader-installed `CR3` and HHDM offset when booted via Limine, seeding the
/// frame allocator from `usable_regions` while reserving BIOS low memory and `reserve_ranges`.
pub fn adopt_limine_cr3(
    hhdm_offset: u64,
    usable_regions: &[RamRegion],
    reserve_ranges: &[(u64, u64)],
) -> Result<u64, &'static str> {
    if hhdm_offset == 0 || hhdm_offset < 0xFFFF_8000_0000_0000 {
        return Err("mmu: invalid Limine HHDM offset");
    }
    let cr3 = cpu::read_cr3() & PTE_ADDR_MASK;
    if cr3 == 0 {
        return Err("mmu: invalid active CR3 from Limine");
    }

    DIRECT_MAP_OFFSET.store(hhdm_offset, Ordering::Release);
    KERNEL_CR3.store(cr3, Ordering::Release);

    let mut max_end = BOOT_DIRECT_MAP_LIMIT;
    let mut temp_info = BootInfo {
        ram_regions: [RamRegion::default(); MAX_RAM_REGIONS],
        ram_region_count: 0,
        total_ram_bytes: 0,
        rsdp_paddr: 0,
        version: 3,
        nr_modules: 0,
        cmdline_paddr: 0,
        modlist_paddr: 0,
    };
    for r in usable_regions {
        if temp_info.ram_region_count < MAX_RAM_REGIONS && r.len > 0 {
            temp_info.ram_regions[temp_info.ram_region_count] = *r;
            temp_info.ram_region_count += 1;
            temp_info.total_ram_bytes = temp_info.total_ram_bytes.saturating_add(r.len);
            max_end = max_end.max(r.start.saturating_add(r.len));
        }
    }
    if temp_info.ram_region_count == 0 {
        return Err("mmu: no usable RAM regions from Limine");
    }
    let dm_end = align_up(max_end, HUGE_PAGE_2M).min(MAX_DIRECT_MAP_BYTES);
    DIRECT_MAP_END.store(dm_end, Ordering::Release);

    // Ensure `CR0.WP` is set so ring 0 respects read-only mappings.
    let cr0 = cpu::read_cr0() | (1 << 16);
    // SAFETY: enabling CR0.WP enforces write protection in ring 0 without changing mode.
    unsafe { cpu::write_cr0(cr0) };

    {
        let mut fa = FRAME_ALLOC.lock();
        // Reserve BIOS low memory (0..1 MiB) plus kernel/initrd/page-table ranges.
        fa.seed(&temp_info, 0x0010_0000);
        for &(start, len) in reserve_ranges {
            fa.reserve_range(start, len);
        }
        fa.alloc_limit = dm_end;
    }

    // Ensure BIOS BDA/EBDA (`0x40E`) and BIOS ROM (`0xE0000..0xFFFFF`, incl. RSDP) are mapped
    // in Limine's HHDM before ACPI discovery runs. (`FRAME_ALLOC` lock is already released.)
    ensure_hhdm_mapped(0, 0x0010_0000)?;

    Ok(cr3)
}
