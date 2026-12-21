//! Local APIC (xAPIC MMIO), legacy 8259 PIC masking, and IOAPIC register access.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::acpi;
use super::cpu;
use super::mmu;

/// IDT vector used for the per-CPU LAPIC timer interrupt.
pub const VEC_TIMER: u8 = 0x40;
/// IDT vector reserved for inter-processor reschedule IPIs.
pub const VEC_RESCHED: u8 = 0x41;
/// IDT vector used for the LAPIC spurious interrupt vector (must NOT send EOI).
pub const VEC_SPURIOUS: u8 = 0xFF;

/// LVT mask bit (bit 16).
pub const LVT_MASKED: u32 = 1 << 16;

const IA32_APIC_BASE_MSR: u32 = 0x1B;
const IA32_APIC_BASE_ENABLE: u64 = 1 << 11;

const LAPIC_REG_ID: usize = 0x020;
const LAPIC_REG_TPR: usize = 0x080;
const LAPIC_REG_EOI: usize = 0x0B0;
const LAPIC_REG_SVR: usize = 0x0F0;
const LAPIC_REG_ESR: usize = 0x280;
const LAPIC_REG_ICR_LOW: usize = 0x300;
const LAPIC_REG_ICR_HIGH: usize = 0x310;
const LAPIC_REG_LVT_TIMER: usize = 0x320;
const LAPIC_REG_LVT_THERMAL: usize = 0x330;
const LAPIC_REG_LVT_PERF: usize = 0x340;
const LAPIC_REG_LVT_LINT0: usize = 0x350;
const LAPIC_REG_LVT_LINT1: usize = 0x360;
const LAPIC_REG_LVT_ERROR: usize = 0x370;
const LAPIC_REG_TIMER_INIT: usize = 0x380;
const LAPIC_REG_TIMER_CURR: usize = 0x390;
const LAPIC_REG_TIMER_DIVIDE: usize = 0x3E0;

const SVR_APIC_ENABLE: u32 = 1 << 8;
const ICR_DELIVERY_PENDING: u32 = 1 << 12;
const ICR_LEVEL_ASSERT: u32 = 1 << 14;
const ICR_TRIGGER_LEVEL: u32 = 1 << 15;
const ICR_DELIVERY_INIT: u32 = 0b101 << 8;
const ICR_DELIVERY_STARTUP: u32 = 0b110 << 8;
const LVT_TIMER_ONESHOT: u32 = 0 << 17;

const IOAPIC_REGSEL: usize = 0x00;
const IOAPIC_IOWIN: usize = 0x10;

// Legacy 8259 PIC I/O ports.
const PIC1_CMD: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_CMD: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;
const IO_WAIT_PORT: u16 = 0x80;

static LAPIC_VIRT: AtomicU64 = AtomicU64::new(0);
static IOAPIC_VIRT: AtomicU64 = AtomicU64::new(0);
static IOAPIC_LOCK: AtomicBool = AtomicBool::new(false);

const PAGE_SIZE: usize = 4096;
const PAGE_MASK: u64 = 0xFFF;
const ICR_WAIT_SPINS: u32 = 1_000_000;

#[inline(always)]
fn io_wait() {
    // SAFETY: port 0x80 is the standard legacy POST scratch port used for short ISA I/O delays.
    unsafe { cpu::outb(IO_WAIT_PORT, 0) };
}

#[inline(always)]
fn lapic_base() -> u64 {
    LAPIC_VIRT.load(Ordering::Acquire)
}

#[inline(always)]
fn lapic_read(offset: usize) -> u32 {
    let base = lapic_base();
    debug_assert!(base != 0);
    // SAFETY: `LAPIC_VIRT` points to the uncacheable MMIO mapping of the 4 KiB xAPIC register
    // page created in `init_bsp`; all offsets are 16-byte aligned and within 0x000..0x400.
    unsafe { read_volatile((base as *const u8).add(offset).cast::<u32>()) }
}

#[inline(always)]
fn lapic_write(offset: usize, value: u32) {
    let base = lapic_base();
    debug_assert!(base != 0);
    // SAFETY: `LAPIC_VIRT` points to the uncacheable MMIO mapping of the 4 KiB xAPIC register
    // page created in `init_bsp`; all offsets are 16-byte aligned and within 0x000..0x400.
    unsafe { write_volatile((base as *mut u8).add(offset).cast::<u32>(), value) }
}

/// Remaps the legacy dual 8259 PICs to vectors `0x20..=0x2F` and masks all IRQ lines.
pub fn mask_pic_8259() {
    // SAFETY: programming legacy 8259 PIC ports in ring 0 cleanly disables legacy IRQ delivery
    // before enabling the Local APIC / IOAPIC.
    unsafe {
        // ICW1: start initialization sequence in cascade mode with ICW4.
        cpu::outb(PIC1_CMD, 0x11);
        io_wait();
        cpu::outb(PIC2_CMD, 0x11);
        io_wait();
        // ICW2: vector offsets (0x20 for master, 0x28 for slave).
        cpu::outb(PIC1_DATA, 0x20);
        io_wait();
        cpu::outb(PIC2_DATA, 0x28);
        io_wait();
        // ICW3: slave wired on IRQ2.
        cpu::outb(PIC1_DATA, 0x04);
        io_wait();
        cpu::outb(PIC2_DATA, 0x02);
        io_wait();
        // ICW4: 8086/88 mode.
        cpu::outb(PIC1_DATA, 0x01);
        io_wait();
        cpu::outb(PIC2_DATA, 0x01);
        io_wait();
        // OCW1: mask all lines on both controllers.
        cpu::outb(PIC1_DATA, 0xFF);
        io_wait();
        cpu::outb(PIC2_DATA, 0xFF);
        io_wait();
    }
}

fn enable_lapic_common() -> u8 {
    // SAFETY: `IA32_APIC_BASE_MSR` (0x1B) is architectural on x86_64; setting bit 11 ensures
    // the calling CPU's Local APIC is globally enabled without altering the physical base.
    unsafe {
        let msr = cpu::rdmsr(IA32_APIC_BASE_MSR);
        if (msr & IA32_APIC_BASE_ENABLE) == 0 {
            cpu::wrmsr(IA32_APIC_BASE_MSR, msr | IA32_APIC_BASE_ENABLE);
        }
    }

    // Mask all LVTs initially so no unexpected local interrupts arrive before handlers are armed.
    lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (VEC_TIMER as u32));
    lapic_write(LAPIC_REG_LVT_THERMAL, LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_PERF, LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_LINT0, LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_LINT1, LVT_MASKED);
    lapic_write(LAPIC_REG_LVT_ERROR, LVT_MASKED);

    // Clear Error Status Register (write 0 twice per Intel SDM Vol. 3A 10.5.3).
    lapic_write(LAPIC_REG_ESR, 0);
    lapic_write(LAPIC_REG_ESR, 0);

    // Accept all interrupt priorities and enable the APIC with the spurious vector.
    lapic_write(LAPIC_REG_TPR, 0);
    lapic_write(LAPIC_REG_SVR, SVR_APIC_ENABLE | (VEC_SPURIOUS as u32));

    id()
}

/// Maps the LAPIC (and IOAPIC, if present), masks the legacy 8259 PIC, enables the BSP's Local
/// APIC, and returns the BSP APIC ID.
pub fn init_bsp(madt: &acpi::MadtInfo) -> Result<u8, &'static str> {
    let lapic_page = madt.lapic_base & !PAGE_MASK;
    let lapic_off = madt.lapic_base & PAGE_MASK;
    let lapic_virt = mmu::map_mmio_uc(lapic_page, PAGE_SIZE)?;
    LAPIC_VIRT.store(lapic_virt + lapic_off, Ordering::Release);

    if madt.has_ioapic && madt.ioapic_base != 0 {
        let ioapic_page = madt.ioapic_base & !PAGE_MASK;
        let ioapic_off = madt.ioapic_base & PAGE_MASK;
        let ioapic_virt = mmu::map_mmio_uc(ioapic_page, PAGE_SIZE)?;
        IOAPIC_VIRT.store(ioapic_virt + ioapic_off, Ordering::Release);
    }

    mask_pic_8259();
    Ok(enable_lapic_common())
}

/// Enables the calling Application Processor's Local APIC using the mapping created by
/// [`init_bsp`] and returns its APIC ID.
pub fn init_ap() -> u8 {
    assert!(
        lapic_base() != 0,
        "apic::init_ap called before apic::init_bsp"
    );
    enable_lapic_common()
}

/// Returns the calling CPU's 8-bit xAPIC ID.
#[inline]
pub fn id() -> u8 {
    (lapic_read(LAPIC_REG_ID) >> 24) as u8
}

/// Signals End-Of-Interrupt to the calling CPU's Local APIC.
#[inline]
pub fn eoi() {
    lapic_write(LAPIC_REG_EOI, 0);
}

#[inline]
fn wait_icr_idle() {
    for _ in 0..ICR_WAIT_SPINS {
        if (lapic_read(LAPIC_REG_ICR_LOW) & ICR_DELIVERY_PENDING) == 0 {
            return;
        }
        cpu::pause();
    }
}

/// Sends an INIT assert IPI to `target_apic_id`.
pub fn send_init_ipi(target_apic_id: u8) {
    wait_icr_idle();
    lapic_write(LAPIC_REG_ICR_HIGH, (target_apic_id as u32) << 24);
    lapic_write(
        LAPIC_REG_ICR_LOW,
        ICR_DELIVERY_INIT | ICR_TRIGGER_LEVEL | ICR_LEVEL_ASSERT,
    );
    wait_icr_idle();
}

/// Sends a Startup IPI (SIPI) to `target_apic_id` starting at real-mode physical page
/// `(vector_page as u64) << 12`.
pub fn send_sipi(target_apic_id: u8, vector_page: u8) {
    wait_icr_idle();
    lapic_write(LAPIC_REG_ICR_HIGH, (target_apic_id as u32) << 24);
    lapic_write(
        LAPIC_REG_ICR_LOW,
        ICR_DELIVERY_STARTUP | (vector_page as u32),
    );
    wait_icr_idle();
}

/// Programs the Local APIC timer in one-shot mode.
pub fn timer_setup_oneshot(vec: u8, divide_cfg: u32, initial_count: u32) {
    lapic_write(LAPIC_REG_TIMER_DIVIDE, divide_cfg);
    lapic_write(LAPIC_REG_LVT_TIMER, (vec as u32) | LVT_TIMER_ONESHOT);
    lapic_write(LAPIC_REG_TIMER_INIT, initial_count);
}

/// Programs the Local APIC timer counter without enabling its IRQ (used during calibration).
pub(super) fn timer_start_masked(divide_cfg: u32, initial_count: u32) {
    lapic_write(LAPIC_REG_TIMER_DIVIDE, divide_cfg);
    lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (VEC_TIMER as u32));
    lapic_write(LAPIC_REG_TIMER_INIT, initial_count);
}

/// Stops and masks the Local APIC timer.
pub fn timer_mask() {
    lapic_write(LAPIC_REG_TIMER_INIT, 0);
    lapic_write(LAPIC_REG_LVT_TIMER, LVT_MASKED | (VEC_TIMER as u32));
}

/// Reads the Local APIC timer's current countdown value.
#[inline]
pub fn timer_current() -> u32 {
    lapic_read(LAPIC_REG_TIMER_CURR)
}

#[inline]
fn lock_ioapic() -> u64 {
    let flags = cpu::irq_save();
    while IOAPIC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        while IOAPIC_LOCK.load(Ordering::Relaxed) {
            cpu::pause();
        }
    }
    flags
}

#[inline]
fn unlock_ioapic(flags: u64) {
    IOAPIC_LOCK.store(false, Ordering::Release);
    cpu::irq_restore(flags);
}

/// Reads a 32-bit indirect IOAPIC register. Returns `0` if no IOAPIC was mapped.
pub fn ioapic_read(reg: u8) -> u32 {
    let base = IOAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return 0;
    }
    let flags = lock_ioapic();
    // SAFETY: `IOAPIC_VIRT` points to the uncacheable MMIO mapping of the IOAPIC register page,
    // and `IOAPIC_LOCK` serializes the indirect IOREGSEL/IOWIN register pair across CPUs.
    let val = unsafe {
        write_volatile((base as *mut u8).add(IOAPIC_REGSEL).cast::<u32>(), reg as u32);
        read_volatile((base as *const u8).add(IOAPIC_IOWIN).cast::<u32>())
    };
    unlock_ioapic(flags);
    val
}

/// Writes a 32-bit indirect IOAPIC register. No-op if no IOAPIC was mapped.
pub fn ioapic_write(reg: u8, val: u32) {
    let base = IOAPIC_VIRT.load(Ordering::Acquire);
    if base == 0 {
        return;
    }
    let flags = lock_ioapic();
    // SAFETY: `IOAPIC_VIRT` points to the uncacheable MMIO mapping of the IOAPIC register page,
    // and `IOAPIC_LOCK` serializes the indirect IOREGSEL/IOWIN register pair across CPUs.
    unsafe {
        write_volatile((base as *mut u8).add(IOAPIC_REGSEL).cast::<u32>(), reg as u32);
        write_volatile((base as *mut u8).add(IOAPIC_IOWIN).cast::<u32>(), val);
    }
    unlock_ioapic(flags);
}

/// Routes a legacy ISA IRQ line through the IOAPIC to `vector` on `dest_apic_id`, honoring
/// ACPI MADT Interrupt Source Overrides (ISOs) for GSI remapping, polarity, and trigger mode.
pub fn route_isa_irq(
    isa_irq: u8,
    vector: u8,
    dest_apic_id: u8,
    madt: &acpi::MadtInfo,
) -> Result<(), &'static str> {
    if !madt.has_ioapic || IOAPIC_VIRT.load(Ordering::Acquire) == 0 {
        return Err("apic: IOAPIC not present or not mapped");
    }

    let mut gsi = isa_irq as u32;
    let mut active_low = false;
    let mut level_triggered = false;

    for i in 0..madt.iso_count {
        let iso = madt.isos[i];
        if iso.bus_source == 0 && iso.irq_source == isa_irq {
            gsi = iso.gsi;
            active_low = (iso.flags & 0b11) == 0b11;
            level_triggered = ((iso.flags >> 2) & 0b11) == 0b11;
            break;
        }
    }

    if gsi < madt.ioapic_gsi_base {
        return Err("apic: ISO GSI below IOAPIC GSI base");
    }
    let pin = gsi - madt.ioapic_gsi_base;
    let max_redir = (ioapic_read(0x01) >> 16) & 0xFF;
    if pin > max_redir {
        return Err("apic: GSI exceeds IOAPIC MAXREDIR");
    }

    let mut low = vector as u32; // Fixed delivery, physical dest, unmasked (bit 16 = 0).
    if active_low {
        low |= 1 << 13;
    }
    if level_triggered {
        low |= 1 << 15;
    }
    let high = (dest_apic_id as u32) << 24;

    let reg_low = (0x10 + pin * 2) as u8;
    // Write destination (high dword) before unmasking (low dword).
    ioapic_write(reg_low + 1, high);
    ioapic_write(reg_low, low);
    Ok(())
}
