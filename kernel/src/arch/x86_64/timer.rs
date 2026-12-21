//! Tickless one-shot Local APIC timer calibrated once against PIT channel 2.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use super::apic;
use super::cpu;
use super::idt;

const PIT_CH2_DATA: u16 = 0x42;
const PIT_CMD: u16 = 0x43;
const PIT_CH2_GATE_PORT: u16 = 0x61;

const PIT_GATE_ENABLE: u8 = 1 << 0;
const PIT_SPEAKER_ENABLE: u8 = 1 << 1;
const PIT_OUT2_STATUS: u8 = 1 << 5;

const PIT_HZ: u64 = 1_193_182;
const CALIBRATION_MS: u64 = 10;
const PIT_CALIBRATION_COUNT: u16 = ((PIT_HZ * CALIBRATION_MS) / 1000) as u16;
const PIT_CMD_CH2_ONESHOT: u8 = 0xB0; // Channel 2, lobyte/hibyte, mode 0, binary.

const LAPIC_DIVIDE_16: u32 = 0x3;
const CALIBRATION_MAX_SPINS: u64 = 100_000_000;

static TICKS_PER_MS: AtomicU64 = AtomicU64::new(0);
static IRQ_COUNT: AtomicU64 = AtomicU64::new(0);

fn timer_irq_handler() {
    IRQ_COUNT.fetch_add(1, Ordering::Relaxed);
    apic::eoi();
}

fn spurious_irq_handler() {
    // Spurious interrupts must NOT send EOI (Intel SDM Vol. 3A 10.9).
}

/// Calibrates the calling CPU's Local APIC timer against PIT channel 2 (~10 ms one-shot window),
/// registers the timer and spurious IRQ handlers in the IDT, and returns measured ticks per ms.
pub fn calibrate() -> Result<u64, &'static str> {
    idt::register_irq_handler(apic::VEC_TIMER, timer_irq_handler);
    idt::register_irq_handler(apic::VEC_SPURIOUS, spurious_irq_handler);

    // Ensure maskable interrupts are off while running the one-shot calibration window.
    let saved_flags = cpu::irq_save();

    let mut finished = false;
    let end_count: u32;

    // SAFETY: accessing legacy PIT channel 2 control/data/gate ports (0x42, 0x43, 0x61) in ring 0.
    // Speaker output (bit 1 of port 0x61) is kept cleared so no tone is emitted.
    unsafe {
        // Gate off and speaker off.
        let gate = cpu::inb(PIT_CH2_GATE_PORT) & !(PIT_GATE_ENABLE | PIT_SPEAKER_ENABLE);
        cpu::outb(PIT_CH2_GATE_PORT, gate);

        // Configure channel 2 for mode 0 (one-shot terminal count), lobyte/hibyte.
        cpu::outb(PIT_CMD, PIT_CMD_CH2_ONESHOT);
        cpu::outb(PIT_CH2_DATA, (PIT_CALIBRATION_COUNT & 0xFF) as u8);
        cpu::outb(PIT_CH2_DATA, (PIT_CALIBRATION_COUNT >> 8) as u8);

        // Start LAPIC timer counting down from u32::MAX with IRQ masked.
        apic::timer_start_masked(LAPIC_DIVIDE_16, u32::MAX);

        // Enable GATE2 (speaker remains disabled) to begin the PIT countdown.
        cpu::outb(PIT_CH2_GATE_PORT, gate | PIT_GATE_ENABLE);

        for _ in 0..CALIBRATION_MAX_SPINS {
            if (cpu::inb(PIT_CH2_GATE_PORT) & PIT_OUT2_STATUS) != 0 {
                finished = true;
                break;
            }
            cpu::pause();
        }

        end_count = apic::timer_current();
        apic::timer_mask();

        // Disable GATE2 again after calibration completes.
        cpu::outb(PIT_CH2_GATE_PORT, gate);
    }

    cpu::irq_restore(saved_flags);

    if !finished {
        return Err("timer: PIT channel 2 calibration timed out");
    }

    let elapsed_ticks = u32::MAX.wrapping_sub(end_count) as u64;
    let ticks_per_ms = elapsed_ticks / CALIBRATION_MS;
    if ticks_per_ms == 0 {
        return Err("timer: LAPIC timer calibration measured 0 ticks/ms");
    }

    TICKS_PER_MS.store(ticks_per_ms, Ordering::Release);
    Ok(ticks_per_ms)
}

/// Arms the calling CPU's Local APIC timer for a single interrupt after `ms` milliseconds
/// (clamped to `u32::MAX` timer ticks).
pub fn arm_oneshot_ms(ms: u64) {
    let tpm = TICKS_PER_MS.load(Ordering::Acquire);
    if tpm == 0 {
        return;
    }
    let ticks = tpm.saturating_mul(ms).clamp(1, u32::MAX as u64) as u32;
    apic::timer_setup_oneshot(apic::VEC_TIMER, LAPIC_DIVIDE_16, ticks);
}

/// Returns the total number of LAPIC timer interrupts handled so far.
#[inline]
pub fn irq_count() -> u64 {
    IRQ_COUNT.load(Ordering::Acquire)
}

/// Arms a one-shot timer for `ms` milliseconds and sleeps in `sti; hlt` until it fires.
///
/// Leaves `RFLAGS.IF` **cleared** (`cli`) on return so subsequent early-boot steps (context
/// switch self-test, SMP bring-up) run with maskable interrupts disabled.
pub fn wait_oneshot_test(ms: u64) -> Result<u64, &'static str> {
    if TICKS_PER_MS.load(Ordering::Acquire) == 0 {
        return Err("timer: wait_oneshot_test called before calibrate()");
    }

    cpu::cli();
    let baseline = irq_count();
    arm_oneshot_ms(ms);

    let mut fired = false;
    for _ in 0..64 {
        if irq_count() > baseline {
            fired = true;
            break;
        }
        // SAFETY: IF is clear before this block; x86_64 guarantees `sti` takes effect after the
        // immediately following `hlt`, making the sleep atomic with respect to the armed timer IRQ.
        unsafe {
            asm!("sti", "hlt", options(nomem, nostack));
        }
        cpu::cli();
    }

    apic::timer_mask();

    if !fired {
        return Err("timer: one-shot interrupt did not fire");
    }
    Ok(irq_count() - baseline)
}
