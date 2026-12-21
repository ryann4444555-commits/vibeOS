//! Panic handler: report, stop the other CPUs, power off.

#[cfg(target_arch = "aarch64")]
use core::panic::PanicInfo;
#[cfg(target_arch = "aarch64")]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(target_arch = "aarch64")]
use crate::arch::{cpu, psci};
#[cfg(target_arch = "aarch64")]
use crate::console::panic_write;
#[cfg(target_arch = "aarch64")]
use crate::irq::{self, Ipi};
#[cfg(target_arch = "aarch64")]
use crate::percpu;

#[cfg(target_arch = "aarch64")]
const NONE: usize = usize::MAX;
#[cfg(target_arch = "aarch64")]
static PANIC_CPU: AtomicUsize = AtomicUsize::new(NONE);

#[cfg(target_arch = "aarch64")]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    cpu::irq_disable();
    let me = percpu::id();
    if let Err(owner) = PANIC_CPU.compare_exchange(NONE, me, Ordering::AcqRel, Ordering::Acquire) {
        if owner == me {
            panic_write(format_args!(
                "\nnested panic: {}\nVIBEOS-PANIC\n",
                info.message()
            ));
            psci::system_off();
        }
        // Another CPU is already reporting; get out of its way.
        cpu::halt();
    }
    if crate::arch::gic::try_get().is_some() {
        for c in percpu::online_cpus().filter(|c| c.id() != me) {
            irq::send_ipi(c.id(), Ipi::Stop);
        }
    }
    panic_write(format_args!("\n!!! KERNEL PANIC on cpu{me}"));
    if let Some(loc) = info.location() {
        panic_write(format_args!(
            " at {}:{}:{}",
            loc.file(),
            loc.line(),
            loc.column()
        ));
    }
    panic_write(format_args!("\n{}\n", info.message()));
    crate::test::on_panic();
    panic_write(format_args!("VIBEOS-PANIC\n"));
    psci::system_off()
}

#[cfg(target_arch = "x86_64")]
mod x86_64_panic {
    use core::panic::PanicInfo;
    use core::sync::atomic::{AtomicBool, Ordering};

    use crate::arch::x86_64::{cpu, uart16550};

    static PANICKED: AtomicBool = AtomicBool::new(false);

    #[panic_handler]
    fn panic(info: &PanicInfo) -> ! {
        cpu::cli();
        if PANICKED.swap(true, Ordering::AcqRel) {
            uart16550::emergency_write_fmt(format_args!(
                "\nnested panic: {}\nVIBEOS-PANIC\n",
                info.message()
            ));
            cpu::hlt_forever();
        }
        uart16550::emergency_write_fmt(format_args!("\n!!! KERNEL PANIC"));
        if let Some(loc) = info.location() {
            uart16550::emergency_write_fmt(format_args!(
                " at {}:{}:{}",
                loc.file(),
                loc.line(),
                loc.column()
            ));
        }
        uart16550::emergency_write_fmt(format_args!("\n{}\nVIBEOS-PANIC\n", info.message()));
        cpu::hlt_forever()
    }
}
