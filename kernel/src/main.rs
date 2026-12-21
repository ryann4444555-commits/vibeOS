//! vibeOS kernel.
//!
//! Boot path (boot CPU): `arch::boot` (asm) -> [`kmain`]: clock, per-CPU, device tree, console,
//! memory, interrupts, timer, PSCI, scheduler; then the `init` thread runs the ordered late-init
//! stages in [`init::LATE_INIT`] (SMP, drivers, processes...).

#![no_std]
#![no_main]
// Much of the kernel is API surface for subsystems that are not written yet (processes,
// drivers); unused items are expected until they land.
#![allow(dead_code)]

#[cfg(target_arch = "aarch64")]
extern crate alloc;

mod arch;
#[cfg(target_arch = "aarch64")]
mod bootargs;
#[cfg(target_arch = "aarch64")]
mod console;
#[cfg(target_arch = "aarch64")]
mod drivers;
#[cfg(target_arch = "aarch64")]
mod dtb;
#[cfg(target_arch = "aarch64")]
mod fs;
#[cfg(target_arch = "aarch64")]
mod init;
#[cfg(target_arch = "aarch64")]
mod irq;
#[cfg(target_arch = "aarch64")]
mod mm;
#[cfg(target_arch = "x86_64")]
mod mm {
    #[allow(dead_code)]
    pub mod layout;
}
#[cfg(target_arch = "aarch64")]
mod net;
#[cfg(target_arch = "aarch64")]
mod object;
mod panic;
#[cfg(target_arch = "aarch64")]
mod percpu;
#[cfg(target_arch = "aarch64")]
mod proc;
#[cfg(target_arch = "aarch64")]
mod random;
#[cfg(target_arch = "aarch64")]
mod sched;
#[cfg(target_arch = "aarch64")]
mod smp;
#[cfg(target_arch = "aarch64")]
mod sync;
#[cfg(target_arch = "aarch64")]
mod syscall;
#[cfg(target_arch = "aarch64")]
mod test;
#[cfg(target_arch = "aarch64")]
mod time;

#[cfg(target_arch = "aarch64")]
use arch::{cpu, psci};
#[cfg(target_arch = "aarch64")]
use mm::layout::DIRECT_MAP_BASE;

/// Rust entry point on the boot CPU, MMU on (boot page tables), IRQs masked.
#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
extern "C" fn kmain(dtb_pa: usize, kernel_pa: usize, entry_ticks: u64, entry_el: u64) -> ! {
    time::early_init(entry_ticks);
    percpu::init_slot(0, cpu::mpidr());

    // SAFETY: the boot page tables map the 1 GiB block holding the DTB through the direct map;
    // the blob is reserved from the frame allocator and never modified.
    let fdt = unsafe { dtb::init((DIRECT_MAP_BASE + dtb_pa) as *const u8) };
    console::early_init(fdt.as_ref().ok().copied());
    let fdt = fdt.unwrap_or_else(|e| panic!("invalid device tree at {dtb_pa:#x}: {e:?}"));
    bootargs::init(fdt.bootargs());
    if bootargs::has("debug") {
        console::set_max_level(console::Level::Debug);
    }
    info!(
        "vibeOS: entered at EL{}, kernel at {:#x}, DTB at {:#x}, bootargs \"{}\"",
        entry_el,
        kernel_pa,
        dtb_pa,
        bootargs::get()
    );
    // The virtual counter starts near 0 when QEMU starts the VM (TCG and HVF), so raw values
    // are times since power-on; the UEFI loader records when it started.
    if let Some(t) = fdt
        .chosen()
        .and_then(|c| c.prop_u64("vibeos,loader-ticks"))
        .filter(|&t| t <= entry_ticks)
    {
        let ms = |ticks: u64| ticks * 1000 / time::frequency().max(1);
        info!(
            "boot: UEFI firmware {} ms, loader {} ms (kernel entered {} ms after power-on)",
            ms(t),
            ms(entry_ticks - t),
            ms(entry_ticks)
        );
    }

    mm::init(fdt, kernel_pa);
    proc::usercopy::init();
    if cpu::enable_dit(bootargs::has("nodit")) {
        info!("cpu: data-independent timing (PSTATE.DIT) on for the kernel and user threads");
    }
    irq::init(fdt);
    time::timer::init(fdt);
    if !psci::init(fdt) {
        warn!("no PSCI node: power off / SMP unavailable");
    }
    info!(
        "cpu0: MIDR {:#x}, timer {} Hz, PSCI via {}",
        cpu::midr(),
        time::frequency(),
        psci::conduit_name()
    );

    let boot_cpu = percpu::get(0);
    sched::init_cpu(boot_cpu, None);
    percpu::mark_online(boot_cpu);
    sched::start();
    sched::spawn("init", init::init_thread_main).expect("cannot spawn init thread");
    info!(
        "sched: scheduler running ({} us after kernel entry)",
        time::now_ns() / 1000
    );
    sched::idle_loop()
}

#[cfg(target_arch = "x86_64")]
fn read_cpu_brand(buf: &mut [u8; 48]) -> Option<&str> {
    let max_ext = arch::x86_64::cpu::cpuid(0x8000_0000, 0).eax;
    if max_ext < 0x8000_0004 {
        return None;
    }
    for i in 0..3u32 {
        let leaf = arch::x86_64::cpu::cpuid(0x8000_0002 + i, 0);
        let base = (i as usize) * 16;
        buf[base..base + 4].copy_from_slice(&leaf.eax.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&leaf.ebx.to_le_bytes());
        buf[base + 8..base + 12].copy_from_slice(&leaf.ecx.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&leaf.edx.to_le_bytes());
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).ok().map(str::trim)
}

/// Rust entry point on the boot CPU for `x86_64` (Phase 1: long mode active in higher half).
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn kmain_x86_64(boot_info_phys: u64) -> ! {
    use arch::x86_64::{cpu, uart16550};
    use mm::layout::{DIRECT_MAP_BASE, KERNEL_VBASE, USER_END};

    arch::x86_64::early_init();

    uart16550::write_str("vibeOS x86_64: kmain reached\n");

    let max_basic = cpu::cpuid(0, 0).eax;
    let vendor_bytes = cpu::cpu_vendor();
    let vendor = core::str::from_utf8(&vendor_bytes).unwrap_or("unknown");
    uart16550::write_fmt(format_args!(
        "x86_64: cpu vendor=\"{vendor}\" max_leaf={max_basic:#x}\n"
    ));

    let mut brand_buf = [0u8; 48];
    if let Some(brand) = read_cpu_brand(&mut brand_buf)
        && !brand.is_empty()
    {
        uart16550::write_fmt(format_args!("x86_64: cpu brand=\"{brand}\"\n"));
    }

    if max_basic >= 1 {
        let leaf1 = cpu::cpuid(1, 0);
        uart16550::write_fmt(format_args!(
            "x86_64: cpuid(1) sig={:#x} ecx={:#x} edx={:#x}\n",
            leaf1.eax, leaf1.ecx, leaf1.edx
        ));
    }

    let max_ext = cpu::cpuid(0x8000_0000, 0).eax;
    if max_ext >= 0x8000_0001 {
        let ext1 = cpu::cpuid(0x8000_0001, 0);
        let nx = ext1.edx & (1 << 20) != 0;
        let lm = ext1.edx & (1 << 29) != 0;
        uart16550::write_fmt(format_args!(
            "x86_64: cpuid(0x80000001) lm={lm} nx={nx} edx={:#x}\n",
            ext1.edx
        ));
    }

    uart16550::write_fmt(format_args!(
        "x86_64: PVH hvm_start_info phys={boot_info_phys:#x}\n"
    ));
    uart16550::write_fmt(format_args!(
        "x86_64: layout user_end={USER_END:#x} direct_map={DIRECT_MAP_BASE:#x} kernel_vbase={KERNEL_VBASE:#x}\n"
    ));
    uart16550::write_str("x86_64: GDT/TSS and IDT ready (vectors 0..=31, IST1 #DF)\n");
    uart16550::write_str("x86_64: entering idle hlt loop\n");

    loop {
        cpu::hlt();
    }
}
