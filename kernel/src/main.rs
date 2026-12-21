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
#[cfg(target_arch = "x86_64")]
mod proc {
    #[allow(dead_code)]
    pub mod elf;
    #[allow(dead_code)]
    pub mod usercopy;
}
#[cfg(target_arch = "aarch64")]
mod random;
#[cfg(target_arch = "aarch64")]
mod sched;
#[cfg(target_arch = "aarch64")]
mod smp;
#[cfg(target_arch = "aarch64")]
mod sync;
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

/// Rust entry point on the boot CPU for `x86_64` (Phase 2 bring-up and self-tests).
#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
pub extern "C" fn kmain_x86_64(boot_info_phys: u64) -> ! {
    use arch::x86_64::{
        acpi, apic, context, cpu, fpu, mmu, pci, percpu, pvh, smp, syscall as arch_syscall, timer,
        uart16550,
    };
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

    let fail = |stage: &str, err: &str| -> ! {
        uart16550::write_fmt(format_args!("x86_64: FAILED at {stage}: {err}\n"));
        cpu::hlt_forever()
    };

    // 1. Parse PVH boot info and memory map.
    let boot_info = match pvh::parse(boot_info_phys) {
        Ok(info) => info,
        Err(e) => fail("pvh::parse", e),
    };
    uart16550::write_fmt(format_args!(
        "x86_64: pvh v={} ram_regions={} total_ram={} MiB rsdp={:#x}\n",
        boot_info.version,
        boot_info.ram_region_count,
        boot_info.total_ram_bytes / (1024 * 1024),
        boot_info.rsdp_paddr
    ));
    for r in boot_info.ram() {
        uart16550::write_fmt(format_args!(
            "x86_64:   ram {:#x}..{:#x} ({} KiB)\n",
            r.start,
            r.start.saturating_add(r.len),
            r.len / 1024
        ));
    }

    // 2. Replace boot huge-page tables with strict 4 KiB W^X kernel page tables.
    let kernel_pages = match mmu::init(&boot_info) {
        Ok(pages) => pages,
        Err(e) => fail("mmu::init", e),
    };
    uart16550::write_fmt(format_args!(
        "x86_64: mmu 4K W^X active (kernel_pages={kernel_pages} cr3={:#x})\n",
        mmu::kernel_cr3()
    ));

    // 3. Parse ACPI MADT for LAPIC/IOAPIC/CPU discovery.
    let madt = match acpi::parse(boot_info.rsdp_paddr) {
        Ok(info) => info,
        Err(e) => fail("acpi::parse", e),
    };
    uart16550::write_fmt(format_args!(
        "x86_64: acpi madt lapic={:#x} ioapic={:#x} (present={}) cpus={} ids={:?}\n",
        madt.lapic_base,
        madt.ioapic_base,
        madt.has_ioapic,
        madt.cpu_count,
        &madt.apic_ids[..madt.cpu_count]
    ));

    // 4. Mask legacy 8259 PIC and initialize BSP LAPIC/IOAPIC.
    let bsp_apic_id = match apic::init_bsp(&madt) {
        Ok(id) => id,
        Err(e) => fail("apic::init_bsp", e),
    };
    uart16550::write_fmt(format_args!("x86_64: apic ready (bsp_apic_id={bsp_apic_id})\n"));

    // 5. Enable x87/SSE/FXSR control bits.
    let fpu_info = fpu::init();
    uart16550::write_fmt(format_args!(
        "x86_64: fpu ready (fxsr={} sse={} xsave={})\n",
        fpu_info.has_fxsr, fpu_info.has_sse, fpu_info.has_xsave
    ));

    // 6. Calibrate LAPIC timer via PIT ch2 and verify a tickless one-shot IRQ.
    let ticks_per_ms = match timer::calibrate() {
        Ok(t) => t,
        Err(e) => fail("timer::calibrate", e),
    };
    let elapsed_irqs = match timer::wait_oneshot_test(20) {
        Ok(n) => n,
        Err(e) => fail("timer::wait_oneshot_test", e),
    };
    uart16550::write_fmt(format_args!(
        "x86_64: timer oneshot fired (ticks_per_ms={ticks_per_ms} irqs={elapsed_irqs})\n"
    ));

    // 7. Verify cooperative callee-saved context switch round-trip.
    if let Err(e) = context::self_test() {
        fail("context::self_test", e);
    }
    uart16550::write_str("x86_64: context switch ok\n");

    // 8. Bring up Application Processors via INIT-SIPI-SIPI.
    let online = smp::bring_up(&madt, bsp_apic_id);
    uart16550::write_fmt(format_args!(
        "x86_64: smp online cpus={online}/{}\n",
        madt.cpu_count
    ));

    uart16550::write_str("vibeOS x86_64: phase2 ok\n");

    // 9. Initialize BSP per-CPU GS state and syscall MSRs (EFER.SCE, STAR, LSTAR, SFMASK).
    percpu::init_bsp(bsp_apic_id as u32);
    arch_syscall::init();
    uart16550::write_str("x86_64: syscall msr ready\n");

    // 10. Validate usercopy canonical lower-half bounds checks and SMAP detection.
    if let Err(e) = proc::usercopy::x86_64_self_test() {
        fail("proc::usercopy::x86_64_self_test", e);
    }
    uart16550::write_str("x86_64: usercopy check ok\n");

    // 11. Validate EM_X86_64 ELF64 header, W^X, bounds, and overlap checks.
    if let Err(e) = proc::elf::x86_64_self_test() {
        fail("proc::elf::x86_64_self_test", e);
    }
    uart16550::write_str("x86_64: elf em_x86_64 ok\n");

    // 12. Execute real Ring-3 code invoking syscall/swapgs/sysretq and return to Ring-0.
    if let Err(e) = arch_syscall::ring3_self_test() {
        fail("arch_syscall::ring3_self_test", e);
    }
    uart16550::write_str("x86_64: ring3 syscall ok\n");

    uart16550::write_str("vibeOS x86_64: phase3 ok\n");

    // 13. Confirm all online CPUs (BSP + APs) completed per-CPU GDT/TSS/GS/syscall init.
    let ring3_cpus = smp::ring3_ready_cpus();
    let online_cpus = smp::online_cpus();
    if ring3_cpus != online_cpus {
        fail(
            "smp::ring3_ready_cpus",
            "not all online CPUs initialized percpu+syscall",
        );
    }
    uart16550::write_fmt(format_args!(
        "x86_64: apic/smp percpu+syscall ready (cpus={ring3_cpus}/{online_cpus})\n"
    ));

    // 14. Prove ring-0 #PF recovery on unmapped usercopy via IDT vector 14 fixup table.
    if let Err(e) = proc::usercopy::x86_64_fault_fixup_self_test() {
        fail("proc::usercopy::x86_64_fault_fixup_self_test", e);
    }
    uart16550::write_str("x86_64: usercopy #pf fixup ok\n");

    // 15. Build, parse, and execute a strict W^X 2-segment EM_X86_64 ELF64 binary in Ring-3.
    let mut elf_buf = [0u8; 0x2100];
    let elf_len = match proc::elf::build_ring3_smoke_elf(&mut elf_buf) {
        Ok(n) => n,
        Err(e) => fail("proc::elf::build_ring3_smoke_elf", e),
    };
    let img = match proc::elf::parse_x86_64(&elf_buf[..elf_len]) {
        Ok(i) => i,
        Err(e) => fail("proc::elf::parse_x86_64", e),
    };
    let ring3_segs: [arch_syscall::Ring3Segment<'_>; proc::elf::MAX_X86_64_SEGS] =
        core::array::from_fn(|i| {
            if i < img.seg_count {
                let s = &img.segs[i];
                arch_syscall::Ring3Segment {
                    vaddr: s.vaddr,
                    memsz: s.memsz,
                    data: &elf_buf[s.file_off..s.file_off + s.filesz],
                    writable: s.is_writable(),
                    executable: s.is_executable(),
                }
            } else {
                arch_syscall::Ring3Segment {
                    vaddr: 0,
                    memsz: 0,
                    data: &[],
                    writable: false,
                    executable: false,
                }
            }
        });
    const ELF_SMOKE_STACK_TOP: u64 = 0x0000_0080_0040_4000;
    match arch_syscall::exec_ring3_segments(
        img.entry,
        &ring3_segs[..img.seg_count],
        ELF_SMOKE_STACK_TOP,
        proc::elf::SMOKE_EXPECTED_EXIT,
    ) {
        Ok(code) if code == proc::elf::SMOKE_EXPECTED_EXIT => {
            uart16550::write_fmt(format_args!(
                "x86_64: elf64 ring3 exec ok (exit={code})\n"
            ));
        }
        Ok(_) => fail("arch_syscall::exec_ring3_segments", "unexpected exit code"),
        Err(e) => fail("arch_syscall::exec_ring3_segments", e),
    }

    // 16. Enumerate PCI devices (MCFG ECAM / legacy 0xCF8) and probe modern VirtIO-PCI devices.
    let pci_summary = match pci::probe_and_log(boot_info.rsdp_paddr) {
        Ok(s) => s,
        Err(e) => fail("pci::probe_and_log", e),
    };
    uart16550::write_fmt(format_args!(
        "x86_64: pci scan ok (total={} virtio={} ecam={})\n",
        pci_summary.total_devs, pci_summary.virtio_devs, pci_summary.ecam
    ));
    if pci_summary.virtio_devs < 1 {
        fail("pci::probe_and_log", "expected at least 1 VirtIO-PCI device");
    }
    uart16550::write_fmt(format_args!(
        "x86_64: virtio-pci probe ok (virtio={} rng={} gpu={} ecam={})\n",
        pci_summary.virtio_devs, pci_summary.virtio_rng, pci_summary.virtio_gpu, pci_summary.ecam
    ));

    uart16550::write_str("vibeOS x86_64: phase4 ok\n");
    uart16550::write_str("x86_64: entering idle hlt loop\n");

    loop {
        cpu::hlt();
    }
}
