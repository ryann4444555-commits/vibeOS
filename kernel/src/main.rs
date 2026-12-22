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

#[cfg(target_arch = "x86_64")]
fn write_both(s: &str) {
    use arch::x86_64::{fbcon, uart16550};
    uart16550::write_str(s);
    if fbcon::is_ready() {
        fbcon::write_str(s);
    }
}

#[cfg(target_arch = "x86_64")]
fn write_both_byte(b: u8) {
    use arch::x86_64::{fbcon, uart16550};
    uart16550::write_byte(b);
    if fbcon::is_ready() {
        fbcon::write_byte(b);
    }
}

#[cfg(target_arch = "x86_64")]
fn write_both_fmt(args: core::fmt::Arguments<'_>) {
    use arch::x86_64::{fbcon, uart16550};
    uart16550::write_fmt(args);
    if fbcon::is_ready() {
        fbcon::write_fmt(args);
    }
}

#[cfg(target_arch = "x86_64")]
fn write_hex_bytes_both(bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        write_both_byte(HEX[(b >> 4) as usize]);
        write_both_byte(HEX[(b & 0x0F) as usize]);
    }
}

#[cfg(target_arch = "x86_64")]
fn read_input_byte_irq_wait() -> u8 {
    use arch::x86_64::{cpu, ps2, uart16550};
    loop {
        cpu::cli();
        if let Some(b) = uart16550::try_read_byte() {
            return b;
        }
        if let Some(b) = ps2::try_read_byte() {
            return b;
        }
        // SAFETY: `sti; hlt` executes atomically on x86_64 (the interrupt shadow covers `hlt`),
        // preventing any lost wakeup between polling both RX rings and halting.
        unsafe {
            core::arch::asm!("sti", "hlt", options(nomem, nostack));
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn write_hex_bytes(bytes: &[u8]) {
    use arch::x86_64::uart16550;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in bytes {
        uart16550::write_byte(HEX[(b >> 4) as usize]);
        uart16550::write_byte(HEX[(b & 0x0F) as usize]);
    }
}

#[cfg(target_arch = "x86_64")]
fn run_initrd_elf(
    img_bytes: &[u8],
    path: &str,
    pid: u64,
    expected_exit: i64,
) -> Result<(), &'static str> {
    use arch::x86_64::syscall as arch_syscall;

    let elf_bytes = proc::elf::find_in_image(img_bytes, path)?;
    let parsed = proc::elf::parse_x86_64(elf_bytes)?;
    let ring3_segs: [arch_syscall::Ring3Segment<'_>; proc::elf::MAX_X86_64_SEGS] =
        core::array::from_fn(|i| {
            if i < parsed.seg_count {
                let s = &parsed.segs[i];
                arch_syscall::Ring3Segment {
                    vaddr: s.vaddr,
                    memsz: s.memsz,
                    data: &elf_bytes[s.file_off..s.file_off + s.filesz],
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
    const USER_STACK_TOP: u64 = 0x0000_0000_0080_0000;
    let exit_code = arch_syscall::exec_elf_in_pml4(
        parsed.entry,
        &ring3_segs[..parsed.seg_count],
        USER_STACK_TOP,
        pid,
        path.as_bytes(),
    )?;
    if exit_code != expected_exit {
        return Err("unexpected initrd ELF exit code");
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn x86_64_serial_shell(cpu_brand: &str, total_ram_mib: u64) -> ! {
    use arch::x86_64::{cpu, mmu, pci, ps2, smp};

    write_both("x86_64: entering interactive shell\n");
    write_both("vibeOS> ");

    let mut line = [0u8; 64];
    let mut len = 0usize;
    let mut last_was_cr = false;

    loop {
        let b = read_input_byte_irq_wait();
        if b == b'\n' && last_was_cr {
            last_was_cr = false;
            continue;
        }
        last_was_cr = b == b'\r';

        match b {
            b'\r' | b'\n' => {
                write_both("\n");
                let cmd = line[..len].trim_ascii();
                match cmd {
                    b"" => {}
                    b"help" => {
                        write_both("commands: help info cpus mem pci rng gpu halt poweroff\n");
                    }
                    b"info" => match pci::last_summary() {
                        Some(s) => write_both_fmt(format_args!(
                            "vibeOS x86_64 phase7 arch=x86_64 cpu=\"{cpu_brand}\" gpu_fb={} ({}x{}) ps2_keys={}\n",
                            s.gpu_fb_ok,
                            s.gpu_fb_width,
                            s.gpu_fb_height,
                            ps2::key_count()
                        )),
                        None => write_both_fmt(format_args!(
                            "vibeOS x86_64 phase7 arch=x86_64 cpu=\"{cpu_brand}\" ram={total_ram_mib}MiB ps2_keys={}\n",
                            ps2::key_count()
                        )),
                    },
                    b"cpus" => {
                        write_both_fmt(format_args!(
                            "cpus: online={} ring3_ready={}\n",
                            smp::online_cpus(),
                            smp::ring3_ready_cpus()
                        ));
                    }
                    b"mem" => {
                        let free_frames = mmu::free_frames_approx();
                        write_both_fmt(format_args!(
                            "mem: total_ram={total_ram_mib} MiB free_frames={free_frames} ({} KiB)\n",
                            free_frames.saturating_mul(4)
                        ));
                    }
                    b"pci" => match pci::last_summary() {
                        Some(s) => write_both_fmt(format_args!(
                            "pci: total={} virtio={} rng={} gpu={} ecam={}\n",
                            s.total_devs, s.virtio_devs, s.virtio_rng, s.virtio_gpu, s.ecam
                        )),
                        None => write_both("pci: no summary\n"),
                    },
                    b"rng" => match pci::last_summary() {
                        Some(s) if s.rng_ok && s.rng_bytes_len > 0 => {
                            let n = s.rng_bytes_len.min(s.rng_sample.len());
                            write_both_fmt(format_args!("rng: {n} bytes "));
                            write_hex_bytes_both(&s.rng_sample[..n]);
                            write_both("\n");
                        }
                        _ => write_both("rng: unavailable\n"),
                    },
                    b"gpu" => match pci::last_summary() {
                        Some(s) if s.gpu_ok => {
                            write_both_fmt(format_args!(
                                "gpu: {}x{} fb_ok={} fb={}x{}\n",
                                s.gpu_width,
                                s.gpu_height,
                                s.gpu_fb_ok,
                                s.gpu_fb_width,
                                s.gpu_fb_height
                            ));
                        }
                        _ => write_both("gpu: unavailable\n"),
                    },
                    b"halt" => {
                        write_both("x86_64: halting\n");
                        cpu::hlt_forever()
                    }
                    b"poweroff" => {
                        write_both("x86_64: powering off\n");
                        cpu::cli();
                        // SAFETY: QEMU q35 ACPI PM1a_CNT shutdown (`0x604`) with PIIX4 fallback
                        // (`0xB004`); writes SLP_EN | SLP_TYP to power off the virtual machine.
                        unsafe {
                            cpu::outw(0x604, 0x2000);
                            cpu::outw(0xB004, 0x2000);
                        }
                        loop {
                            cpu::hlt();
                        }
                    }
                    _ => {
                        write_both("unknown command (try help)\n");
                    }
                }
                len = 0;
                write_both("vibeOS> ");
            }
            0x08 | 0x7F => {
                if len > 0 {
                    len -= 1;
                    write_both("\x08 \x08");
                }
            }
            0x20..=0x7E => {
                if len < line.len() {
                    line[len] = b;
                    len += 1;
                    write_both_byte(b);
                }
            }
            _ => {}
        }
    }
}

/// Rust entry point on the boot CPU for `x86_64` (PVH direct-kernel boot path).
#[cfg(all(target_arch = "x86_64", not(feature = "limine")))]
#[unsafe(no_mangle)]
pub extern "C" fn kmain_x86_64(boot_info_phys: u64) -> ! {
    use arch::x86_64::{
        acpi, apic, context, cpu, fbcon, fpu, idt, mmu, pci, percpu, ps2, pvh, smp,
        syscall as arch_syscall, timer, uart16550,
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
    let cpu_brand = match read_cpu_brand(&mut brand_buf) {
        Some(brand) if !brand.is_empty() => {
            uart16550::write_fmt(format_args!("x86_64: cpu brand=\"{brand}\"\n"));
            brand
        }
        _ => "unknown",
    };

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

    // 17. Wire COM1 RX IRQ (ISA IRQ 4 -> vector 0x44) via IOAPIC for tickless shell input.
    const COM1_IRQ: u8 = 4;
    const COM1_VEC: u8 = 0x44;
    idt::register_irq_handler(COM1_VEC, uart16550::handle_rx_irq);
    if let Err(e) = apic::route_isa_irq(COM1_IRQ, COM1_VEC, bsp_apic_id, &madt) {
        fail("apic::route_isa_irq", e);
    }
    uart16550::enable_rx_irq();
    uart16550::write_str("x86_64: uart rx irq ready\n");

    // 18. Verify real VirtIO-PCI 1.0 split-virtqueue transactions (RNG entropy & GPU display info).
    if !pci_summary.rng_ok || pci_summary.rng_bytes_len == 0 {
        fail("virtio-rng", "entropy request failed or returned 0 bytes");
    }
    let rng_n = pci_summary.rng_bytes_len.min(pci_summary.rng_sample.len());
    uart16550::write_fmt(format_args!("x86_64: virtio-rng entropy ok (bytes={rng_n} hex="));
    write_hex_bytes(&pci_summary.rng_sample[..rng_n]);
    uart16550::write_str(")\n");

    if !pci_summary.gpu_ok {
        fail("virtio-gpu", "GET_DISPLAY_INFO transaction failed");
    }
    uart16550::write_fmt(format_args!(
        "x86_64: virtio-gpu display_info ok ({}x{})\n",
        pci_summary.gpu_width, pci_summary.gpu_height
    ));

    uart16550::write_str("vibeOS x86_64: phase5 ok\n");

    // 19. Verify VirtIO-GPU 2D framebuffer boot screen scanout + flush.
    if !pci_summary.gpu_fb_ok {
        fail("virtio-gpu", "2D framebuffer scanout/flush failed");
    }
    uart16550::write_fmt(format_args!(
        "x86_64: virtio-gpu framebuffer ok ({}x{})\n",
        pci_summary.gpu_fb_width, pci_summary.gpu_fb_height
    ));

    // 20. Parse PVH initrd module 0 as VIBEIMG1 and execute real rustc-linked userland ELFs
    //     in isolated per-process PML4 address spaces.
    let initrd_mod = match pvh::first_module(&boot_info) {
        Some(m) => m,
        None => fail("pvh::first_module", "no PVH initrd module attached"),
    };
    let initrd_slice = match pvh::module_slice(initrd_mod) {
        Ok(s) => s,
        Err(e) => fail("pvh::module_slice", e),
    };
    let entry_count = match proc::elf::image_entry_count(initrd_slice) {
        Ok(n) => n,
        Err(e) => fail("proc::elf::image_entry_count", e),
    };
    uart16550::write_fmt(format_args!(
        "x86_64: initrd vibeimg1 ok (entries={entry_count} bytes={})\n",
        initrd_slice.len()
    ));

    if let Err(e) = run_initrd_elf(initrd_slice, "/bin/true", 1, 0) {
        fail("exec /bin/true", e);
    }
    uart16550::write_str("x86_64: exec /bin/true ok (exit=0)\n");

    if let Err(e) = run_initrd_elf(initrd_slice, "/bin/false", 2, 1) {
        fail("exec /bin/false", e);
    }
    uart16550::write_str("x86_64: exec /bin/false ok (exit=1)\n");

    uart16550::write_str("vibeOS x86_64: phase6 ok\n");

    // 21. Phase 7 bare-metal readiness: non-destructive fbcon check + i8042 PS/2 keyboard IRQ1.
    if let Err(e) = fbcon::self_test() {
        fail("fbcon::self_test", e);
    }
    uart16550::write_str("x86_64: fbcon ready\n");

    idt::register_irq_handler(ps2::IRQ_VEC_PS2, ps2::handle_irq);
    if let Err(e) = apic::route_isa_irq(1, ps2::IRQ_VEC_PS2, bsp_apic_id, &madt) {
        fail("apic::route_isa_irq(ps2)", e);
    }
    match ps2::init() {
        Ok(()) => uart16550::write_str("x86_64: ps2 keyboard ready\n"),
        Err(e) => uart16550::write_fmt(format_args!(
            "x86_64: ps2 keyboard ready (warn: {e})\n"
        )),
    }
    uart16550::write_str("x86_64: phase7 ready (fbcon+ps2)\n");

    x86_64_serial_shell(cpu_brand, boot_info.total_ram_bytes / (1024 * 1024))
}

/// Rust entry point on the boot CPU for `x86_64` Limine Base Revision 3 (Legacy BIOS / UEFI ISO).
#[cfg(all(target_arch = "x86_64", feature = "limine"))]
#[unsafe(no_mangle)]
pub extern "C" fn kmain_limine() -> ! {
    use arch::x86_64::{
        acpi, apic, cpu, fbcon, fpu, gdt, idt, limine, mmu, percpu, ps2,
        syscall as arch_syscall, timer, uart16550,
    };

    uart16550::init();

    let fail = |stage: &str, err: &str| -> ! {
        write_both_fmt(format_args!("x86_64: FAILED at {stage}: {err}\n"));
        if fbcon::is_ready() {
            fbcon::emergency_panic("vibeOS Limine Boot Failure", err, 0, 0, 0, 0, 0);
        }
        cpu::hlt_forever()
    };

    let data = match limine::collect() {
        Ok(d) => d,
        Err(e) => fail("limine::collect", e),
    };

    if let Some(fb) = data.fb {
        fbcon::init(fb);
    }

    let vendor_bytes = cpu::cpu_vendor();
    let vendor = core::str::from_utf8(&vendor_bytes).unwrap_or("unknown");
    let mut brand_buf = [0u8; 48];
    let cpu_brand = read_cpu_brand(&mut brand_buf)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown");
    let total_ram_mib = data.boot_info.total_ram_bytes / (1024 * 1024);

    write_both("vibeOS x86_64 (Limine Legacy BIOS/UEFI)\n");
    write_both_fmt(format_args!(
        "x86_64: cpu=\"{cpu_brand}\" vendor=\"{vendor}\" ram={total_ram_mib} MiB\n"
    ));
    write_both("vibeOS x86_64: limine boot ok\n");
    if fbcon::is_ready() {
        write_both("x86_64: fbcon ready\n");
    } else {
        write_both("x86_64: fbcon unavailable (headless)\n");
    }

    gdt::init();
    idt::init();

    unsafe extern "C" {
        static __kernel_start: u8;
        static __kernel_end: u8;
    }
    let k_vstart = core::ptr::addr_of!(__kernel_start) as u64;
    let k_vend = core::ptr::addr_of!(__kernel_end) as u64;
    let k_len = k_vend.saturating_sub(k_vstart);
    let mut reserve = [(0u64, 0u64); 2];
    let mut reserve_count = 0usize;
    if k_len > 0 {
        reserve[reserve_count] = (data.kernel_phys_base, k_len);
        reserve_count += 1;
    }
    if let Some((start, len)) = data.initrd_phys_range {
        reserve[reserve_count] = (start, len);
        reserve_count += 1;
    }

    let cr3 = match mmu::adopt_limine_cr3(
        data.hhdm_offset,
        data.boot_info.ram(),
        &reserve[..reserve_count],
    ) {
        Ok(c) => c,
        Err(e) => fail("mmu::adopt_limine_cr3", e),
    };
    write_both_fmt(format_args!(
        "x86_64: limine cr3 adopted (cr3={cr3:#x} hhdm={:#x})\n",
        data.hhdm_offset
    ));

    for &(start, len) in &data.acpi_ranges[..data.acpi_range_count] {
        if let Err(e) = mmu::ensure_hhdm_mapped(start, len) {
            write_both_fmt(format_args!(
                "x86_64: warn ensure_hhdm_mapped({start:#x}, {len:#x}): {e}\n"
            ));
        }
    }
    write_both_fmt(format_args!(
        "x86_64: limine acpi_ranges={}\n",
        data.acpi_range_count
    ));

    let madt = match acpi::parse(data.boot_info.rsdp_paddr) {
        Ok(m) => m,
        Err(e) => fail("acpi::parse", e),
    };
    let bsp_apic_id = match apic::init_bsp(&madt) {
        Ok(id) => id,
        Err(e) => fail("apic::init_bsp", e),
    };
    let _ = fpu::init();
    let _ = timer::calibrate();
    percpu::init_bsp(bsp_apic_id as u32);
    arch_syscall::init();
    write_both_fmt(format_args!(
        "x86_64: acpi/apic/syscall ready (bsp_apic_id={bsp_apic_id} cpus={})\n",
        madt.cpu_count
    ));

    const COM1_IRQ: u8 = 4;
    const COM1_VEC: u8 = 0x44;
    idt::register_irq_handler(COM1_VEC, uart16550::handle_rx_irq);
    if let Err(e) = apic::route_isa_irq(COM1_IRQ, COM1_VEC, bsp_apic_id, &madt) {
        fail("apic::route_isa_irq(uart)", e);
    }
    uart16550::enable_rx_irq();

    idt::register_irq_handler(ps2::IRQ_VEC_PS2, ps2::handle_irq);
    if let Err(e) = apic::route_isa_irq(1, ps2::IRQ_VEC_PS2, bsp_apic_id, &madt) {
        fail("apic::route_isa_irq(ps2)", e);
    }
    match ps2::init() {
        Ok(()) => write_both("x86_64: ps2 keyboard ready\n"),
        Err(e) => write_both_fmt(format_args!(
            "x86_64: ps2 keyboard ready (warn: {e})\n"
        )),
    }

    let initrd_slice = match data.initrd_virt {
        Some(s) => s,
        None => fail("limine initrd", "no boot module attached"),
    };
    let entry_count = match proc::elf::image_entry_count(initrd_slice) {
        Ok(n) => n,
        Err(e) => fail("proc::elf::image_entry_count", e),
    };
    write_both_fmt(format_args!(
        "x86_64: initrd vibeimg1 ok (entries={entry_count} bytes={})\n",
        initrd_slice.len()
    ));

    if let Err(e) = run_initrd_elf(initrd_slice, "/bin/true", 1, 0) {
        fail("exec /bin/true", e);
    }
    write_both("x86_64: exec /bin/true ok (exit=0)\n");

    if let Err(e) = run_initrd_elf(initrd_slice, "/bin/false", 2, 1) {
        fail("exec /bin/false", e);
    }
    write_both("x86_64: exec /bin/false ok (exit=1)\n");

    write_both("vibeOS x86_64: phase7 iso ok\n");
    x86_64_serial_shell(cpu_brand, total_ram_mib)
}
