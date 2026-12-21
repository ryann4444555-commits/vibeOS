//! Regression tests from the kernel review: resource bounds that a hostile process must not be
//! able to break (each of these used to grow kernel memory without limit).

use alloc::vec::Vec;

use vibe_rt::abi::{limits, vm};
use vibe_rt::channel::Channel;
use vibe_rt::vmo::Vmo;
use vibe_rt::{Error, Handle, service, sys};

use crate::{Test, check, check_eq};

pub static TESTS: &[Test] = &[
    Test {
        name: "review::vm_split_respects_mapping_limit",
        f: vm_split_limit,
    },
    Test {
        name: "review::service_names_do_not_accumulate",
        f: service_stale_names,
    },
    Test {
        name: "review::channel_handles_in_flight_are_bounded",
        f: channel_in_flight_bounded,
    },
    Test {
        name: "review::page_tables_keep_the_reserve",
        f: page_tables_keep_reserve,
    },
    Test {
        name: "review::el0_cannot_touch_the_kernel_timer",
        f: el0_timer_access,
    },
    Test {
        name: "review::odd_accesses_to_device_mapped_memory",
        f: device_memory_abuse,
    },
    Test {
        name: "review::map_unmap_cycles_do_not_grow_page_tables",
        f: map_unmap_cycles,
    },
    Test {
        name: "review::queued_messages_are_bounded_system_wide",
        f: queued_messages_bounded,
    },
];

/// Bytes the kernel heap hands out (not what it holds: its caches and spare slabs come and go,
/// so growth of this figure is what a leak looks like).
fn kernel_heap() -> u64 {
    crate::meminfo().heap_in_use
}

/// `VM_PROTECT` / `VM_UNMAP` split regions; the split pieces count against
/// `MAPPINGS_PER_PROCESS` like any other mapping (each region costs kernel heap).
fn vm_split_limit() {
    const PAGES: usize = 2 * limits::MAPPINGS_PER_PROCESS + 64;
    let v = Vmo::create(PAGES * 4096).unwrap();
    let m = v.map(0, PAGES * 4096, vm::READ | vm::WRITE).unwrap();
    let base = m.addr();
    let mut ok = 0;
    let mut limit = false;
    for i in (0..PAGES).step_by(2) {
        match sys::vm_protect(base + i * 4096, 4096, vm::READ) {
            Ok(_) => ok += 1,
            Err(e) => {
                check_eq!(e, Error::LIMIT);
                limit = true;
                break;
            }
        }
    }
    check!(limit, "{} protect splits, never LIMIT", ok);
    check!(ok * 2 <= limits::MAPPINGS_PER_PROCESS, "{} splits", ok);
    // Punching holes is bounded the same way.
    let hole_base = base + (2 * ok + 2) * 4096;
    let mut holes = 0;
    let mut limit = false;
    for i in (0..PAGES - 2 * ok - 4).step_by(2) {
        match sys::vm_unmap(hole_base + i * 4096, 4096) {
            Ok(_) => holes += 1,
            Err(e) => {
                check_eq!(e, Error::LIMIT);
                limit = true;
                break;
            }
        }
    }
    check!(limit || holes == 0, "{} holes punched, never LIMIT", holes);
    // Unmapping whole regions never needs room and always works, even at the limit.
    sys::vm_unmap(base, PAGES * 4096).unwrap();
    let m2 = v.map(0, 4096, vm::READ).unwrap();
    drop(m2);
    m.leak();
}

/// A service name whose listener was closed must not stay in the kernel registry forever.
fn service_stale_names() {
    let mut name = alloc::string::String::new();
    let mut round = |from: u32, to: u32| {
        for i in from..to {
            name.clear();
            use core::fmt::Write;
            let _ = write!(name, "review-stale-{}", i);
            let l = service::register(&name).unwrap();
            drop(l);
        }
    };
    round(0, 500);
    let before = kernel_heap();
    round(500, 4500);
    let grown = kernel_heap().saturating_sub(before);
    check!(
        grown < 256 * 1024,
        "kernel heap grew by {} bytes for 4000 dead names",
        grown
    );
}

/// Channel endpoints parked inside messages are kernel memory too: one process holding a
/// single handle must not be able to hang an unbounded tree of endpoints off it.
fn channel_in_flight_bounded() {
    let (root_w, root_r) = Channel::create().unwrap();
    let before = kernel_heap();
    let mut parked = 0usize;
    let mut writer = root_w;
    let mut err = None;
    'outer: loop {
        // Fill `writer`'s peer queue with messages carrying fresh endpoints, then descend into
        // the last one (we keep its writer side).
        let mut next = None;
        for _ in 0..limits::CHANNEL_QUEUE_MAX {
            let mut hs: Vec<Handle> = Vec::new();
            let mut keep = None;
            for _ in 0..limits::MSG_HANDLES_MAX {
                let (a, b) = Channel::create().unwrap();
                hs.push(b.into_handle());
                keep = Some(a);
            }
            match writer.write(&[], &mut hs) {
                Ok(()) => {
                    parked += limits::MSG_HANDLES_MAX;
                    next = keep;
                }
                Err(e) => {
                    err = Some(e);
                    break 'outer;
                }
            }
            if parked >= 100_000 {
                break 'outer;
            }
        }
        writer = next.expect("descend");
    }
    let grown = kernel_heap().saturating_sub(before);
    drop(writer);
    drop(root_r);
    check!(
        err.is_some(),
        "{} endpoints parked in flight ({} KiB kernel heap) without any error",
        parked,
        grown / 1024
    );
}

/// `child:ptbomb`: maps one page of the (eagerly mapped, physical) file VMO of `/bin/tests`
/// at addresses 1 GiB + 2 MiB apart and keeps every mapping, so each one needs fresh
/// page-table pages (empty tables are freed on unmap, live ones cannot be). Reports
/// `(rounds, error)` when the kernel refuses (`LIMIT`: the mapping limit; `NO_MEMORY`: the
/// reserve), then waits.
pub fn pt_bomb_child() -> i32 {
    let ch = Channel::from_handle(vibe_rt::process::take_startup_handle(0).expect("channel"));
    let v = vibe_rt::fs::File::open("/bin/tests")
        .unwrap()
        .vmo()
        .unwrap();
    // Commit the stack and the reply buffer now: once memory is short every new page faults.
    let mut msg: Vec<u8> = Vec::with_capacity(64);
    let mut probe = [0u8; 32 * 1024];
    core::hint::black_box(&mut probe);
    let mut rounds = 0u64;
    let err = loop {
        let addr = 0x40_0000_0000 + (rounds as usize) * ((1 << 30) + (2 << 20));
        match v.map_fixed(addr, 0, 4096, vm::READ) {
            Ok(m) => {
                m.leak();
            }
            Err(e) => break e,
        }
        rounds += 1;
        if rounds == 1 << 20 {
            break Error::OUT_OF_RANGE;
        }
    };
    msg.extend_from_slice(&rounds.to_le_bytes());
    msg.extend_from_slice(&err.0.to_le_bytes());
    let _ = ch.write(&msg, &mut Vec::new());
    loop {
        let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
    }
}

/// Page tables of user mappings come from the same pool as committed pages: processes must
/// not be able to eat the kernel's reserve with them (the kernel heap then fails and panics).
fn page_tables_keep_reserve() {
    let before = crate::free_ram();
    let heap0 = kernel_heap();
    let mut kids = Vec::new();
    let mut last = (0u64, Error(0));
    let mut low = u64::MAX;
    for _ in 0..64 {
        let (a, b) = Channel::create().unwrap();
        let Ok(p) = vibe_rt::process::Command::new("/bin/tests")
            .arg("child:ptbomb")
            .handle(b.into_handle())
            .name("ptbomb")
            .spawn()
        else {
            // Too little memory left for another process: the reserve held too.
            last.1 = Error::NO_MEMORY;
            break;
        };
        let mut buf = Vec::new();
        let mut hs = Vec::new();
        let r = a.recv(&mut buf, &mut hs, None);
        kids.push(p);
        if r.is_err() {
            break;
        }
        let rounds = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        let err = i64::from_le_bytes(buf[8..16].try_into().unwrap());
        last = (rounds, Error(err));
        low = low.min(crate::free_ram());
        if Error(err) != Error::LIMIT {
            break;
        }
    }
    // With much RAM, 64 children reach their mapping limit before memory runs out: nothing
    // to check about the reserve then (only that everything comes back).
    let exhausted = !(last.1 == Error::LIMIT && kids.len() == 64);
    if exhausted {
        check_eq!(last.1, Error::NO_MEMORY);
    } else {
        // Only with much RAM: at the default 512 MiB the reserve must be reached.
        let total = vibe_rt::sysinfo::system().unwrap().total_ram;
        check!(
            total > 1 << 30,
            "64 children hit their limit with {} MiB of RAM: the reserve was never tested",
            total >> 20
        );
        vibe_rt::println!(
            "  64 children hit their mapping limit with {} MiB still free: reserve not reached",
            low >> 20
        );
    }
    check!(
        low >= 3 * 1024 * 1024,
        "free RAM down to {} KiB after {} children (last mapped {} pages)",
        low / 1024,
        kids.len(),
        last.0
    );
    for p in &kids {
        p.kill().unwrap();
    }
    for p in kids {
        p.wait().unwrap();
    }
    vibe_rt::time::sleep(vibe_rt::time::Duration::from_millis(5));
    let after = crate::free_ram();
    // Kernel heap slabs that grew for the children's mapping records are kept.
    let heap_grown = kernel_heap().saturating_sub(heap0);
    check!(
        after + 1024 * 1024 + heap_grown >= before,
        "{} KiB not returned (kernel heap +{} KiB)",
        (before - after) / 1024,
        heap_grown / 1024
    );
}

/// `child:timerpoke <op>`: touches the EL1 virtual timer / counter registers from EL0. Each
/// access must trap (the process is killed); if it does not, the child reports `0`.
pub fn timer_poke_child(args: &[&str]) -> i32 {
    let op = args.first().copied().unwrap_or("ctl");
    let deadline = vibe_rt::time::Instant::after(vibe_rt::time::Duration::from_millis(300));
    while vibe_rt::time::Instant::now() < deadline {
        #[cfg(target_arch = "aarch64")]
        // SAFETY: probing system registers from EL0; a trap kills this process.
        unsafe {
            match op {
                "ctl" => core::arch::asm!("msr cntv_ctl_el0, xzr"),
                "cval" => core::arch::asm!("msr cntv_cval_el0, {0}", in(reg) u64::MAX),
                "pctl" => core::arch::asm!("msr cntp_ctl_el0, xzr"),
                _ => {
                    let v: u64;
                    core::arch::asm!("mrs {0}, cntvct_el0", out(reg) v);
                    core::hint::black_box(v);
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            let _ = op;
            // SAFETY: probing a privileged instruction from Ring-3; #GP kills this process.
            unsafe {
                core::arch::asm!("cli", options(nomem, nostack));
            }
        }
    }
    0
}

/// EL0 must not be able to program the timer the scheduler runs on (CNTKCTL_EL1).
fn el0_timer_access() {
    for op in ["ctl", "cval", "pctl"] {
        let p = crate::child("timerpoke", &[op], Vec::new(), Some(0));
        let code = p.wait().unwrap();
        check_eq!(code, vibe_rt::abi::EXIT_FAULT);
    }
}

/// `child:devabuse <cache> <op>`: maps the framebuffer with memory type `cache` and does
/// accesses Device / non-cacheable memory does not support (exclusives, atomics, DC ZVA,
/// unaligned). Getting killed is fine; taking the kernel down is not.
pub fn dev_abuse_child(args: &[&str]) -> i32 {
    let cache: u32 = args.first().and_then(|a| a.parse().ok()).unwrap_or(2);
    let op = args.get(1).copied().unwrap_or("ldxr");
    let Some(d) = vibe_rt::display::Display::take_startup() else {
        return 0;
    };
    let Ok(fb) = d.map_framebuffer_with(cache) else {
        return 0;
    };
    let p = fb.as_mut_ptr() as usize + 4096;
    #[cfg(target_arch = "aarch64")]
    // SAFETY: inside our own framebuffer mapping; faults kill only this process.
    unsafe {
        match op {
            "ldxr" => core::arch::asm!(
                "1: ldxr {t}, [{p}]",
                "add {t}, {t}, #1",
                "stxr {s:w}, {t}, [{p}]",
                "cbnz {s:w}, 1b",
                p = in(reg) p, t = out(reg) _, s = out(reg) _),
            "ldadd" => core::arch::asm!(".arch_extension lse", "ldadd {v}, {o}, [{p}]",
                p = in(reg) p, v = in(reg) 1u64, o = out(reg) _),
            "cas" => core::arch::asm!(".arch_extension lse", "cas {c}, {v}, [{p}]",
                p = in(reg) p, c = inout(reg) 0u64 => _, v = in(reg) 1u64),
            "zva" => core::arch::asm!("dc zva, {p}", p = in(reg) p),
            "unaligned" => core::arch::asm!("ldr {t}, [{p}]", p = in(reg) p + 3, t = out(reg) _),
            _ => {}
        }
    }
    #[cfg(target_arch = "x86_64")]
    // SAFETY: inside our own framebuffer mapping; faults kill only this process.
    unsafe {
        match op {
            "ldxr" | "ldadd" => {
                let mut out: u64 = 1;
                core::arch::asm!(
                    "lock xadd [{p}], {v}",
                    p = in(reg) p,
                    v = inout(reg) out,
                    options(nostack),
                );
                core::hint::black_box(out);
            }
            "cas" => {
                core::arch::asm!(
                    "lock cmpxchg [{p}], {v}",
                    p = in(reg) p,
                    v = in(reg) 1u64,
                    inout("rax") 0u64 => _,
                    options(nostack),
                );
            }
            "zva" => {
                core::arch::asm!("clflush [{p}]", p = in(reg) p, options(nostack));
            }
            "unaligned" => {
                let v: u64;
                core::arch::asm!(
                    "mov {t}, [{p}]",
                    p = in(reg) p + 3,
                    t = out(reg) v,
                    options(nostack),
                );
                core::hint::black_box(v);
            }
            _ => {}
        }
    }
    0
}

fn device_memory_abuse() {
    let Some(d) = crate::t_display::display() else { return };
    for cache in ["1", "2"] {
        for op in ["ldxr", "ldadd", "cas", "zva", "unaligned"] {
            let h = d
                .duplicate(vibe_rt::abi::rights::BASIC | vibe_rt::abi::rights::READ | vibe_rt::abi::rights::WRITE | vibe_rt::abi::rights::MAP)
                .unwrap()
                .into_handle();
            let p = crate::child("devabuse", &[cache, op], alloc::vec![h], None);
            let code = p.wait().unwrap();
            check!(
                code == 0 || code == vibe_rt::abi::EXIT_FAULT,
                "devabuse {} {} exited with {}",
                cache,
                op,
                code
            );
        }
    }
}

/// A long-running process (the compositor maps every client buffer) that maps and unmaps
/// buffers over and over must not accumulate page-table pages: they are only freed at exit,
/// and scattered long-lived pages fragment RAM until large contiguous allocations (a new
/// framebuffer on a mode change) fail with plenty of memory free.
fn map_unmap_cycles() {
    let cycle = || {
        let v = Vmo::create(4 << 20).unwrap();
        let m = v.map(0, 4 << 20, vm::READ | vm::WRITE).unwrap();
        // SAFETY: inside our RW mapping.
        unsafe {
            m.as_mut_ptr().write_volatile(1);
            m.as_mut_ptr().add(2 << 20).write_volatile(1);
        }
    };
    cycle();
    let before = crate::free_ram();
    for _ in 0..500 {
        cycle();
    }
    let lost = before.saturating_sub(crate::free_ram());
    check!(
        lost < 256 * 1024,
        "{} KiB of RAM gone after 500 map/unmap cycles",
        lost / 1024
    );
}

/// `child:qfill`: fills every queue of 500 channel pairs with empty messages (no bytes, no
/// handles), reports how many it queued and the error that stopped it, then waits.
pub fn queue_fill_child() -> i32 {
    let ch = Channel::from_handle(vibe_rt::process::take_startup_handle(0).expect("channel"));
    let mut pairs = Vec::new();
    let mut queued = 0u64;
    let mut err = Error(0);
    for _ in 0..500 {
        let Ok((a, b)) = Channel::create() else { break };
        'fill: for _ in 0..limits::CHANNEL_QUEUE_MAX {
            for c in [&a, &b] {
                match c.write(&[], &mut Vec::new()) {
                    Ok(()) => queued += 1,
                    Err(e) => {
                        err = e;
                        break 'fill;
                    }
                }
            }
        }
        pairs.push((a, b));
        if err.0 != 0 {
            break;
        }
    }
    // Give some budget back so the report itself can be queued.
    pairs.truncate(pairs.len().saturating_sub(4));
    let mut msg = queued.to_le_bytes().to_vec();
    msg.extend_from_slice(&err.0.to_le_bytes());
    let _ = ch.write(&msg, &mut Vec::new());
    loop {
        let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
    }
}

/// Queued messages cost kernel memory even when empty: many processes each filling all their
/// channel queues must hit a limit before the kernel heap eats RAM.
fn queued_messages_bounded() {
    let before = kernel_heap();
    let mut kids = Vec::new();
    let mut stopped = false;
    for _ in 0..200 {
        let (a, b) = Channel::create().unwrap();
        let Ok(p) = vibe_rt::process::Command::new("/bin/tests")
            .arg("child:qfill")
            .handle(b.into_handle())
            .name("qfill")
            .spawn()
        else {
            break;
        };
        let mut buf = Vec::new();
        let mut hs = Vec::new();
        let r = a.recv(&mut buf, &mut hs, None);
        kids.push(p);
        if r.is_err() {
            break;
        }
        let err = i64::from_le_bytes(buf[8..16].try_into().unwrap());
        if err != 0 {
            stopped = true;
            break;
        }
    }
    let grown = kernel_heap().saturating_sub(before);
    let n = kids.len();
    for p in kids {
        let _ = p.kill();
        let _ = p.wait();
    }
    check!(
        stopped,
        "{} processes queued empty messages without any limit ({} MiB kernel heap)",
        n,
        grown >> 20
    );
    check!(grown < 128 << 20, "kernel heap grew {} MiB", grown >> 20);
}
