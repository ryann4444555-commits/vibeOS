//! Regression tests of the kernel hardening/polish pass (channel cycles, page-table reclaim,
//! process handles by pid, memory accounting, console back-pressure, ...).

use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use vibe_rt::abi::{EXIT_KILLED, rights};
use vibe_rt::channel::Channel;
use vibe_rt::time::{Duration, Instant};
use vibe_rt::{AsHandle, Error, Handle, println, process, sys, sysinfo, thread};

use crate::{Test, check, check_eq};

pub static TESTS: &[Test] = &[
    Test {
        name: "polish::channel_cycles_are_freed",
        f: channel_cycles_freed,
    },
    Test {
        name: "polish::channel_cycles_across_processes",
        f: channel_cycles_across_processes,
    },
    Test {
        name: "polish::channel_cycles_with_concurrent_closes",
        f: channel_cycles_concurrent,
    },
    Test {
        name: "polish::channel_cycles_with_concurrent_closes_unpinned",
        f: channel_cycles_concurrent_unpinned,
    },
    Test {
        name: "polish::channel_cycles_from_eight_builders",
        f: channel_cycles_eight_builders,
    },
    Test {
        name: "polish::scattered_map_unmap_frees_page_tables",
        f: scattered_map_unmap,
    },
    Test {
        name: "polish::scattered_map_unmap_on_all_cpus",
        f: scattered_map_unmap_threads,
    },
    Test {
        name: "polish::process_open_needs_the_capability",
        f: process_open_rights,
    },
    Test {
        name: "polish::process_open_never_reaches_a_reused_pid",
        f: process_open_stale_pid,
    },
    Test {
        name: "polish::shell_kills_any_pid_with_the_resource",
        f: shell_kill_any_pid,
    },
    Test {
        name: "polish::memory_accounting_splits_shared_pages",
        f: memory_accounting,
    },
    Test {
        name: "polish::console_flood_timer_latency_report",
        f: console_flood,
    },
    Test {
        name: "polish::bench_hot_paths",
        f: bench_hot_paths,
    },
    Test {
        name: "polish::el0_cannot_read_the_counters",
        f: el0_counters,
    },
    Test {
        name: "polish::display_controller_exit_does_not_reset_the_next",
        f: display_controller_race,
    },
];

pub fn child(mode: &str, args: &[&str]) -> i32 {
    match mode {
        "cyclehalf" => cycle_half_child(),
        "cyclestorm" => cycle_storm_child(args),
        "mapper" => mapper_child(),
        "counterpoke" => counter_poke_child(args),
        "cursorexit" => cursor_exit_child(),
        _ => 2,
    }
}

// ---- channel cycles -----------------------------------------------------------------------

/// (unread channel bytes system-wide, channel endpoints alive).
pub fn chan_stats() -> (u64, u64) {
    let s = sysinfo::system().expect("sysinfo");
    (s.channel_bytes, s.channel_endpoints)
}

/// Waits (up to 2 s) for the channel counters to come back to `base`; returns the last value.
pub fn settle_channels(base: (u64, u64)) -> (u64, u64) {
    let t0 = Instant::now();
    loop {
        let s = chan_stats();
        if s == base || t0.elapsed() > Duration::from_secs(2) {
            return s;
        }
        vibe_rt::time::sleep(Duration::from_millis(2));
    }
}

/// `b1` queued towards `a1` and `a1` towards `b1`, every handle closed.
pub fn two_cycle() -> vibe_rt::Result<()> {
    let (a0, a1) = Channel::create()?;
    let (b0, b1) = Channel::create()?;
    a0.write(b"x", &mut vec![b1.into_handle()])?;
    b0.write(b"y", &mut vec![a1.into_handle()])?;
    Ok(())
}

/// `n` channels: the reading end of channel `i` is queued towards the reading end of channel
/// `i + 1` (mod n), every handle closed.
pub fn ring(n: usize) -> vibe_rt::Result<()> {
    let mut w = Vec::new();
    let mut r = Vec::new();
    for _ in 0..n {
        let (a, b) = Channel::create()?;
        w.push(a);
        r.push(Some(b));
    }
    for i in 0..n {
        let h = r[i].take().expect("end").into_handle();
        w[(i + 1) % n].write(&[i as u8], &mut vec![h])?;
    }
    Ok(())
}

/// Each leaked 2-cycle pins ~8 KiB of the writer's 4 MiB channel budget: without the
/// collector the loop hits `LIMIT` after ~500 rounds.
fn channel_cycles_freed() {
    let base = settle_channels(chan_stats());
    let heap0 = crate::meminfo().heap_in_use;
    for i in 0..2000 {
        if let Err(e) = two_cycle() {
            check!(false, "2-cycle {}: {:?}", i, e);
        }
    }
    for n in [3usize, 4, 7, 16] {
        for i in 0..200 {
            if let Err(e) = ring(n) {
                check!(false, "ring of {} #{}: {:?}", n, i, e);
            }
        }
    }
    // A cycle with a third channel hanging off it (freed with it), and one kept alive by a
    // handle we still hold: the collector must not touch that one.
    let (k0, k1) = Channel::create().unwrap();
    {
        let (a0, a1) = Channel::create().unwrap();
        let (b0, b1) = Channel::create().unwrap();
        let (c0, c1) = Channel::create().unwrap();
        c0.write(b"hang", &mut Vec::new()).unwrap();
        a0.write(b"x", &mut vec![b1.into_handle(), c1.into_handle()])
            .unwrap();
        let keep = a1.as_handle().duplicate(rights::SAME).unwrap();
        b0.write(b"y", &mut vec![a1.into_handle()]).unwrap();
        k0.write(b"k", &mut vec![keep]).unwrap();
    }
    let mut buf = Vec::new();
    let mut hs = Vec::new();
    k1.read(&mut buf, &mut hs).unwrap();
    let a1 = Channel::from_handle(hs.pop().unwrap());
    a1.read(&mut buf, &mut hs).unwrap();
    check_eq!(&buf[..], b"x");
    check_eq!(hs.len(), 2);
    drop((a1, hs, k0, k1));
    let after = settle_channels(base);
    check_eq!(after, base);
    let heap = crate::meminfo().heap_in_use;
    check!(
        heap <= heap0 + 512 * 1024,
        "kernel heap {} -> {} KiB",
        heap0 / 1024,
        heap / 1024
    );
}

/// `child:cyclehalf`: receives `[a1, b0]` (where `b1` is already queued towards `a1` by the
/// parent), closes the cycle by queueing `a1` towards `b1`, and exits.
fn cycle_half_child() -> i32 {
    let ch = Channel::from_handle(process::take_startup_handle(0).expect("channel"));
    let mut buf = Vec::new();
    let mut hs = Vec::new();
    if ch.recv(&mut buf, &mut hs, None).is_err() || hs.len() != 2 {
        return 3;
    }
    let b0 = Channel::from_handle(hs.pop().unwrap());
    let a1 = hs.pop().unwrap();
    if buf.first() == Some(&1) {
        // Keep a duplicate of `a1` until we are killed: the cycle closes at teardown.
        let _keep = a1.duplicate(rights::SAME).unwrap();
        b0.write(b"y", &mut vec![a1]).unwrap();
        let _ = ch.write(b"ready", &mut Vec::new());
        loop {
            let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
        }
    }
    match b0.write(b"y", &mut vec![a1]) {
        Ok(()) => 0,
        Err(_) => 4,
    }
}

fn channel_cycles_across_processes() {
    let base = settle_channels(chan_stats());
    for i in 0..40 {
        let kill = i % 2 == 1;
        let (a0, a1) = Channel::create().unwrap();
        let (b0, b1) = Channel::create().unwrap();
        a0.write(b"x", &mut vec![b1.into_handle()]).unwrap();
        let (c0, c1) = Channel::create().unwrap();
        let p = crate::child("polish.cyclehalf", &[], vec![c1.into_handle()], None);
        c0.write(&[kill as u8], &mut vec![a1.into_handle(), b0.into_handle()])
            .unwrap();
        drop(a0);
        if kill {
            let mut buf = Vec::new();
            c0.recv(&mut buf, &mut Vec::new(), None).unwrap();
            p.kill().unwrap();
            check_eq!(p.wait().unwrap(), EXIT_KILLED);
        } else {
            check_eq!(p.wait().unwrap(), 0);
        }
    }
    let after = settle_channels(base);
    check_eq!(after, base);
}

/// Cycles built on every CPU at once while other threads close (and try to read through)
/// handles of endpoints that are about to become part of a cycle.
fn channel_cycles_concurrent() {
    cycle_storm(crate::cpus().clamp(2, 8), true, true);
}

/// The same with threads free to migrate between CPUs.
fn channel_cycles_concurrent_unpinned() {
    cycle_storm(crate::cpus().clamp(2, 8), true, false);
}

/// Eight threads (on however many CPUs) doing nothing but building cycles and dropping
/// them: garbage made as fast as possible. Pending garbage must never make a write fail.
fn channel_cycles_eight_builders() {
    cycle_storm(8, false, false);
}

/// `n` threads for 600 ms: with `racers`, odd threads take published handles of cycles in the
/// making and read through / close them, even threads build; without, all build and close
/// their own handles. `pinned`: thread `t` stays on CPU `t`. No write may fail.
fn cycle_storm(n: u32, racers: bool, pinned: bool) {
    let base = settle_channels(chan_stats());
    let stop = alloc::sync::Arc::new(AtomicBool::new(false));
    let slot = alloc::sync::Arc::new(AtomicU32::new(0));
    let mut ts = Vec::new();
    for t in 0..n {
        let stop = stop.clone();
        let slot = slot.clone();
        let cpus = crate::cpus();
        let mut b = thread::Builder::new();
        if pinned {
            b = b.cpu(t % cpus);
        }
        ts.push(
            b.spawn(move || {
                let mut i = 0u32;
                while !stop.load(Ordering::Relaxed) {
                    i += 1;
                    if !racers {
                        let (a0, a1) = Channel::create().unwrap();
                        let (b0, b1) = Channel::create().unwrap();
                        a0.write(b"x", &mut vec![b1.into_handle()]).unwrap();
                        let d = a1.as_handle().duplicate(rights::SAME).unwrap();
                        b0.write(b"y", &mut vec![a1.into_handle()]).unwrap();
                        drop(d);
                        if i.is_multiple_of(3) {
                            ring(3).unwrap();
                        }
                    } else if t % 2 == 0 {
                        // Builder: a cycle whose last handle (a duplicate of a1) is
                        // published for a racer to read through and close.
                        let (a0, a1) = Channel::create().unwrap();
                        let (b0, b1) = Channel::create().unwrap();
                        a0.write(b"x", &mut vec![b1.into_handle()]).unwrap();
                        let d = a1.as_handle().duplicate(rights::SAME).unwrap();
                        b0.write(b"y", &mut vec![a1.into_handle()]).unwrap();
                        let old = slot.swap(d.into_raw(), Ordering::AcqRel);
                        if old != 0 {
                            let _ = sys::handle_close(old);
                        }
                        if i.is_multiple_of(3) {
                            let _ = ring(3);
                        }
                    } else {
                        // Racer: take a published handle, read the endpoint queued in
                        // it (resurrecting it), then drop everything.
                        let h = slot.swap(0, Ordering::AcqRel);
                        if h == 0 {
                            thread::yield_now();
                            continue;
                        }
                        // SAFETY: the builder handed the handle over through `slot`.
                        let c = Channel::from_handle(unsafe { Handle::from_raw(h) });
                        let mut buf = Vec::new();
                        let mut hs = Vec::new();
                        if i.is_multiple_of(2) {
                            let _ = c.read(&mut buf, &mut hs);
                        }
                    }
                }
            })
            .unwrap(),
        );
    }
    vibe_rt::time::sleep(Duration::from_millis(600));
    stop.store(true, Ordering::Relaxed);
    for t in ts {
        t.join().unwrap();
    }
    let h = slot.swap(0, Ordering::AcqRel);
    if h != 0 {
        let _ = sys::handle_close(h);
    }
    let after = settle_channels(base);
    check_eq!(after, base);
}

/// `child:cyclestorm <seed>`: builds cycles of every shape in a loop until killed.
fn cycle_storm_child(args: &[&str]) -> i32 {
    let mut rng = crate::t_soak::Rng(args.first().and_then(|a| a.parse().ok()).unwrap_or(7) | 1);
    let mut kept: Vec<Handle> = Vec::new();
    loop {
        let r = match rng.next() % 4 {
            0 => two_cycle(),
            1 => ring(2 + (rng.next() % 6) as usize),
            2 => {
                // Keep a duplicate so the cycle closes later (or at our death).
                (|| {
                    let (a0, a1) = Channel::create()?;
                    let (b0, b1) = Channel::create()?;
                    a0.write(b"x", &mut vec![b1.into_handle()])?;
                    kept.push(a1.as_handle().duplicate(rights::SAME)?);
                    b0.write(b"y", &mut vec![a1.into_handle()])?;
                    Ok(())
                })()
            }
            _ => {
                if kept.len() > 32 || rng.next().is_multiple_of(2) {
                    kept.clear();
                }
                Ok(())
            }
        };
        match r {
            Ok(()) | Err(Error::LIMIT) | Err(Error::NO_MEMORY) => {}
            Err(_) => return 5,
        }
    }
}

// ---- page-table reclaim -------------------------------------------------------------------

/// Pseudo-random page-aligned address in the kernel-picked mapping area, far from anything
/// the allocator hands out (so no first-fit reuse of tables).
fn scattered(rng: &mut crate::t_soak::Rng, lane: usize) -> usize {
    const LO: usize = 0x2000_0000_0000;
    const SPAN: usize = 0x4000_0000_0000;
    let a = LO + (rng.next() as usize % SPAN);
    // `lane` picks the page within the 2 MiB block so threads share tables.
    (a & !((2 << 20) - 1)) + lane * 4096
}

fn map_touch_unmap(v: &vibe_rt::vmo::Vmo, addr: usize, tag: u64) -> bool {
    let Ok(m) = v.map_fixed(addr, 0, 4096, vibe_rt::vmo::READ | vibe_rt::vmo::WRITE) else {
        return true; // collided with another lane's live mapping: fine
    };
    let p = m.addr() as *mut u64;
    // SAFETY: inside our own RW mapping.
    unsafe {
        p.write_volatile(tag);
        core::hint::black_box(());
        p.read_volatile() == tag
    }
}

/// Mapping and unmapping at ever new addresses must not leave page tables behind.
fn scattered_map_unmap() {
    let v = vibe_rt::vmo::Vmo::create(4096).unwrap();
    let mut rng = crate::t_soak::Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..16 {
        check!(map_touch_unmap(&v, scattered(&mut rng, 0), 1));
    }
    let before = crate::free_ram();
    for i in 0..4000 {
        check!(map_touch_unmap(&v, scattered(&mut rng, 0), i));
    }
    let lost = before.saturating_sub(crate::free_ram());
    check!(
        lost < 128 * 1024,
        "{} KiB of RAM gone after 4000 scattered map/unmap rounds",
        lost / 1024
    );
}

/// The same from every CPU at once, with threads sharing page tables (each thread uses its
/// own page within the same 2 MiB blocks): tables are freed and re-created under the other
/// threads' feet; every write must read back through its own mapping.
fn scattered_map_unmap_threads() {
    let n = crate::cpus().clamp(2, 8) as usize;
    let before = crate::free_ram();
    let mut ts = Vec::new();
    for t in 0..n {
        ts.push(
            thread::Builder::new()
                .cpu(t as u32)
                .spawn(move || {
                    let v = vibe_rt::vmo::Vmo::create(4096).unwrap();
                    // Same seed on every thread: they hit the same blocks, own lanes.
                    let mut rng = crate::t_soak::Rng(0x1234_5678_9abc_def1);
                    let deadline = Instant::after(Duration::from_millis(400));
                    let mut bad = 0u32;
                    let mut i = 0u64;
                    while Instant::now() < deadline {
                        if !map_touch_unmap(&v, scattered(&mut rng, t), (t as u64) << 32 | i) {
                            bad += 1;
                        }
                        i += 1;
                    }
                    bad
                })
                .unwrap(),
        );
    }
    for t in ts {
        check_eq!(t.join().unwrap(), 0);
    }
    vibe_rt::time::sleep(Duration::from_millis(5));
    let lost = before.saturating_sub(crate::free_ram());
    check!(
        lost < 512 * 1024,
        "{} KiB of RAM gone after concurrent scattered map/unmap",
        lost / 1024
    );
}

// ---- process_open ---------------------------------------------------------------------------

/// The resource init lends the suite (`BASIC | OPEN_PROCESS | NET_ADMIN`, no power off),
/// taken once.
pub(crate) fn resource() -> Option<&'static Handle> {
    static RES: vibe_rt::sync::Mutex<Option<&'static Handle>> = vibe_rt::sync::Mutex::new(None);
    static TAKEN: AtomicBool = AtomicBool::new(false);
    let mut g = RES.lock();
    if !TAKEN.swap(true, Ordering::AcqRel) {
        *g = process::take_startup_handle_of_type(vibe_rt::abi::obj::RESOURCE)
            .map(|h| &*alloc::boxed::Box::leak(alloc::boxed::Box::new(h)));
    }
    *g
}

fn process_open_rights() {
    let Some(res) = resource() else {
        check!(false, "init did not lend the suite a resource");
        return;
    };
    // The lent resource opens processes but cannot power off.
    check_eq!(sys::sys_poweroff(res.raw(), 0), Err(Error::ACCESS));
    let p = crate::child("block", &[], Vec::new(), None);
    let pid = p.pid();
    // No capability: a resource without OPEN_PROCESS, another object type, no handle.
    let weak = res.duplicate(rights::BASIC).unwrap();
    check_eq!(
        process::Process::open(&weak, pid, rights::SAME).err(),
        Some(Error::ACCESS)
    );
    let v = vibe_rt::vmo::Vmo::create(4096).unwrap();
    check_eq!(
        sys::process_open(v.as_handle().raw(), pid, rights::SAME),
        Err(Error::WRONG_TYPE)
    );
    check_eq!(
        sys::process_open(0, pid, rights::SAME),
        Err(Error::BAD_HANDLE)
    );
    // Bad pids and rights.
    for bad in [0u64, 1, u64::MAX, pid + 1_000_000] {
        check_eq!(
            process::Process::open(res, bad, rights::SAME).err(),
            Some(Error::NOT_FOUND)
        );
    }
    check_eq!(
        process::Process::open(res, pid, rights::WRITE).err(),
        Some(Error::INVALID)
    );
    // Read-only: info works, kill does not.
    let ro = process::Process::open(res, pid, rights::BASIC | rights::READ).unwrap();
    check_eq!(ro.pid(), pid);
    check_eq!(ro.kill().err(), Some(Error::ACCESS));
    check_eq!(
        ro.as_handle().info().unwrap().rights,
        rights::BASIC | rights::READ
    );
    // Our own process and our parent (init) can be opened too.
    let me = process::Process::open(res, process::pid(), rights::READ).unwrap();
    check_eq!(me.pid(), process::pid());
    // A full handle kills it; the original handle sees it die.
    let rw = process::Process::open(res, pid, rights::SAME).unwrap();
    rw.kill().unwrap();
    check_eq!(p.wait().unwrap(), EXIT_KILLED);
    // Terminated: no longer found, although handles to it still exist.
    check_eq!(
        process::Process::open(res, pid, rights::SAME).err(),
        Some(Error::NOT_FOUND)
    );
}

/// Pids are never reused: after a process ends, its pid opens nothing, whatever runs now.
fn process_open_stale_pid() {
    let Some(res) = resource() else {
        check!(false, "no resource");
        return;
    };
    let old = crate::child("block", &[], Vec::new(), None);
    let old_pid = old.pid();
    old.kill().unwrap();
    old.wait().unwrap();
    drop(old);
    let kids: Vec<process::Process> = (0..16)
        .map(|_| crate::child("block", &[], Vec::new(), None))
        .collect();
    for k in &kids {
        check!(k.pid() != old_pid, "pid {} reused", old_pid);
    }
    check_eq!(
        process::Process::open(res, old_pid, rights::SAME).err(),
        Some(Error::NOT_FOUND)
    );
    for k in &kids {
        check_eq!(k.try_wait().unwrap(), None);
        k.kill().unwrap();
    }
    for k in kids {
        check_eq!(k.wait().unwrap(), EXIT_KILLED);
    }
}

/// Runs `/bin/sh` on channels with `script` as input (plus `extra` startup handles); returns
/// its output once it exits.
fn run_shell(script: &str, extra: Vec<Handle>) -> alloc::string::String {
    let (to_sh, sh_in) = Channel::create().unwrap();
    let (from_sh, sh_out) = Channel::create().unwrap();
    let mut cmd = process::Command::new("/bin/sh")
        .handle(sh_in.into_handle())
        .handle(sh_out.into_handle());
    for h in extra {
        cmd = cmd.handle(h);
    }
    let p = cmd.spawn().unwrap();
    to_sh.write(script.as_bytes(), &mut Vec::new()).unwrap();
    let mut out = Vec::new();
    let mut buf = Vec::new();
    let mut hs = Vec::new();
    let deadline = Some(Instant::after(Duration::from_secs(20)));
    while from_sh.recv(&mut buf, &mut hs, deadline).is_ok() {
        out.extend_from_slice(&buf);
    }
    check_eq!(p.wait().unwrap(), 0);
    alloc::string::String::from_utf8_lossy(&out).into_owned()
}

fn shell_kill_any_pid() {
    let Some(res) = resource() else {
        check!(false, "no resource");
        return;
    };
    let victim = crate::child("block", &[], Vec::new(), None);
    let pid = victim.pid();
    // Without the resource only its own jobs.
    let script = alloc::format!("kill {pid}\nexit\n");
    let out = run_shell(&script, Vec::new());
    check!(out.contains("no such job"), "{}", out);
    check_eq!(victim.try_wait().unwrap(), None);
    // With it, any pid.
    let out = run_shell(&script, vec![res.duplicate(rights::SAME).unwrap()]);
    check!(
        out.contains(&alloc::format!("{pid} killed (-9)")),
        "{}",
        out
    );
    check_eq!(victim.wait().unwrap(), EXIT_KILLED);
    let out = run_shell(&script, vec![res.duplicate(rights::SAME).unwrap()]);
    check!(out.contains("no such process"), "{}", out);
}

// ---- memory accounting ----------------------------------------------------------------------

fn my_info() -> vibe_rt::abi::ProcInfo {
    let me = sysinfo::processes()
        .unwrap()
        .into_iter()
        .find(|p| p.pid == process::pid());
    me.expect("own process listed")
}

/// `child:mapper`: maps the VMO it receives (whole, read-write), touches every page, says
/// `ok`, then waits.
fn mapper_child() -> i32 {
    let ch = Channel::from_handle(process::take_startup_handle(0).expect("channel"));
    let mut buf = Vec::new();
    let mut hs = Vec::new();
    if ch.recv(&mut buf, &mut hs, None).is_err() || hs.len() != 1 {
        return 3;
    }
    let v = vibe_rt::vmo::Vmo::from_handle(hs.pop().unwrap());
    let len = v.info().map(|i| i.size as usize).unwrap_or(0);
    let Ok(m) = v.map(0, len, vibe_rt::vmo::READ | vibe_rt::vmo::WRITE) else {
        return 4;
    };
    for off in (0..len).step_by(4096) {
        // SAFETY: inside our own RW mapping.
        unsafe { (m.addr() as *mut u8).add(off).write_volatile(1) };
    }
    let _ = ch.write(b"ok", &mut Vec::new());
    loop {
        let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
    }
}

fn memory_accounting() {
    const PAGES: usize = 64;
    const BYTES: u64 = (PAGES * 4096) as u64;
    // Our own heap and stack move a little between samples (spawning, messages).
    const NOISE: u64 = 64 * 1024;
    let near = |got: u64, want: u64| got >= want && got <= want + NOISE;
    let i0 = my_info();
    check_eq!(i0.private_bytes + i0.shared_bytes, i0.mem_bytes);
    let v = vibe_rt::vmo::Vmo::create(PAGES * 4096).unwrap();
    let m = v
        .map(0, PAGES * 4096, vibe_rt::vmo::READ | vibe_rt::vmo::WRITE)
        .unwrap();
    for off in (0..PAGES * 4096).step_by(4096) {
        // SAFETY: inside our own RW mapping.
        unsafe { (m.addr() as *mut u8).add(off).write_volatile(1) };
    }
    // Splitting the mapping (protecting half) keeps it private: both pieces are ours.
    sys::vm_protect(m.addr(), PAGES / 2 * 4096, vibe_rt::vmo::READ).unwrap();
    let i1 = my_info();
    check!(
        near(i1.private_bytes - i0.private_bytes, BYTES),
        "private +{}",
        i1.private_bytes - i0.private_bytes
    );
    check_eq!(i1.shared_bytes, i0.shared_bytes);
    check!(near(i1.pss_bytes - i0.pss_bytes, BYTES), "pss");
    // Another process maps it too: now shared, part of it ours.
    let (a, b) = Channel::create().unwrap();
    let kid = crate::child("polish.mapper", &[], vec![b.into_handle()], None);
    let dup = v.as_handle().duplicate(rights::SAME).unwrap();
    a.write(b"v", &mut vec![dup]).unwrap();
    let mut buf = Vec::new();
    a.recv(&mut buf, &mut Vec::new(), None).unwrap();
    check_eq!(&buf[..], b"ok");
    let i2 = my_info();
    check!(
        near(i2.private_bytes, i0.private_bytes),
        "private {} -> {}",
        i0.private_bytes,
        i2.private_bytes
    );
    check_eq!(i2.shared_bytes - i0.shared_bytes, BYTES);
    // Two of our regions and one of the child's map it: two thirds are ours.
    check!(
        near(i2.pss_bytes - i0.pss_bytes, BYTES * 2 / 3),
        "pss +{}",
        i2.pss_bytes - i0.pss_bytes
    );
    let k = kid.info().unwrap();
    check!(k.shared_bytes >= BYTES, "child shared {}", k.shared_bytes);
    // What all processes account for fits in the memory actually in use.
    let s = sysinfo::system().unwrap();
    let pss: u64 = sysinfo::processes()
        .unwrap()
        .iter()
        .map(|p| p.pss_bytes)
        .sum();
    check!(
        pss <= s.total_ram - s.free_ram,
        "processes account for {} KiB, only {} KiB in use",
        pss / 1024,
        (s.total_ram - s.free_ram) / 1024
    );
    kid.kill().unwrap();
    kid.wait().unwrap();
    let i3 = my_info();
    check!(
        near(i3.private_bytes - i0.private_bytes, BYTES),
        "private again"
    );
    drop(m);
    let i4 = my_info();
    check!(
        near(i4.private_bytes, i0.private_bytes),
        "private after unmap"
    );
}

// ---- console back-pressure ------------------------------------------------------------------

fn cmdline_has(word: &str) -> bool {
    sysinfo::cmdline().is_ok_and(|c| c.split_whitespace().any(|w| w == word))
}

/// One thread floods the serial console (blank lines: printable, nothing to read) while a
/// thread per CPU sleeps 1 ms over and over and records how late it wakes. Reported, not
/// asserted: thread wake-up latency depends on the scheduling policy (a thread woken behind a
/// runnable one waits for it). What the console guarantees — no long interrupts-masked
/// sections while output drains — is asserted by the kernel self-test
/// `console::tests::console_output_keeps_interrupt_latency_low`. 32 KiB by default, 1 MiB
/// with `consolebench` on the command line.
fn console_flood() {
    let total: usize = if cmdline_has("consolebench") {
        1 << 20
    } else {
        32 << 10
    };
    let n = crate::cpus().clamp(1, 8);
    let stop = alloc::sync::Arc::new(AtomicBool::new(false));
    let mut probes = Vec::new();
    for c in 0..n {
        let stop = stop.clone();
        probes.push(
            thread::Builder::new()
                .cpu(c)
                .spawn(move || {
                    let (mut worst, mut sum, mut k) = (0u64, 0u64, 0u64);
                    while !stop.load(Ordering::Relaxed) {
                        let want = Instant::after(Duration::from_millis(1));
                        vibe_rt::time::sleep_until(want);
                        let late = Instant::now().as_nanos().saturating_sub(want.as_nanos());
                        worst = worst.max(late);
                        sum += late;
                        k += 1;
                    }
                    (worst, sum / k.max(1))
                })
                .unwrap(),
        );
    }
    vibe_rt::time::sleep(Duration::from_millis(20));
    let mut chunk = [b' '; 4096];
    chunk[4095] = b'\n';
    let t0 = Instant::now();
    let mut done = 0;
    while done < total {
        done += sys::debug_write(&chunk).unwrap() as usize;
    }
    let write_ns = t0.elapsed().as_nanos() as u64;
    stop.store(true, Ordering::Relaxed);
    let mut worst = 0;
    for (c, p) in probes.into_iter().enumerate() {
        let (w, avg) = p.join().unwrap();
        println!(
            "  console flood: cpu{} timer lateness max {} us, avg {} us",
            c,
            w / 1000,
            avg / 1000
        );
        worst = worst.max(w);
    }
    println!(
        "  console flood: {} KiB written in {} ms ({} KiB/s)",
        total / 1024,
        write_ns / 1_000_000,
        (total as u64 * 1_000_000_000 / write_ns.max(1)) / 1024
    );
    check_eq!(done, total);
    core::hint::black_box(worst);
}

// ---- hot-path micro-benchmarks ----------------------------------------------------------------

fn per_ns(t: Instant, n: u64) -> u64 {
    t.elapsed().as_nanos() as u64 / n
}

/// Prints `bench <name>: <ns>` for the syscall hot paths (always passes): channel write +
/// read in one thread, `OBJECT_WAIT_MANY` on 1/4/8 ready handles, `FUTEX_WAKE` without
/// waiters, and a futex hand-off between two threads (block + wake).
fn bench_hot_paths() {
    let n = 20_000u64;
    // Channel: write then read back (no blocking), 16 bytes.
    let (a, b) = Channel::create().unwrap();
    let (ha, hb) = (a.as_handle().raw(), b.as_handle().raw());
    let mut buf = [0u8; 64];
    let mut rr = vibe_rt::abi::ReadResult::default();
    let msg = [7u8; 16];
    for _ in 0..1000 {
        sys::channel_write(ha, &msg, &[]).unwrap();
        sys::channel_read(hb, &mut buf, &mut [], &mut rr).unwrap();
    }
    let t = Instant::now();
    for _ in 0..n {
        sys::channel_write(ha, &msg, &[]).unwrap();
        sys::channel_read(hb, &mut buf, &mut [], &mut rr).unwrap();
    }
    println!("bench channel_write_read: {} ns", per_ns(t, n));
    // wait_many on ready handles (`a` is WRITABLE): returns at once.
    for k in [1usize, 4, 8] {
        let mut items: Vec<vibe_rt::abi::WaitItem> = (0..k)
            .map(|_| vibe_rt::handle::wait_item(&a, vibe_rt::abi::signals::WRITABLE))
            .collect();
        let t = Instant::now();
        for _ in 0..n {
            vibe_rt::handle::wait_many(&mut items, None).unwrap();
        }
        println!("bench wait_many_{}: {} ns", k, per_ns(t, n));
    }
    // Futex wake with nobody waiting.
    let word = alloc::boxed::Box::new(core::sync::atomic::AtomicU32::new(0));
    let addr = &*word as *const core::sync::atomic::AtomicU32 as *const u32;
    let t = Instant::now();
    for _ in 0..n {
        sys::futex_wake(addr, 1).unwrap();
    }
    println!("bench futex_wake_empty: {} ns", per_ns(t, n));
    // Futex hand-off: two threads on one CPU pass a token (wait + wake + switch each way).
    let w = alloc::sync::Arc::new(core::sync::atomic::AtomicU32::new(0));
    let rounds = 5000u32;
    let w2 = w.clone();
    let other = thread::Builder::new()
        .cpu(0)
        .spawn(move || {
            let p = &*w2 as *const core::sync::atomic::AtomicU32 as *const u32;
            for i in 0..rounds {
                while w2.load(Ordering::Acquire) != 2 * i + 1 {
                    let _ = sys::futex_wait(p, 2 * i, u64::MAX);
                }
                w2.store(2 * i + 2, Ordering::Release);
                sys::futex_wake(p, 1).unwrap();
            }
        })
        .unwrap();
    let me = thread::Builder::new()
        .cpu(0)
        .spawn(move || {
            let p = &*w as *const core::sync::atomic::AtomicU32 as *const u32;
            let t = Instant::now();
            for i in 0..rounds {
                w.store(2 * i + 1, Ordering::Release);
                sys::futex_wake(p, 1).unwrap();
                while w.load(Ordering::Acquire) != 2 * i + 2 {
                    let _ = sys::futex_wait(p, 2 * i + 1, u64::MAX);
                }
            }
            per_ns(t, rounds as u64 * 2)
        })
        .unwrap();
    let ns = me.join().unwrap();
    other.join().unwrap();
    println!("bench futex_handoff: {} ns", ns);
}

// ---- small hardening items ---------------------------------------------------------------------

/// `child:polish.counterpoke <vct|pct|frq>`: reads a generic-timer register from EL0; must trap
/// (`CNTKCTL_EL1 = 0`); exits 0 if it did not.
fn counter_poke_child(args: &[&str]) -> i32 {
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        // SAFETY: probing system registers from EL0; a trap kills this process.
        unsafe {
            match args.first().copied().unwrap_or("vct") {
                "pct" => core::arch::asm!("mrs {0}, cntpct_el0", out(reg) v),
                "vtl" => core::arch::asm!("mrs {0}, cntv_tval_el0", out(reg) v),
                _ => core::arch::asm!("mrs {0}, cntvct_el0", out(reg) v),
            }
        }
        core::hint::black_box(v);
    }
    #[cfg(target_arch = "x86_64")]
    {
        let _ = args;
        let lo: u32;
        let hi: u32;
        // SAFETY: probes RDTSC from Ring-3; traps with #GP when CR4.TSD is set.
        unsafe {
            core::arch::asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        core::hint::black_box(((hi as u64) << 32) | lo as u64);
    }
    0
}

/// Userspace reads time through `CLOCK_GET`; the counters and timers are the kernel's.
fn el0_counters() {
    #[cfg(target_arch = "aarch64")]
    for op in ["vct", "pct", "vtl"] {
        let p = crate::child("polish.counterpoke", &[op], Vec::new(), None);
        check_eq!(p.wait().unwrap(), vibe_rt::abi::EXIT_FAULT);
    }
    #[cfg(not(target_arch = "aarch64"))]
    println!("  (generic-timer EL0 counter trap check is aarch64-only: skipped)");
}

/// `child:polish.cursorexit`: becomes the display controller (tracking on, cursor shown), says
/// so on its startup channel and exits at once.
fn cursor_exit_child() -> i32 {
    let Some(d) = vibe_rt::display::Display::take_startup() else {
        return 3;
    };
    let ch = Channel::from_handle(process::take_startup_handle(0).expect("channel"));
    let img = [0xff00_ff00u32; 64 * 64];
    let _ = d.track_cursor(true);
    let _ = d.set_cursor(&img, 0, 0);
    let _ = ch.write(b"done", &mut Vec::new());
    0
}

/// A controller exiting while the next one sets the cursor up must not reset the new state
/// (its teardown used to disable tracking / hide the cursor after the new owner enabled them).
fn display_controller_race() {
    let Some(d) = crate::t_display::display() else {
        return;
    };
    if d.info().unwrap().flags & vibe_rt::abi::display::FLAG_NO_HW_CURSOR != 0 {
        vibe_rt::println!("  (no hardware cursor: skipped)");
        return;
    }
    let img = [0xff00_00ffu32; 64 * 64];
    let all = rights::BASIC | rights::READ | rights::WRITE | rights::MAP | rights::MANAGE;
    let mut rng = crate::t_soak::Rng(0x0dd5_eed5);
    for i in 0..150 {
        let h = d.duplicate(all).unwrap().into_handle();
        let (a, b) = Channel::create().unwrap();
        let p = crate::child("polish.cursorexit", &[], vec![b.into_handle(), h], None);
        // The child is the controller now and about to exit: land somewhere in its teardown.
        let mut buf = Vec::new();
        a.recv(&mut buf, &mut Vec::new(), None).unwrap();
        let spin = rng.next() % 20_000;
        for _ in 0..spin {
            core::hint::spin_loop();
        }
        d.track_cursor(true).unwrap();
        d.set_cursor(&img, 0, 0).unwrap();
        check_eq!(p.wait().unwrap(), 0);
        let f = d.info().unwrap().flags;
        check!(
            f & vibe_rt::abi::display::FLAG_CURSOR_TRACKING != 0
                && f & vibe_rt::abi::display::FLAG_CURSOR_VISIBLE != 0,
            "round {}: our cursor state was reset by the exiting controller (flags {:#x})",
            i,
            f
        );
    }
    let _ = d.track_cursor(false);
    let _ = d.hide_cursor();
}
