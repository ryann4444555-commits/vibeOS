//! Scheduler tests on real processes and threads: CPU-bound processes spread over the CPUs,
//! FP/SIMD state survives migrations, the scheduler statistics in `SysInfo`/`ThreadInfo`, and
//! `soak::sched`, a churn soak (`soak=SECONDS`) that detects lost wake-ups.

use alloc::string::ToString;
use alloc::sync::Arc;
use alloc::vec::Vec;
#[cfg(target_arch = "aarch64")]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use vibe_rt::abi::{CPU_ANY, state};
use vibe_rt::process::Process;
use vibe_rt::sync::{Condvar, Mutex};
use vibe_rt::time::{Duration, Instant};
use vibe_rt::{println, sys, sysinfo, thread};

use crate::bench_sched::work;
use crate::t_soak::Rng;
use crate::{Test, check, check_eq, child};

pub static TESTS: &[Test] = &[
    Test {
        name: "sched::spread_processes",
        f: spread_processes,
    },
    Test {
        name: "sched::fp_simd_across_migrations",
        f: fp_migration,
    },
    Test {
        name: "sched::stats",
        f: stats,
    },
    Test {
        name: "soak::sched",
        f: soak,
    },
];

fn migrations() -> u64 {
    sysinfo::system().unwrap().migrations
}

/// One CPU-bound process per CPU finishes in about the time one takes alone.
fn spread_processes() {
    let cpus = crate::cpus() as usize;
    let t = Instant::now();
    work(4);
    let unit = (t.elapsed().as_nanos() as u64 / 4).max(1);
    let a = ((40_000_000 / unit).max(1)).to_string();
    let run = |n: usize| {
        let t = Instant::now();
        let kids: Vec<Process> = (0..n)
            .map(|_| child("work", &[a.as_str()], Vec::new(), None))
            .collect();
        for k in kids {
            check_eq!(k.wait().unwrap(), 0);
        }
        t.elapsed()
    };
    let one = run(1);
    let all = run(cpus);
    println!(
        "  {} CPU-bound processes on {} CPUs: {} ms (one alone: {} ms)",
        cpus,
        cpus,
        all.as_millis(),
        one.as_millis()
    );
    check!(
        all.as_micros() * 10 <= one.as_micros() * 17 + 20_000,
        "processes did not spread: {} ms vs {} ms alone",
        all.as_millis(),
        one.as_millis()
    );
}

/// Like `t_stress::fp_work`, but every other 1024 iterations it sleeps 20 us instead of
/// yielding: each sleep is a wake-up the scheduler may place on another CPU. All 32 SIMD
/// registers and FPCR stay loaded throughout.
#[cfg(target_arch = "aarch64")]
fn fp_sleepy(id: u64, dur: Duration) -> bool {
    let mut pattern = [0u64; 64];
    for (i, p) in pattern.iter_mut().enumerate() {
        *p = id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((i as u64) << 56) ^ (i as u64 * 0x0101);
    }
    let mode = (id % 4) << 22;
    let t = Instant::now();
    while t.elapsed() < dur {
        let mut out = [0u64; 64];
        let fpcr: u64;
        // SAFETY: only reads `pattern` and writes `out` (512 bytes each); every SIMD register,
        // x0-x2 and x8 (syscalls) are declared clobbered; FPCR is restored to the default.
        unsafe {
            asm!(
                "msr fpcr, {mode}",
                "ld1 {{v0.2d, v1.2d, v2.2d, v3.2d}}, [{src}], #64",
                "ld1 {{v4.2d, v5.2d, v6.2d, v7.2d}}, [{src}], #64",
                "ld1 {{v8.2d, v9.2d, v10.2d, v11.2d}}, [{src}], #64",
                "ld1 {{v12.2d, v13.2d, v14.2d, v15.2d}}, [{src}], #64",
                "ld1 {{v16.2d, v17.2d, v18.2d, v19.2d}}, [{src}], #64",
                "ld1 {{v20.2d, v21.2d, v22.2d, v23.2d}}, [{src}], #64",
                "ld1 {{v24.2d, v25.2d, v26.2d, v27.2d}}, [{src}], #64",
                "ld1 {{v28.2d, v29.2d, v30.2d, v31.2d}}, [{src}], #64",
                "mov {cnt}, #40000",
                "2:",
                "sub {cnt}, {cnt}, #1",
                "and {tmp}, {cnt}, #0x3ff",
                "cbnz {tmp}, 3f",
                "tbnz {cnt}, #10, 4f",
                "mov x8, #15", // THREAD_YIELD
                "svc #0",
                "b 3f",
                "4:",
                "mov x8, #2", // CLOCK_GET -> x0 = now (ns)
                "svc #0",
                "movz x1, #20000",
                "add x2, x0, x1",
                "mov x0, #0",
                "mov x1, #0",
                "mov x8, #6", // OBJECT_WAIT_MANY(null, 0, now + 20 us): a short sleep
                "svc #0",
                "3:",
                "cbnz {cnt}, 2b",
                "st1 {{v0.2d, v1.2d, v2.2d, v3.2d}}, [{dst}], #64",
                "st1 {{v4.2d, v5.2d, v6.2d, v7.2d}}, [{dst}], #64",
                "st1 {{v8.2d, v9.2d, v10.2d, v11.2d}}, [{dst}], #64",
                "st1 {{v12.2d, v13.2d, v14.2d, v15.2d}}, [{dst}], #64",
                "st1 {{v16.2d, v17.2d, v18.2d, v19.2d}}, [{dst}], #64",
                "st1 {{v20.2d, v21.2d, v22.2d, v23.2d}}, [{dst}], #64",
                "st1 {{v24.2d, v25.2d, v26.2d, v27.2d}}, [{dst}], #64",
                "st1 {{v28.2d, v29.2d, v30.2d, v31.2d}}, [{dst}], #64",
                "mrs {fpcr}, fpcr",
                "msr fpcr, xzr",
                mode = in(reg) mode,
                src = inout(reg) pattern.as_ptr() => _,
                dst = inout(reg) out.as_mut_ptr() => _,
                cnt = out(reg) _,
                tmp = out(reg) _,
                fpcr = out(reg) fpcr,
                out("x0") _, out("x1") _, out("x2") _, out("x8") _,
                out("v0") _, out("v1") _, out("v2") _, out("v3") _,
                out("v4") _, out("v5") _, out("v6") _, out("v7") _,
                out("v8") _, out("v9") _, out("v10") _, out("v11") _,
                out("v12") _, out("v13") _, out("v14") _, out("v15") _,
                out("v16") _, out("v17") _, out("v18") _, out("v19") _,
                out("v20") _, out("v21") _, out("v22") _, out("v23") _,
                out("v24") _, out("v25") _, out("v26") _, out("v27") _,
                out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            );
        }
        if out != pattern || fpcr & (3 << 22) != mode {
            return false;
        }
    }
    true
}

#[cfg(not(target_arch = "aarch64"))]
fn fp_sleepy(id: u64, dur: Duration) -> bool {
    let t = Instant::now();
    let mut step = 0u64;
    while t.elapsed() < dur {
        let x = core::hint::black_box(id as f64 + 0.5);
        if (x * 2.0 - 1.0) as u64 != id * 2 {
            return false;
        }
        if step.is_multiple_of(2) {
            thread::yield_now();
        } else {
            vibe_rt::time::sleep(Duration::from_micros(20));
        }
        step += 1;
    }
    true
}

/// Rotates a short-lived pinned spinner over every CPU until `stop`, so free threads keep
/// being pushed, stolen and placed on other CPUs.
fn bouncer(stop: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let cpus = crate::cpus();
        let mut k = 0;
        while !stop.load(Ordering::Relaxed) {
            let h = thread::Builder::new()
                .cpu(k % cpus)
                .spawn(|| {
                    let t = Instant::now();
                    while t.elapsed() < Duration::from_millis(3) {
                        core::hint::spin_loop();
                    }
                })
                .unwrap();
            h.join().unwrap();
            k += 1;
        }
    })
    .unwrap()
}

fn fp_migration() {
    let cpus = crate::cpus() as u64;
    let m0 = migrations();
    let stop = Arc::new(AtomicBool::new(false));
    let b = bouncer(stop.clone());
    let hs: Vec<_> = (0..2 * cpus + 1)
        .map(|i| thread::spawn(move || fp_sleepy(i + 1, Duration::from_millis(300))).unwrap())
        .collect();
    let ok = hs.into_iter().all(|h| h.join().unwrap());
    stop.store(true, Ordering::Relaxed);
    b.join().unwrap();
    let moved = migrations() - m0;
    println!(
        "  {} FP threads on {} CPUs: {} migrations",
        2 * cpus + 1,
        cpus,
        moved
    );
    check!(ok, "FP/SIMD state corrupted across a migration");
    if cpus > 1 {
        check!(moved > 0, "no thread migrated");
    }
}

/// `SysInfo` run queues / interrupt counters and `ThreadInfo::cpu` are sane.
fn stats() {
    let cpus = crate::cpus();
    let stop = Arc::new(AtomicU32::new(0));
    let hs: Vec<_> = (0..cpus)
        .map(|_| {
            let s = stop.clone();
            thread::spawn(move || {
                while s.load(Ordering::Relaxed) == 0 {
                    core::hint::spin_loop();
                }
            })
            .unwrap()
        })
        .collect();
    vibe_rt::time::sleep(Duration::from_millis(20));
    let s = sysinfo::system().unwrap();
    let ts = sysinfo::threads().unwrap();
    stop.store(1, Ordering::Relaxed);
    for h in hs {
        h.join().unwrap();
    }
    let total: u32 = s.run_queue.iter().sum();
    println!(
        "  run queues {:?}, {} irqs ({} IPIs), {} migrations",
        &s.run_queue[..cpus as usize],
        s.irqs,
        s.ipis,
        s.migrations
    );
    check!(total >= cpus, "run queues {:?} miss our spinners", s.run_queue);
    check!(s.irqs > 0);
    check!(s.run_queue[cpus as usize..].iter().all(|&q| q == 0));
    for t in ts.iter().filter(|t| t.state != state::EXITED) {
        check!(t.cpu < cpus, "thread {} reports cpu {}", t.tid, t.cpu);
    }
}

/// `soak=SECONDS` from the kernel command line (0: skipped).
fn soak_secs() -> u64 {
    let Ok(c) = sysinfo::cmdline() else { return 0 };
    c.split_whitespace()
        .find_map(|t| t.strip_prefix("soak="))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

const RING: usize = 10;

fn below(r: &mut Rng, n: u64) -> u64 {
    r.next() % n.max(1)
}

/// Random churn while a token ring of threads (infinite futex waits: a lost wake-up stalls
/// it for good) and a condvar producer/consumer group must keep making progress.
fn soak() {
    let secs = soak_secs();
    if secs == 0 {
        println!("  soak::sched skipped (no soak=SECONDS)");
        return;
    }
    let base = sysinfo::system().unwrap();
    let stop = Arc::new(AtomicU32::new(0));
    let token = Arc::new(AtomicU32::new(0));
    let progress: Arc<Vec<AtomicU64>> = Arc::new((0..RING + 2).map(|_| AtomicU64::new(0)).collect());
    let mut hs = Vec::new();
    for i in 0..RING {
        let (stop, token, progress) = (stop.clone(), token.clone(), progress.clone());
        // Half the ring is pinned (to a CPU chosen per thread), half free.
        let cpu = if i % 2 == 0 { i as u32 % crate::cpus() } else { CPU_ANY };
        hs.push(
            thread::Builder::new()
                .cpu(cpu)
                .spawn(move || {
                    let mut rng = Rng(0x5eed + i as u64);
                    loop {
                        let mut cur = token.load(Ordering::Acquire);
                        while cur as usize != i && stop.load(Ordering::Acquire) == 0 {
                            let _ = sys::futex_wait(token.as_ptr(), cur, u64::MAX);
                            cur = token.load(Ordering::Acquire);
                        }
                        if stop.load(Ordering::Acquire) != 0 {
                            break;
                        }
                        match below(&mut rng, 4) {
                            0 => thread::yield_now(),
                            1 => vibe_rt::time::sleep(Duration::from_micros(below(&mut rng, 300))),
                            _ => {
                                let t = Instant::now();
                                let d = Duration::from_micros(below(&mut rng, 200));
                                while t.elapsed() < d {
                                    core::hint::spin_loop();
                                }
                            }
                        }
                        progress[i].fetch_add(1, Ordering::Relaxed);
                        token.store(((i + 1) % RING) as u32, Ordering::Release);
                        sys::futex_wake(token.as_ptr(), u32::MAX).unwrap();
                    }
                })
                .unwrap(),
        );
    }
    // Producer/consumer through a Mutex + Condvar (futex based), no timeouts.
    let q = Arc::new((Mutex::new(Vec::<u64>::new()), Condvar::new()));
    for role in 0..2 {
        let (stop, q, progress) = (stop.clone(), q.clone(), progress.clone());
        hs.push(
            thread::spawn(move || {
                let mut rng = Rng(77 + role as u64);
                while stop.load(Ordering::Acquire) == 0 {
                    let (m, cv) = &*q;
                    let mut g = m.lock();
                    if role == 0 {
                        g.push(rng.next());
                        cv.notify_all();
                        drop(g);
                        if below(&mut rng, 8) == 0 {
                            vibe_rt::time::sleep(Duration::from_micros(below(&mut rng, 200)));
                        }
                    } else {
                        while g.is_empty() && stop.load(Ordering::Acquire) == 0 {
                            g = cv.wait(g);
                        }
                        g.clear();
                    }
                    progress[RING + role].fetch_add(1, Ordering::Relaxed);
                }
            })
            .unwrap(),
        );
    }
    // Churn: short threads with random affinity, child processes killed at random moments.
    let churn = {
        let stop = stop.clone();
        thread::spawn(move || {
            let cpus = crate::cpus();
            let mut rng = Rng(99);
            let (mut threads, mut procs, mut kills) = (0u64, 0u64, 0u64);
            let mut kids: Vec<Process> = Vec::new();
            while stop.load(Ordering::Acquire) == 0 {
                match below(&mut rng, 5) {
                    0 | 1 => {
                        let cpu = if below(&mut rng, 3) == 0 { below(&mut rng, cpus as u64) as u32 } else { CPU_ANY };
                        let spin = below(&mut rng, 2000);
                        let ts: Vec<_> = (0..1 + below(&mut rng, 6))
                            .map(|_| {
                                thread::Builder::new()
                                    .cpu(cpu)
                                    .stack_size(16 * 1024)
                                    .spawn(move || {
                                        let t = Instant::now();
                                        while t.elapsed() < Duration::from_micros(spin) {
                                            core::hint::spin_loop();
                                        }
                                        vibe_rt::time::sleep(Duration::from_micros(spin / 2));
                                    })
                            })
                            .filter_map(|r| r.ok())
                            .collect();
                        threads += ts.len() as u64;
                        for t in ts {
                            t.join().unwrap();
                        }
                    }
                    2 => {
                        let cpu = if below(&mut rng, 2) == 0 { Some(below(&mut rng, cpus as u64) as u32) } else { None };
                        let mode = if below(&mut rng, 2) == 0 { "spin" } else { "fpu" };
                        let n = (below(&mut rng, 1000) + 1).to_string();
                        kids.push(child(mode, &[n.as_str()], Vec::new(), cpu));
                        procs += 1;
                    }
                    3 => {
                        if !kids.is_empty() {
                            let k = kids.swap_remove(below(&mut rng, kids.len() as u64) as usize);
                            let _ = k.kill();
                            let _ = k.wait();
                            kills += 1;
                        }
                    }
                    _ => vibe_rt::time::sleep(Duration::from_micros(below(&mut rng, 2000))),
                }
                kids.retain(|k| !matches!(k.try_wait(), Ok(Some(_))));
                while kids.len() > 8 {
                    let k = kids.remove(0);
                    let _ = k.kill();
                    let _ = k.wait();
                    kills += 1;
                }
            }
            for k in kids {
                let _ = k.kill();
                let _ = k.wait();
            }
            (threads, procs, kills)
        })
        .unwrap()
    };
    // Watchdog: every group must advance within any 3 s window.
    let t0 = Instant::now();
    let mut last: Vec<u64> = progress.iter().map(|p| p.load(Ordering::Relaxed)).collect();
    let mut last_change = Instant::now();
    let mut next_report = Instant::now() + Duration::from_secs(30);
    while t0.elapsed() < Duration::from_secs(secs) {
        vibe_rt::time::sleep(Duration::from_millis(250));
        let now: Vec<u64> = progress.iter().map(|p| p.load(Ordering::Relaxed)).collect();
        let ring_moved = now[..RING].iter().sum::<u64>() > last[..RING].iter().sum::<u64>();
        let pc_moved = now[RING..] != last[RING..];
        if ring_moved && pc_moved {
            last_change = Instant::now();
        }
        check!(
            last_change.elapsed() < Duration::from_secs(3),
            "no progress for 3 s (lost wake-up?): ring {:?}, producer/consumer {:?}, token {}",
            &now[..RING],
            &now[RING..],
            token.load(Ordering::Relaxed)
        );
        last = now;
        if Instant::now() >= next_report {
            next_report = next_report + Duration::from_secs(30);
            let s = sysinfo::system().unwrap();
            println!(
                "  soak sched {} s: ring passes {}, items {}, {} migrations, {} IPIs",
                t0.elapsed().as_secs(),
                last[..RING].iter().sum::<u64>(),
                last[RING],
                s.migrations,
                s.ipis
            );
        }
    }
    stop.store(1, Ordering::Release);
    sys::futex_wake(token.as_ptr(), u32::MAX).unwrap();
    q.1.notify_all();
    for h in hs {
        h.join().unwrap();
    }
    let (threads, procs, kills) = churn.join().unwrap();
    let s = sysinfo::system().unwrap();
    println!(
        "  soak sched done: ring passes {}, items {}, churn {} threads / {} processes / {} kills, {} migrations",
        last[..RING].iter().sum::<u64>(),
        last[RING],
        threads,
        procs,
        kills,
        s.migrations - base.migrations
    );
    // Everything we started is gone again.
    let t = Instant::now();
    let mut s = sysinfo::system().unwrap();
    while (s.process_count != base.process_count || s.thread_count != base.thread_count)
        && t.elapsed() < Duration::from_secs(2)
    {
        vibe_rt::time::sleep(Duration::from_millis(5));
        s = sysinfo::system().unwrap();
    }
    check_eq!(s.process_count, base.process_count);
    check_eq!(s.thread_count, base.thread_count);
}
