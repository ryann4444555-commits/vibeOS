//! Stress: concurrent cross-CPU ping-pong between processes, multithreaded allocator churn,
//! FP/SIMD register integrity across preemption and context switches.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
#[cfg(target_arch = "aarch64")]
use core::arch::asm;

use vibe_rt::channel::Channel;
use vibe_rt::process::Process;
use vibe_rt::thread;
use vibe_rt::time::{Duration, Instant};

use crate::{Test, check, check_eq, child};

pub static TESTS: &[Test] = &[
    Test {
        name: "stress::pingpong_many_processes",
        f: pingpong_many,
    },
    Test {
        name: "stress::alloc_churn_threads",
        f: alloc_churn,
    },
    Test {
        name: "stress::fp_simd_integrity",
        f: fp_integrity,
    },
];

fn pingpong_many() {
    let n = (crate::cpus() * 2).max(4);
    let rounds = 1500u32;
    let mut kids: Vec<Process> = Vec::new();
    let mut drivers = Vec::new();
    for i in 0..n {
        let (a, b) = Channel::create().unwrap();
        let cpus = crate::cpus();
        kids.push(child("echo", &[], vec![b.into_handle()], Some(i % cpus)));
        drivers.push(
            thread::Builder::new()
                .cpu((i + 1) % cpus)
                .spawn(move || {
                    let mut buf = Vec::new();
                    let mut hs = Vec::new();
                    for r in 0..rounds {
                        let msg = [i.to_le_bytes(), r.to_le_bytes()].concat();
                        a.write_blocking(&msg, &mut Vec::new()).unwrap();
                        a.recv(&mut buf, &mut hs, None).unwrap();
                        if buf != msg {
                            return false;
                        }
                    }
                    true
                })
                .unwrap(),
        );
    }
    for d in drivers {
        check!(d.join().unwrap(), "ping-pong payload mismatch");
    }
    for k in kids {
        check_eq!(k.wait().unwrap(), 0);
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn alloc_churn() {
    let threads = (crate::cpus() * 2).max(4) as u64;
    let hs: Vec<_> = (0..threads)
        .map(|t| {
            thread::spawn(move || {
                let mut rng = Rng(0x1234_5678 + t * 7777);
                let mut live: Vec<(Box<[u8]>, u8)> = Vec::new();
                for i in 0..6000u32 {
                    let size = match rng.next() % 100 {
                        0 => 40_000 + (rng.next() % 200_000) as usize, // large path
                        1..=10 => 2048 + (rng.next() % 30_000) as usize,
                        _ => 1 + (rng.next() % 512) as usize,
                    };
                    let tag = (i as u8) ^ (t as u8);
                    live.push((vec![tag; size].into_boxed_slice(), tag));
                    if live.len() > 48 {
                        let idx = (rng.next() % live.len() as u64) as usize;
                        let (b, tag) = live.swap_remove(idx);
                        if b.iter().any(|&x| x != tag) {
                            return false;
                        }
                    }
                }
                live.iter().all(|(b, tag)| b.iter().all(|x| x == tag))
            })
            .unwrap()
        })
        .collect();
    for h in hs {
        check!(
            h.join().unwrap(),
            "allocator returned overlapping or corrupted memory"
        );
    }
}

/// Loads a thread-specific pattern into all 32 SIMD registers and a rounding mode into FPCR,
/// keeps them there across many yields (context switches to other FP threads on the same CPU)
/// and timer preemptions, then checks nothing changed. Returns false on corruption.
#[cfg(target_arch = "aarch64")]
pub fn fp_work(id: u64, dur: Duration) -> bool {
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
        // x0 and x8 (syscall) are declared clobbered; FPCR is restored to the default below.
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
                "mov {cnt}, #60000",
                "2:",
                "sub {cnt}, {cnt}, #1",
                "and {tmp}, {cnt}, #0x3ff",
                "cbnz {tmp}, 3f",
                "mov x8, #15", // THREAD_YIELD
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
                out("x0") _, out("x8") _,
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
    // Plain float math still works.
    let x = core::hint::black_box(id as f64 + 0.5);
    (x * 2.0 - 1.0) as u64 == id * 2
}

#[cfg(not(target_arch = "aarch64"))]
pub fn fp_work(id: u64, dur: Duration) -> bool {
    let mut pattern = [0u64; 64];
    for (i, p) in pattern.iter_mut().enumerate() {
        *p = id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ ((i as u64) << 56) ^ (i as u64 * 0x0101);
    }
    let t = Instant::now();
    let mut step = 0u64;
    while t.elapsed() < dur {
        let out = core::hint::black_box(pattern);
        if out != pattern {
            return false;
        }
        if step.is_multiple_of(64) {
            thread::yield_now();
        }
        step += 1;
    }
    // Plain float math still works.
    let x = core::hint::black_box(id as f64 + 0.5);
    (x * 2.0 - 1.0) as u64 == id * 2
}

fn fp_integrity() {
    let cpus = crate::cpus();
    let mut hs = Vec::new();
    for c in 0..cpus {
        for k in 0..3u64 {
            let id = (c as u64) * 16 + k + 1;
            hs.push(
                thread::Builder::new()
                    .cpu(c)
                    .spawn(move || fp_work(id, Duration::from_millis(60)))
                    .unwrap(),
            );
        }
    }
    // Other processes doing the same on every CPU.
    let kids: Vec<Process> = (0..cpus)
        .map(|c| {
            let s = alloc::format!("{}", 1000 + c);
            child("fpu", &[&s], Vec::new(), Some(c))
        })
        .collect();
    for h in hs {
        check!(
            h.join().unwrap(),
            "FP/SIMD state corrupted across context switches"
        );
    }
    for k in kids {
        check_eq!(k.wait().unwrap(), 0);
    }
}
