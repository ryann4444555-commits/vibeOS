//! Helper child processes (`tests child:<mode> ...`).

use alloc::vec::Vec;
use core::arch::asm;

use vibe_rt::abi::signals;
use vibe_rt::channel::Channel;
use vibe_rt::process;
use vibe_rt::sync::Mutex;
use vibe_rt::time::{Duration, Instant};
use vibe_rt::vmo::{self, Vmo};
use vibe_rt::{AsHandle, println, service, sys, thread};

fn startup_channel(i: usize) -> Channel {
    Channel::from_handle(process::take_startup_handle(i).expect("startup handle"))
}

pub fn run(mode: &str, args: &[&str]) -> i32 {
    match mode {
        "wm_flood" => crate::t_desktop::flood_child(),
        "fakesshd" => crate::t_initctl::fake_sshd(args),
        "exit" => args.first().and_then(|a| a.parse().ok()).unwrap_or(0),
        // `say OUT ERR [N [CODE]]`: N times a line to the output then one to the error
        // writer (`cli`), then exits with CODE.
        "say" => {
            use core::fmt::Write;
            let mut io = vibe_rt::cli::Io::take();
            let n: u64 = args.get(2).and_then(|a| a.parse().ok()).unwrap_or(1);
            for _ in 0..n {
                let _ = writeln!(io.out, "{}", args.first().unwrap_or(&""));
                let _ = writeln!(io.err(), "{}", args.get(1).unwrap_or(&""));
            }
            args.get(3).and_then(|a| a.parse().ok()).unwrap_or(0)
        }
        // `streams`: whether an error stream was declared (`err` or `one`).
        "streams" => {
            use core::fmt::Write;
            let mut io = vibe_rt::cli::Io::take();
            let e = if io.out.has_err_stream() {
                "err"
            } else {
                "one"
            };
            let _ = writeln!(io.out, "{e}");
            0
        }
        m if m.starts_with("polish.") => crate::t_polish::child(&m[7..], args),
        m if m.starts_with("shell.") => crate::t_shell::child(&m[6..], args),
        "fswriter" => match (args.first(), args.get(1)) {
            (Some(p), Some(stop)) => crate::t_data::stream_writer(p, stop),
            _ => 2,
        },
        "fsworker" => {
            // `fsworker <dir> <id> <iters>`: filesystem churn (see `t_data::worker`).
            let (Some(dir), Some(id), Some(n)) = (args.first(), args.get(1), args.get(2)) else {
                return 2;
            };
            match crate::t_data::worker(dir, id.parse().unwrap_or(0), n.parse().unwrap_or(1)) {
                Ok(()) => 0,
                Err(e) => {
                    println!("fsworker {}: {}", id, e);
                    1
                }
            }
        }
        "block" => {
            // Block forever in the kernel (killed from outside).
            loop {
                let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
            }
        }
        "yes" => crate::t_term::yes(args),
        "netecho" => crate::t_net::echo_child(args),
        "netadmin" => crate::t_net::admin_child(),
        "secretprobe" => crate::t_secrets::probe_child(),
        "termhandles" => crate::t_secrets::termhandles_child(),
        "osrng" => crate::t_crypto::osrng_child(),
        "dit" => crate::t_crypto::dit_child(),
        "tty" => crate::t_term::tty_child(),
        "spin" => loop {
            core::hint::spin_loop();
        },
        "echo" => {
            // Echo every message (bytes + handles) back until the peer closes.
            let ch = startup_channel(0);
            let mut buf = Vec::new();
            let mut hs = Vec::new();
            loop {
                match ch.recv(&mut buf, &mut hs, None) {
                    Ok(()) => {
                        if ch.write_blocking(&buf, &mut hs).is_err() {
                            return 0;
                        }
                    }
                    Err(_) => return 0,
                }
            }
        }
        "server" => {
            // Register a service, answer one request per connection, until told to stop.
            let name = args.first().copied().unwrap_or("test.server");
            let ready = startup_channel(0);
            let l = service::register(name).expect("register");
            let _ = ready.write(b"ready", &mut Vec::new());
            loop {
                let mut items = [
                    vibe_rt::handle::wait_item(&l, signals::READABLE),
                    vibe_rt::handle::wait_item(&ready, signals::PEER_CLOSED),
                ];
                let _ = vibe_rt::handle::wait_many(&mut items, None);
                if items[1].observed & signals::PEER_CLOSED != 0 {
                    return 0;
                }
                if let Ok((c, pid)) = l.try_accept() {
                    let mut buf = Vec::new();
                    let mut hs = Vec::new();
                    if c.recv(&mut buf, &mut hs, None).is_ok() {
                        buf.extend_from_slice(&pid.to_le_bytes());
                        let _ = c.write(&buf, &mut Vec::new());
                    }
                }
            }
        }
        "threads" => {
            // Many threads: some blocked in futex waits, some spinning; then block forever.
            let n: usize = args.first().and_then(|a| a.parse().ok()).unwrap_or(8);
            let word = alloc::boxed::Box::leak(alloc::boxed::Box::new(
                core::sync::atomic::AtomicU32::new(0),
            ));
            let addr = word as *const _ as usize;
            let mut hs = Vec::new();
            for i in 0..n {
                let h = thread::spawn(move || {
                    if i % 2 == 0 {
                        loop {
                            let _ = sys::futex_wait(addr as *const u32, 0, u64::MAX);
                        }
                    } else {
                        loop {
                            core::hint::spin_loop();
                        }
                    }
                })
                .expect("spawn");
                hs.push(h);
            }
            let ready = startup_channel(0);
            let _ = ready.write(b"ready", &mut Vec::new());
            loop {
                let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
            }
        }
        "crash" => crash(args.first().copied().unwrap_or("")),
        "hog" => {
            // Allocate and touch memory until the kernel refuses (we are then killed).
            let mut maps = Vec::new();
            loop {
                let Ok(v) = Vmo::create(16 << 20) else {
                    return 3;
                };
                let Ok(m) = v.map(0, 16 << 20, vmo::READ | vmo::WRITE) else {
                    return 4;
                };
                let mut a = m.addr();
                while a < m.addr() + m.len() {
                    // SAFETY: inside our own RW mapping.
                    unsafe { (a as *mut u8).write_volatile(1) };
                    a += 4096;
                }
                maps.push(m);
            }
        }
        "display" => crate::t_display::display_child(args.first().copied().unwrap_or("exit")),
        "fuzzgfx" => {
            crate::t_display::fuzz_child(args.first().and_then(|a| a.parse().ok()).unwrap_or(1))
        }
        "ptbomb" => crate::t_review::pt_bomb_child(),
        "timerpoke" => crate::t_review::timer_poke_child(args),
        "devabuse" => crate::t_review::dev_abuse_child(args),
        "qfill" => crate::t_review::queue_fill_child(),
        "soakfuzz" => crate::t_soak::fuzz_child(args),
        "soakhold" => crate::t_soak::hold_child(),
        "soakctl" => crate::t_soak::controller_child(),
        "soakeat" => crate::t_soak::eat_child(args),
        "eatcount" => crate::t_mem::eat_count_child(),
        "work" => crate::bench_sched::work_child(args),
        "spinners" => crate::bench_sched::spinners_child(args),
        "schedstat" => crate::bench_sched::schedstat_child(args),
        "fuzz" => {
            crate::t_hostile::fuzz_child(args.first().and_then(|a| a.parse().ok()).unwrap_or(1));
            0
        }
        "spawner" => {
            // Spawn children until a limit is hit; report how many, then wait to be killed.
            let ready = startup_channel(0);
            // Every child watches `share` and exits when `_keep` (ours) closes.
            let (_keep, share) = Channel::create().expect("channel");
            let mut kids = Vec::new();
            let err = loop {
                let Ok(h) = share.as_handle().duplicate(vibe_rt::abi::rights::SAME) else {
                    break vibe_rt::Error::LIMIT;
                };
                match process::Command::new("/bin/tests")
                    .arg("child:orphan")
                    .handle(h)
                    .name("bomb")
                    .spawn()
                {
                    Ok(p) => kids.push(p),
                    Err(e) => break e,
                }
            };
            let mut msg = Vec::new();
            msg.extend_from_slice(&(kids.len() as u64).to_le_bytes());
            msg.extend_from_slice(&err.0.to_le_bytes());
            let _ = ready.write(&msg, &mut Vec::new());
            loop {
                let _ = sys::object_wait_many(core::ptr::null_mut(), 0, u64::MAX);
            }
        }
        "churn" => {
            // A busy little process: threads, channels, VMOs, then exit.
            let m = alloc::sync::Arc::new(Mutex::new(0u64));
            let mut hs = Vec::new();
            for _ in 0..3 {
                let m = m.clone();
                hs.push(
                    thread::spawn(move || {
                        let (a, b) = Channel::create().unwrap();
                        let v = Vmo::create(64 * 1024).unwrap();
                        let map = v.map(0, 64 * 1024, vmo::READ | vmo::WRITE).unwrap();
                        // SAFETY: inside our own RW mapping.
                        unsafe { map.as_mut_ptr().write_volatile(7) };
                        a.write(b"x", &mut alloc::vec![v.into_handle()]).unwrap();
                        drop(b);
                        *m.lock() += 1;
                    })
                    .unwrap(),
                );
            }
            for h in hs {
                h.join().unwrap();
            }
            let v: Vec<u8> = alloc::vec![1; 100_000];
            if v.len() == 100_000 && *m.lock() == 3 {
                0
            } else {
                1
            }
        }
        "fpu" => {
            let id: u64 = args.first().and_then(|a| a.parse().ok()).unwrap_or(1);
            if crate::t_stress::fp_work(id, Duration::from_millis(40)) {
                0
            } else {
                9
            }
        }
        "pong" => {
            // Ping-pong benchmark peer: echo fixed-size messages without allocation churn.
            let ch = startup_channel(0);
            let mut buf = [0u8; 64];
            let mut hv = [0u32; 1];
            let mut act = vibe_rt::abi::ReadResult::default();
            loop {
                match sys::channel_read(ch.as_handle().raw(), &mut buf, &mut hv, &mut act) {
                    Ok(_) => {
                        if sys::channel_write(ch.as_handle().raw(), &buf[..act.bytes as usize], &[])
                            .is_err()
                        {
                            return 0;
                        }
                    }
                    Err(vibe_rt::Error::SHOULD_WAIT) => {
                        if ch
                            .as_handle()
                            .wait(signals::READABLE | signals::PEER_CLOSED, None)
                            .is_err()
                        {
                            return 0;
                        }
                    }
                    Err(_) => return 0,
                }
            }
        }
        "orphan" => {
            let watch = startup_channel(0);
            let _ = watch.as_handle().wait(signals::PEER_CLOSED, None);
            0
        }
        "idle" => {
            let ready = startup_channel(0);
            let _ = ready.write(b"r", &mut Vec::new());
            let _ = ready.as_handle().wait(signals::PEER_CLOSED, None);
            0
        }
        other => {
            println!("tests: unknown child mode {}", other);
            2
        }
    }
}

#[inline(never)]
fn target_fn() -> u32 {
    42
}

static RODATA: [u8; 16] = [1; 16];

fn crash(kind: &str) -> i32 {
    // Each of these must get the process killed with EXIT_FAULT.
    // SAFETY: deliberately invalid accesses; the kernel kills us.
    unsafe {
        match kind {
            "null" => {
                core::ptr::read_volatile(core::ptr::null::<u64>());
            }
            "kernel_read" => {
                core::ptr::read_volatile(0xffff_0000_4000_0000usize as *const u64);
            }
            "kernel_write" => {
                core::ptr::write_volatile(0xffff_ffff_8000_0000usize as *mut u64, 1);
            }
            "wild_jump" => {
                let f: extern "C" fn() = core::mem::transmute(0x1234_5678_0000usize);
                f();
            }
            "jump_to_data" => {
                #[cfg(target_arch = "aarch64")]
                let b = alloc::boxed::Box::new([0xd503_201fu32; 16]); // NOPs on the heap
                #[cfg(target_arch = "x86_64")]
                let b = alloc::boxed::Box::new([0x9090_9090u32; 16]); // NOPs on the heap
                let f: extern "C" fn() = core::mem::transmute(b.as_ptr());
                f();
            }
            "jump_kernel" => {
                let f: extern "C" fn() = core::mem::transmute(0xffff_ffff_8000_0000usize);
                f();
            }
            "stack_overflow" => {
                #[cfg(target_arch = "aarch64")]
                asm!(
                    "2: sub sp, sp, #4096",
                    "str xzr, [sp]",
                    "b 2b",
                    options(noreturn)
                );
                #[cfg(target_arch = "x86_64")]
                asm!(
                    "2:",
                    "sub rsp, 4096",
                    "mov qword ptr [rsp], 0",
                    "jmp 2b",
                    options(noreturn)
                );
            }
            "undefined" => {
                #[cfg(target_arch = "aarch64")]
                asm!("udf #0", options(noreturn));
                #[cfg(target_arch = "x86_64")]
                asm!("ud2", options(noreturn));
            }
            "brk" => {
                #[cfg(target_arch = "aarch64")]
                asm!("brk #1", options(noreturn));
                #[cfg(target_arch = "x86_64")]
                asm!("int3", options(noreturn));
            }
            "sysreg" => {
                #[cfg(target_arch = "aarch64")]
                {
                    let v: u64;
                    asm!("mrs {}, sctlr_el1", out(reg) v);
                    core::hint::black_box(v);
                }
                #[cfg(target_arch = "x86_64")]
                {
                    let v: u64;
                    asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags));
                    core::hint::black_box(v);
                }
            }
            "write_text" => {
                core::ptr::write_volatile(target_fn as *const () as *mut u32, 0);
            }
            "write_rodata" => {
                core::ptr::write_volatile(RODATA.as_ptr() as *mut u8, 0);
            }
            "misaligned_sp" => {
                #[cfg(target_arch = "aarch64")]
                asm!(
                    "mov x9, sp",
                    "sub x9, x9, #3",
                    "mov sp, x9",
                    "str xzr, [sp]",
                    options(noreturn)
                );
                #[cfg(target_arch = "x86_64")]
                asm!(
                    "sub rsp, 3",
                    "mov qword ptr [rsp], 0",
                    "ud2",
                    options(noreturn)
                );
            }
            "unaligned_atomic" => {
                let b = alloc::boxed::Box::new([0u64; 4]);
                let p = (b.as_ptr() as usize + 1) as *const u64;
                #[cfg(target_arch = "aarch64")]
                {
                    let v: u64;
                    asm!("ldxr {}, [{}]", out(reg) v, in(reg) p);
                    core::hint::black_box(v);
                }
                #[cfg(target_arch = "x86_64")]
                {
                    asm!(
                        "lock cmpxchg [{p}], {v}",
                        p = in(reg) p,
                        v = in(reg) 0u64,
                        inout("rax") 0u64 => _,
                        options(nostack),
                    );
                }
            }
            "use_after_unmap" => {
                let v = Vmo::create(8192).unwrap();
                let m = v.map(0, 8192, vmo::READ | vmo::WRITE).unwrap();
                let p = m.as_mut_ptr();
                p.write_volatile(1);
                drop(m);
                p.write_volatile(2);
            }
            "write_file_vmo" => {
                let f = vibe_rt::fs::File::open("/bin/tests").unwrap();
                let v = f.vmo().unwrap();
                let m = v.map(0, 4096, vmo::READ).unwrap();
                m.as_mut_ptr().write_volatile(0);
            }
            "protect_then_write" => {
                let v = Vmo::create(4096).unwrap();
                let m = v.map(0, 4096, vmo::READ | vmo::WRITE).unwrap();
                m.as_mut_ptr().write_volatile(1);
                m.protect(vmo::READ).unwrap();
                m.as_mut_ptr().write_volatile(2);
            }
            "guard_below_mapping" => {
                let v = Vmo::create(4096).unwrap();
                let m = v.map(0, 4096, vmo::READ | vmo::WRITE).unwrap();
                ((m.addr() - 4096) as *mut u8).write_volatile(1);
            }
            "thread_wild" => {
                // A secondary thread faults: the whole process dies.
                let _ = sys::thread_create(0x10, 0x10, 0, u32::MAX);
                let t = Instant::now();
                while t.elapsed() < Duration::from_secs(5) {
                    vibe_rt::time::sleep(Duration::from_millis(1));
                }
            }
            _ => return 2,
        }
    }
    // Survived: that is a failure.
    5
}
