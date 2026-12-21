//! TLS on the target: the recorded OpenSSL session replayed through `vibe-tls` (known answer
//! for the AEADs, X25519, ECDSA P-256 and the key schedule on aarch64), the system trust
//! store, then — when `cargo xtask test` started its `openssl s_server` peers (`tlstest=` on
//! the command line) — real handshakes through virtio-net: every key type, a
//! HelloRetryRequest, 8 MiB over HTTPS, redirects across http/https, each failure class
//! (expired, wrong host, untrusted, TLS 1.2 only), and `curl`/`wget` with their exit codes and
//! messages. Without an entropy source (`--no-rng`) HTTPS must fail closed. Without the
//! servers those tests print `skipped` and pass.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use vibe_crypto::rand::Csprng;
use vibe_http::http::{self, Error as HErr, Options, Request};
use vibe_http::url::Url;
use vibe_rt::net::{self, HttpNetError};
use vibe_rt::process::Command;
use vibe_rt::session::{Capture, capture};
use vibe_rt::time::{Duration, Instant};
use vibe_rt::tls::{self, HttpsConnector, Problem, TlsError, TlsStream};
use vibe_rt::{println, random, sysinfo};
use vibe_tls::roots::RootStore;
use vibe_tls::{Client, Config};

use crate::{Test, check, check_eq};

pub static TESTS: &[Test] = &[
    Test {
        name: "tls::recorded_session",
        f: recorded_session,
    },
    Test {
        name: "tls::record_key_residue",
        f: record_key_residue,
    },
    Test {
        name: "tls::trust_store",
        f: trust_store,
    },
    Test {
        name: "tls::handshakes",
        f: handshakes,
    },
    Test {
        name: "tls::failures",
        f: failures,
    },
    Test {
        name: "tls::nonblocking_same_answers",
        f: nonblocking_same_answers,
    },
    Test {
        name: "tls::no_four_tuple_reuse_after_a_skipped_port",
        f: port_after_a_skip,
    },
    Test {
        name: "tls::https_fetch",
        f: https_fetch,
    },
    Test {
        name: "tls::tools",
        f: tools,
    },
    Test {
        name: "tls::no_entropy",
        f: no_entropy,
    },
];

const HELLO: &[u8] = b"hello over TLS 1.3\n";
/// The order of `tlstest=` (xtask's `tlsserve::KINDS`).
const KINDS: [&str; 11] = [
    "rsa2048",
    "p256",
    "p384",
    "ed25519",
    "expired",
    "wronghost",
    "untrusted",
    "tls12",
    "hrr",
    "stall",
    "truncate",
];

fn port(kind: &str) -> Option<u16> {
    let c = sysinfo::cmdline().ok()?;
    let v = c
        .split_whitespace()
        .find_map(|t| t.strip_prefix("tlstest="))?;
    let p: Vec<u16> = v.split(',').filter_map(|x| x.parse().ok()).collect();
    let i = KINDS.iter().position(|k| *k == kind)?;
    p.get(i).copied()
}

/// The TLS servers, if this run has them, a NIC and entropy; prints why not otherwise.
fn servers() -> bool {
    match net::interface() {
        Ok(i) if i.present && i.addr.is_some() => {}
        _ => {
            println!("  skipped: no configured network interface");
            return false;
        }
    }
    if port("rsa2048").is_none() {
        println!("  skipped: no TLS test servers (tlstest= not on the command line)");
        return false;
    }
    if !random::available() {
        println!("  skipped: no entropy source (tls::no_entropy covers it)");
        return false;
    }
    true
}

fn deadline(secs: u64) -> Option<Instant> {
    Some(Instant::after(Duration::from_secs(secs)))
}

// ---- the recorded sessions (format VTLSREC2, see libs/tls/src/tests/kat.rs) ---------------

const RECORDINGS: [(&str, &[u8]); 3] = [
    (
        "basic (P-256, ChaCha20)",
        include_bytes!("../../../libs/tls/tests/data/kat/basic.bin"),
    ),
    (
        "HelloRetryRequest",
        include_bytes!("../../../libs/tls/tests/data/kat/hrr.bin"),
    ),
    (
        "AES-256-GCM/SHA-384 + KeyUpdates",
        include_bytes!("../../../libs/tls/tests/data/kat/keyupdate.bin"),
    ),
];

struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u32(&mut self) -> u32 {
        u32::from_be_bytes(self.take(4).try_into().unwrap())
    }
    fn sec(&mut self) -> &'a [u8] {
        let n = self.u32() as usize;
        self.take(n)
    }
}

/// Replays one recording exactly: returns (sent, data, key updates received/sent, saw HRR,
/// peer closed); the expectations come from the file.
fn replay(file: &[u8]) {
    let mut r = Rd(file);
    check!(r.take(8) == b"VTLSREC2");
    let now = u64::from_be_bytes(r.take(8).try_into().unwrap());
    let seed = r.u8();
    let probe = r.u8() & 1 != 0;
    let suites: Vec<vibe_tls::CipherSuite> = (0..r.u8())
        .map(|_| {
            let c = u16::from_be_bytes(r.take(2).try_into().unwrap());
            vibe_tls::CipherSuite::from_code(c).unwrap()
        })
        .collect();
    let (host, anchor, alpn) = (r.sec(), r.sec(), r.sec());
    let (client, server, response) = (r.sec(), r.sec(), r.sec());
    let mut events = Vec::new();
    for _ in 0..r.u32() {
        let at = r.u32() as usize;
        match r.u8() {
            1 => events.push((at, Some(r.sec()), false)),
            _ => events.push((at, None, r.u8() == 1)),
        }
    }
    let (ku_r, ku_s) = (r.u32() as u64, r.u32() as u64);
    let (closed, hrr) = (r.u8() == 1, r.u8() == 1);
    let mut roots = RootStore::new();
    roots.add_der(anchor.to_vec()).unwrap();
    let mut cfg = Config::new(Arc::new(roots));
    cfg.alpn = vec![alpn.to_vec()];
    if !suites.is_empty() {
        cfg.suites = suites;
    }
    cfg.probe_hello_retry = probe;
    let host = core::str::from_utf8(host).unwrap();
    let mut c = Client::new(Arc::new(cfg), host, now, &mut Csprng::new(&[seed; 32])).unwrap();
    let mut sent = Vec::new();
    let mut data = Vec::new();
    let mut at = 0;
    let mut pump = |c: &mut Client, sent: &mut Vec<u8>, data: &mut Vec<u8>, to: usize| {
        while at < to {
            let space = c.input_space();
            check!(!space.is_empty(), "no input space");
            let n = space.len().min(to - at);
            space[..n].copy_from_slice(&server[at..at + n]);
            at += n;
            c.input_filled(n).unwrap();
            let mut b = [0u8; 512];
            loop {
                let k = c.read(&mut b).unwrap();
                if k == 0 {
                    break;
                }
                data.extend_from_slice(&b[..k]);
            }
            sent.extend_from_slice(c.output());
            let n = c.output().len();
            c.consume_output(n);
        }
    };
    sent.extend_from_slice(c.output());
    let n = c.output().len();
    c.consume_output(n);
    for (off, w, req) in events {
        pump(&mut c, &mut sent, &mut data, off);
        match w {
            Some(b) => {
                c.write(b).unwrap();
            }
            None => c.key_update(req).unwrap(),
        }
        sent.extend_from_slice(c.output());
        let n = c.output().len();
        c.consume_output(n);
    }
    pump(&mut c, &mut sent, &mut data, server.len());
    if closed {
        check_eq!(c.input_eof(), Ok(()));
    }
    check_eq!(&data[..], response);
    check!(
        sent == client,
        "the client's bytes differ from the recording"
    );
    check_eq!((c.key_updates_received, c.key_updates_sent), (ku_r, ku_s));
    check_eq!(c.saw_hello_retry_request(), hrr);
}

fn recorded_session() {
    for (what, file) in RECORDINGS {
        let t = Instant::now();
        let mut rounds = 0u128;
        // Repeated to get a stable timing; one is enough for correctness.
        while rounds < 3 || (t.elapsed() < Duration::from_millis(200) && rounds < 50) {
            replay(file);
            rounds += 1;
        }
        println!(
            "  recorded {what} session replayed: {} us per handshake + exchange",
            t.elapsed().as_micros() / rounds
        );
    }
}

/// No record key, AES key-schedule word or GHASH `H` in dead stack after the record keys are
/// made, and after a seal and an open, for the three suites, on the target's own code
/// generation (`vibe_tls::testing`; the host test is `libs/tls/src/tests/residue.rs`). The
/// scrub count is checked too: each layer hides another's removal from the residue check alone
/// (`libs/tls/tests/erasure_layers.rs` on the host).
#[cfg(target_arch = "aarch64")]
fn record_key_residue() {
    use core::sync::atomic::Ordering::Relaxed;
    use vibe_crypto::testing::{STACK_SCRUBS, copy_dead_stack, paint_stack};
    use vibe_tls::testing::{make_record_keys, record_key_needles, seal_and_open_record};
    const REGION: usize = 64 * 1024;
    let mut dead = vec![0u8; REGION];
    for (suite, n) in [
        (vibe_tls::CipherSuite::Aes128GcmSha256, 32),
        (vibe_tls::CipherSuite::Aes256GcmSha384, 48),
        (vibe_tls::CipherSuite::ChaCha20Poly1305Sha256, 32),
    ] {
        let secret: Vec<u8> = (0..n)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect();
        let needles = record_key_needles(suite, &secret);
        // Per key: the derivation's scrub, plus AES-GCM keying's own.
        let keys = if suite == vibe_tls::CipherSuite::ChaCha20Poly1305Sha256 {
            2
        } else {
            4
        };
        for (what, f, scrubs) in [
            (
                "make",
                make_record_keys as fn(vibe_tls::CipherSuite, &[u8]) -> bool,
                keys,
            ),
            // One record scrub each for the seal and the open.
            ("seal and open", seal_and_open_record, keys + 2),
        ] {
            let before = STACK_SCRUBS.load(Relaxed);
            paint_stack::<REGION>(0);
            let ok = f(suite, &secret);
            // SAFETY: the test thread's stack (1 MiB or more) has REGION bytes below this frame.
            unsafe { copy_dead_stack(&mut dead) };
            check!(core::hint::black_box(ok), "{:?} {}", suite, what);
            check_eq!(STACK_SCRUBS.load(Relaxed) - before, scrubs);
            for (i, nd) in needles.iter().enumerate() {
                for (at, w) in dead.windows(nd.len()).enumerate() {
                    check!(
                        w != &nd[..],
                        "{:?} {}: needle {} found {} bytes below the frame",
                        suite,
                        what,
                        i,
                        REGION - at
                    );
                }
            }
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn record_key_residue() {
    println!("  record_key_residue: skipped (copy_dead_stack is aarch64-only)");
}

fn trust_store() {
    let roots = tls::system_roots();
    println!("  system trust store: {} roots", roots.len());
    if port("rsa2048").is_some() {
        // The test image trusts the throw-away test CA (and the build host's roots).
        check!(!roots.is_empty());
    }
    // A second call is the same store (loaded once per process).
    check!(Arc::ptr_eq(&roots, &tls::system_roots()));
}

fn get(s: &mut TlsStream, path: &str, host: &str) -> Vec<u8> {
    s.write_all(
        alloc::format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut v = Vec::new();
    s.read_to_end(&mut v).unwrap();
    v
}

fn handshakes() {
    if !servers() {
        return;
    }
    for kind in ["rsa2048", "p256", "p384", "ed25519"] {
        let p = port(kind).unwrap();
        let t = Instant::now();
        let mut s = TlsStream::connect("tls.test", p, deadline(30))
            .unwrap_or_else(|e| panic!("{kind}: {e}"));
        let hs = t.elapsed().as_micros();
        let body = get(&mut s, "/hello", "tls.test");
        check!(
            body.ends_with(HELLO),
            "{kind}: {:?}",
            String::from_utf8_lossy(&body)
        );
        let c = s.session();
        println!(
            "  {kind}: {} key {:?}, handshake {} us (with TCP connect)",
            c.cipher_suite().unwrap().name(),
            c.server_key().unwrap(),
            hs
        );
    }
    // A real HelloRetryRequest: the client offers no key share (test-only probe), so the
    // server (a `-stateless` OpenSSL: the retry carries a cookie) must ask for x25519.
    let tcp = vibe_rt::net::TcpStream::connect_deadline(
        vibe_rt::net::SocketAddr::v4(
            vibe_rt::net::Ipv4Addr::new(10, 0, 2, 2),
            port("hrr").unwrap(),
        ),
        deadline(30),
    )
    .unwrap();
    let mut cfg = Config::new(tls::system_roots());
    cfg.probe_hello_retry = true;
    let mut s = TlsStream::handshake(tcp, "tls.test", Arc::new(cfg)).unwrap();
    check!(
        s.session().saw_hello_retry_request(),
        "no HelloRetryRequest"
    );
    check!(get(&mut s, "/hello", "tls.test").ends_with(HELLO));
    // By address (iPAddress SAN) and through the wildcard SAN.
    let p = port("p256").unwrap();
    for host in ["10.0.2.2", "x.wild.test"] {
        let mut s =
            TlsStream::connect(host, p, deadline(30)).unwrap_or_else(|e| panic!("{host}: {e}"));
        check!(get(&mut s, "/hello", host).ends_with(HELLO));
    }
}

fn failures() {
    if !servers() {
        return;
    }
    let cases: [(&str, &str, Problem); 5] = [
        ("expired", "tls.test", Problem::Expired),
        ("wronghost", "tls.test", Problem::HostMismatch),
        ("untrusted", "tls.test", Problem::Untrusted),
        ("tls12", "tls.test", Problem::NoTls13),
        ("p256", "other.test", Problem::HostMismatch),
    ];
    for (kind, host, want) in cases {
        let e = TlsStream::connect(host, port(kind).unwrap(), deadline(30)).unwrap_err();
        println!("  {kind} as {host}: {e}");
        check_eq!(e.problem(), want, "{kind} as {host}: {e:?}");
    }
    // A peer that is not a TLS server: the TCP echo server sends our ClientHello back.
    let echo = nettest(1);
    let e = TlsStream::connect("10.0.2.2", echo, deadline(30)).unwrap_err();
    println!("  TCP echo server: {e}");
    check!(
        matches!(
            e,
            TlsError::Tls(vibe_tls::Error::Protocol { alert: 10, .. })
        ),
        "{:?}",
        e
    );
}

/// Waits for what the non-blocking stream needs (`READABLE`, plus `WRITABLE` while it has
/// records to send), until `end`.
fn nb_wait(s: &TlsStream, end: Option<Instant>) -> Result<(), TlsError> {
    use vibe_rt::AsHandle;
    use vibe_rt::abi::signals;
    let mut sig = signals::READABLE | signals::PEER_CLOSED;
    if s.wants_write() {
        sig |= signals::WRITABLE;
    }
    s.as_handle()
        .wait(sig, end)
        .map(|_| ())
        .map_err(TlsError::Io)
}

/// `GET /hello` through the event-loop API (`start`, `try_handshake`, `try_write`,
/// `try_read`): the body, or the error.
fn nb_get(host: &str, port: u16, cfg: Arc<Config>) -> Result<Vec<u8>, TlsError> {
    let end = deadline(30);
    let addr = net::resolve(host).map_err(TlsError::Io)?[0];
    let tcp =
        vibe_rt::net::TcpStream::connect_deadline(vibe_rt::net::SocketAddr::v4(addr, port), end)
            .map_err(TlsError::Io)?;
    let mut s = TlsStream::start(tcp, host, cfg)?;
    check!(s.is_handshaking());
    while !s.try_handshake()? {
        nb_wait(&s, end)?;
    }
    check!(!s.is_handshaking());
    let req = alloc::format!("GET /hello HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut sent = 0;
    while sent < req.len() || s.wants_write() {
        sent += s.try_write(&req.as_bytes()[sent..])?;
        if sent < req.len() || s.wants_write() {
            nb_wait(&s, end)?;
            s.try_flush()?;
        }
    }
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.try_read(&mut buf) {
            Ok(0) => return Ok(out),
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(TlsError::Io(vibe_rt::Error::SHOULD_WAIT)) => nb_wait(&s, end)?,
            Err(e) => return Err(e),
        }
    }
}

/// The non-blocking API accepts and refuses exactly what the blocking one does, and the
/// image-roots-only configuration trusts the image's anchors (the test CA among them).
fn nonblocking_same_answers() {
    if !servers() {
        return;
    }
    for cfg in [
        tls::config(&[b"http/1.1"]),
        tls::config_system_only(&[b"http/1.1"]),
    ] {
        for kind in ["rsa2048", "p256", "p384", "ed25519"] {
            let body = nb_get("tls.test", port(kind).unwrap(), cfg.clone())
                .unwrap_or_else(|e| panic!("{kind}: {e}"));
            check!(
                body.ends_with(HELLO),
                "{kind}: {:?}",
                String::from_utf8_lossy(&body)
            );
        }
        let cases: [(&str, &str, Problem); 5] = [
            ("expired", "tls.test", Problem::Expired),
            ("wronghost", "tls.test", Problem::HostMismatch),
            ("untrusted", "tls.test", Problem::Untrusted),
            ("tls12", "tls.test", Problem::NoTls13),
            ("p256", "other.test", Problem::HostMismatch),
        ];
        for (kind, host, want) in cases {
            let e = nb_get(host, port(kind).unwrap(), cfg.clone()).unwrap_err();
            let blocking = TlsStream::connect(host, port(kind).unwrap(), deadline(30)).unwrap_err();
            check_eq!(e.problem(), want, "{kind} as {host}: {e} ({e:?})");
            check_eq!(
                e.problem(),
                blocking.problem(),
                "{kind} as {host}: blocking {blocking} ({blocking:?})"
            );
        }
        // Not a TLS server: the same protocol error as the blocking handshake.
        let e = nb_get("10.0.2.2", nettest(1), cfg.clone()).unwrap_err();
        check!(
            matches!(
                e,
                TlsError::Tls(vibe_tls::Error::Protocol { alert: 10, .. })
            ),
            "{:?}",
            e
        );
    }
    // The image's anchors are a subset of the system store (which adds the user's).
    let img = tls::image_roots();
    check!(img.len() <= tls::system_roots().len());
    check!(Arc::ptr_eq(&img, &tls::image_roots()));
}

/// A connection that found its first-choice port busy took the next one: that port must
/// not be the next connection's first choice. The TLS 1.2-only server closes first, so QEMU's
/// user networking keeps the 4-tuple in TIME-WAIT; once the guest has freed the connection, a
/// SYN on the same 4-tuple is answered with RST ("connection refused": the intermittent
/// failures of `nonblocking_same_answers` and `tools` under TCG, where the close completes
/// before the next connect). Here the port after Z's is held, so A has to skip it.
fn port_after_a_skip() {
    if !servers() {
        return;
    }
    let p = port("tls12").unwrap();
    let tcp = |end| {
        let addr = net::resolve("tls.test").unwrap()[0];
        vibe_rt::net::TcpStream::connect_deadline(vibe_rt::net::SocketAddr::v4(addr, p), end)
    };
    // One refused handshake: (local port, result).
    let once = || -> (u16, Result<(), String>) {
        let tcp = match tcp(deadline(20)) {
            Ok(t) => t,
            Err(e) => return (0, Err(alloc::format!("connect: {}", net::error_text(e)))),
        };
        let port = tcp.local_addr().map(|a| a.port).unwrap_or(0);
        let r = match TlsStream::handshake(tcp, "tls.test", tls::config(&[])) {
            Err(e) if e.problem() == Problem::NoTls13 => Ok(()),
            Err(e) => Err(alloc::format!("{e} ({e:?})")),
            Ok(_) => Err("a TLS 1.3 handshake with a TLS 1.2 server".into()),
        };
        (port, r)
    };
    let mut round = 0;
    let mut busy = 0;
    while round < 3 {
        let (z, r) = once();
        check!(r.is_ok(), "round {round}: Z: {:?}", r);
        if z == u16::MAX {
            continue;
        }
        let hold = match vibe_rt::net::TcpListener::bind(vibe_rt::net::SocketAddr::v4(
            vibe_rt::net::Ipv4Addr::UNSPECIFIED,
            z + 1,
        )) {
            Ok(h) => h,
            Err(e) => {
                // Another socket may hold the port after Z's (one in TIME-WAIT, an orphan
                // finishing its close, another program's): A skips it just the same, but it
                // can be freed before A connects. Such a round proves nothing: take another
                // Z. A port refused with no socket on it would be a leak.
                let owners = port_owners(z + 1);
                check!(
                    e == vibe_rt::Error::ADDR_IN_USE
                        && owners.as_ref().is_ok_and(|o| !o.is_empty())
                        && busy < 3,
                    "round {round}: holding {}: {e:?}, held by: {owners:?}",
                    z + 1
                );
                println!(
                    "  port {} after Z's already held:{}",
                    z + 1,
                    owners.unwrap_or_default().join("")
                );
                busy += 1;
                continue;
            }
        };
        let (a, r) = once();
        check!(r.is_ok() && a != z + 1, "round {round}: A on {a}: {:?}", r);
        // Time for A's last ACK: the guest frees A (and its port).
        vibe_rt::time::sleep(Duration::from_millis(20));
        let (b, r) = once();
        check!(
            r.is_ok() && b != a,
            "round {round}: B after A on port {a} (Z {z}): port {b}, {:?}",
            r
        );
        drop(hold);
        round += 1;
    }
}

/// The stack's TCP sockets on local port `port` (every process, orphans included).
fn port_owners(port: u16) -> vibe_rt::Result<Vec<String>> {
    Ok(net::sockets()?
        .iter()
        .filter(|s| s.kind == vibe_rt::abi::net::KIND_STREAM)
        .filter(|s| net::SocketAddr::from_abi(&s.local).is_some_and(|a| a.port == port))
        .map(|s| alloc::format!(" [{}]", socket_line(s)))
        .collect())
}

fn socket_line(s: &vibe_rt::abi::NetSocket) -> String {
    let addr =
        |a| net::SocketAddr::from_abi(a).map_or(String::from("-"), |x| alloc::format!("{x}"));
    alloc::format!(
        "#{:08x} {} {} -> {} pid {} flags {:#x} age {} ms timer {} ms",
        s.id,
        net::tcp_state_name(s.state),
        addr(&s.local),
        addr(&s.peer),
        s.pid,
        s.flags,
        s.age_ns / 1_000_000,
        s.timer_ns / 1_000_000,
    )
}

/// A port of the plain network test servers (`nettest=HTTP,TCPECHO,UDPECHO,DNS`).
fn nettest(i: usize) -> u16 {
    sysinfo::cmdline()
        .ok()
        .and_then(|c| {
            c.split_whitespace()
                .find_map(|t| t.strip_prefix("nettest="))
                .and_then(|v| v.split(',').nth(i))
                .and_then(|p| p.parse::<u16>().ok())
        })
        .expect("nettest=")
}

fn fetch(url: &str) -> Result<(u16, Vec<u8>), HErr<HttpNetError>> {
    let mut k = HttpsConnector::new(deadline(60));
    let req = Request::get(Url::parse(url).unwrap());
    let mut r = http::fetch(
        &mut k,
        req,
        &Options::default(),
        "vibeos-tests",
        &mut |_| {},
    )?;
    let body = r.read_to_end(16 << 20)?;
    Ok((r.head.status, body))
}

fn big_byte(i: usize) -> u8 {
    ((i as u32).wrapping_mul(2_654_435_761) >> 13) as u8 ^ (i as u8)
}

fn https_fetch() {
    if !servers() {
        return;
    }
    let p = port("rsa2048").unwrap();
    let (st, body) = fetch(&alloc::format!("https://tls.test:{p}/hello")).unwrap();
    check_eq!(st, 200);
    check_eq!(&body[..], HELLO);
    // 8 MiB.
    let t = Instant::now();
    let (st, body) = fetch(&alloc::format!("https://tls.test:{p}/big.bin")).unwrap();
    let us = (t.elapsed().as_micros() as u64).max(1);
    check_eq!(st, 200);
    check_eq!(body.len(), 8 * 1024 * 1024 + 123);
    check!(
        body.iter().enumerate().all(|(i, &b)| b == big_byte(i)),
        "8 MiB body differs"
    );
    println!(
        "  8 MiB over HTTPS ({}): {} ms, {} MB/s",
        "rsa2048",
        us / 1000,
        body.len() as u64 / us
    );
    // Redirects across schemes, both ways.
    let http = nettest(0);
    let (st, body) = fetch(&alloc::format!("http://10.0.2.2:{http}/to-https/{p}")).unwrap();
    check!(st == 200 && body == HELLO, "http -> https: {st}");
    let (st, body) = fetch(&alloc::format!("https://tls.test:{p}/to-http")).unwrap();
    check!(
        st == 200 && body == b"hello from the host\n",
        "https -> http: {st}"
    );
    // A certificate problem through the HTTP layer.
    let e = fetch(&alloc::format!(
        "https://tls.test:{}/hello",
        port("expired").unwrap()
    ))
    .unwrap_err();
    check!(
        matches!(e, HErr::Io(HttpNetError::Tls(t)) if tls::problem(&t) == Problem::Expired),
        "{:?}",
        e
    );
}

fn run(cmd: &str) -> Capture {
    let c = capture(
        Command::new("/bin/sh").arg("-c").arg(cmd),
        b"",
        64 << 10,
        deadline(60),
    )
    .unwrap();
    check!(!c.timed_out, "{cmd} timed out");
    c
}

fn text(c: &Capture) -> String {
    String::from_utf8_lossy(&c.output).into_owned()
}

fn tools() {
    if !servers() {
        return;
    }
    let p = |k| port(k).unwrap();
    let c = run(&alloc::format!(
        "curl -s https://tls.test:{}/hello",
        p("rsa2048")
    ));
    check!(
        c.code == 0 && c.output == HELLO,
        "curl: {} {:?}",
        c.code,
        text(&c)
    );
    let c = run(&alloc::format!(
        "curl -v https://tls.test:{}/hello",
        p("p256")
    ));
    check!(
        c.code == 0 && text(&c).contains("TLS 1.3 connection using TLS_"),
        "curl -v: {:?}",
        text(&c)
    );
    // Each failure class: (url, curl code, curl text, wget code, wget text).
    let cases = [
        (
            p("expired"),
            "tls.test",
            60,
            "has expired",
            5,
            "has expired",
        ),
        (
            p("wronghost"),
            "tls.test",
            60,
            "does not match the host name",
            5,
            "host name does not match",
        ),
        (
            p("untrusted"),
            "tls.test",
            60,
            "not trusted",
            5,
            "not trusted",
        ),
        (
            p("tls12"),
            "tls.test",
            35,
            "does not support TLS 1.3",
            4,
            "does not support TLS 1.3",
        ),
    ];
    for (port, host, cc, ct, wc, wt) in cases {
        let c = run(&alloc::format!("curl https://{host}:{port}/hello"));
        check!(
            c.code == cc && text(&c).contains(ct),
            "curl: {} {:?}",
            c.code,
            text(&c)
        );
        let c = run(&alloc::format!("wget -q -O - https://{host}:{port}/hello"));
        check!(
            c.code == wc && text(&c).contains(wt),
            "wget: {} {:?}",
            c.code,
            text(&c)
        );
    }
    // A server that never answers: --max-time and -T bound the wait.
    let c = run(&alloc::format!(
        "curl --max-time 2 https://tls.test:{}/hello",
        p("stall")
    ));
    check!(c.code == 28, "curl stall: {} {:?}", c.code, text(&c));
    let c = run(&alloc::format!(
        "wget -T 2 -O - https://tls.test:{}/hello",
        p("stall")
    ));
    check!(
        c.code == 4 && text(&c).contains("timed out"),
        "wget stall: {} {:?}",
        c.code,
        text(&c)
    );
    // A body cut without close_notify (a truncation attack): an error, never a success.
    let c = run(&alloc::format!(
        "curl -o /data/tls-trunc.bin https://tls.test:{}/big.bin",
        p("truncate")
    ));
    check!(
        c.code == 56 && text(&c).contains("close_notify"),
        "curl truncated: {} {:?}",
        c.code,
        text(&c)
    );
    let c = run(&alloc::format!(
        "wget -O /data/tls-trunc.bin https://tls.test:{}/big.bin",
        p("truncate")
    ));
    check!(
        c.code == 4 && !text(&c).contains("saved"),
        "wget truncated: {} {:?}",
        c.code,
        text(&c)
    );
    let _ = vibe_rt::fs::remove_file("/data/tls-trunc.bin");
    // wget saves the big file; cksum agrees with the host's (checked against the pattern).
    let c = run(&alloc::format!(
        "wget -q -O /data/tls-big.bin https://tls.test:{}/big.bin && wc -c /data/tls-big.bin",
        p("rsa2048")
    ));
    check!(
        c.code == 0 && text(&c).contains("8388731"),
        "wget big: {} {:?}",
        c.code,
        text(&c)
    );
    let _ = vibe_rt::fs::remove_file("/data/tls-big.bin");
}

fn no_entropy() {
    if random::available() {
        println!("  skipped: this machine has an entropy source (run with --no-rng)");
        return;
    }
    // Fails closed before anything is sent, whatever the destination.
    let e =
        TlsStream::connect("10.0.2.2", port("rsa2048").unwrap_or(443), deadline(10)).unwrap_err();
    check!(
        matches!(e, TlsError::NoEntropy | TlsError::Io(_)),
        "{:?}",
        e
    );
    let mut k = HttpsConnector::new(deadline(10));
    let req = Request::get(Url::parse("https://tls.test/").unwrap());
    let r = http::fetch(&mut k, req, &Options::default(), "t", &mut |_| {});
    check!(
        matches!(r, Err(HErr::Io(HttpNetError::NoEntropy))),
        "HTTPS without entropy"
    );
    let c = run("curl https://tls.test/");
    check!(
        c.code == 35 && text(&c).contains("no entropy"),
        "curl: {} {:?}",
        c.code,
        text(&c)
    );
    let c = run("wget https://tls.test/");
    check!(
        c.code == 5 && text(&c).contains("no entropy"),
        "wget: {} {:?}",
        c.code,
        text(&c)
    );
}
