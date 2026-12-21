//! `/bin/sshd` on loopback, driven by `vibe_ssh`'s test client (feature `client`, only in
//! this test binary): a real key exchange (the client checks the host key signature and
//! that the key is the one on disk), a refused stranger, then an authorized key running a
//! command (output, exit status), one whose messages come as extended data (stderr), and a
//! pty session with Ctrl-C (one stream). Without an entropy source (`norng`), sshd must
//! refuse to start.
//!
//! `ssh::session_residue`: a whole session between the server and the test client in this
//! process (`vibe_ssh::testing`), its dead stack checked after each phase on the target's own
//! code generation, and the erasure layers counted.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use vibe_rt::net::TcpStream;
use vibe_rt::process::{Command, Process};
use vibe_rt::random::OsRng;
use vibe_rt::time::{Duration, Instant, sleep};
use vibe_rt::{Error, fs, println, random};
use vibe_ssh::HostKey;
use vibe_ssh::client::{Client, ClientEvent};
use vibe_ssh::keys::{openssh_line, parse_public_line};

use crate::{Test, check, check_eq};

pub static TESTS: &[Test] = &[
    Test {
        name: "ssh::sshd_loopback",
        f: sshd_loopback,
    },
    Test {
        name: "ssh::session_residue",
        f: session_residue,
    },
];

/// After each phase of an in-memory session (initial exchange, authentication, data both
/// ways, client- and server-initiated re-keys, the end), no direction key, shared secret or
/// ephemeral private key in dead stack; each exchange scrubbed three times (server reply,
/// client start and reply) and its temporaries erased, and a key switch erasing the key it
/// replaces (`libs/ssh/src/tests/residue.rs`, `libs/ssh/tests/erasure_layers.rs` and
/// `transport`'s unit tests on the host). The suite runs one test at a time, so the
/// process-wide counters move only for this one.
#[cfg(target_arch = "aarch64")]
fn session_residue() {
    use core::sync::atomic::Ordering::Relaxed;
    use vibe_crypto::testing::{copy_dead_stack, paint_stack};
    use vibe_ssh::testing::{
        ERASURES_CHECKED, ERASURES_MISSED, EXCHANGE_SCRUBS, PHASES, Session, exchange_counts,
        find_needles, session_needles,
    };
    const REGION: usize = 64 * 1024;
    let missed = ERASURES_MISSED.load(Relaxed);
    let mut snapshots: Vec<Vec<u8>> = (0..PHASES.len())
        .map(|_| alloc::vec![0u8; REGION])
        .collect();
    let mut s = Session::new();
    let mut exchanges = 0;
    for (i, dead) in snapshots.iter_mut().enumerate() {
        let (scrubs, checked) = (
            EXCHANGE_SCRUBS.load(Relaxed),
            ERASURES_CHECKED.load(Relaxed),
        );
        paint_stack::<REGION>(0);
        let r = s.phase(i);
        // SAFETY: the test thread's stack (1 MiB or more) has REGION bytes below this frame.
        unsafe { copy_dead_stack(dead) };
        check!(r.is_ok(), "{}: {:?}", PHASES[i], r);
        let n = s.record().hashes.len() - exchanges;
        exchanges += n;
        let (want_scrubs, want_checked) = exchange_counts(n);
        check_eq!(EXCHANGE_SCRUBS.load(Relaxed) - scrubs, want_scrubs);
        check_eq!(ERASURES_CHECKED.load(Relaxed) - checked, want_checked);
    }
    check_eq!(exchanges, 4);
    check_eq!(ERASURES_MISSED.load(Relaxed) - missed, 0);
    check!(vibe_ssh::testing::key_switch_erases_old_key());
    let rec = s.record();
    let needles = session_needles(&rec);
    check!(needles.is_ok());
    let needles = needles.unwrap_or_default();
    let mut total = 0;
    for (phase, dead) in PHASES.iter().zip(&snapshots) {
        let found = find_needles(&needles, dead);
        for (i, at) in &found {
            let n = &needles[*i];
            println!(
                "  after {}: exchange {} {} ({} bytes) {} bytes below the frame",
                phase,
                n.exchange,
                n.what,
                n.bytes.len(),
                REGION - at
            );
        }
        total += found.len();
    }
    check_eq!(total, 0);
}

#[cfg(not(target_arch = "aarch64"))]
fn session_residue() {
    println!("  session_residue: skipped (copy_dead_stack is aarch64-only)");
}

const PORT: u16 = 2201;

fn user_key() -> HostKey {
    HostKey::from_seed(&[0x5c; 32])
}

fn stranger() -> HostKey {
    HostKey::from_seed(&[0x6d; 32])
}

fn spawn_sshd() -> Process {
    Command::new("/bin/sshd")
        .args(["--port", "2201"])
        .spawn()
        .expect("spawn /bin/sshd")
}

/// A connection to sshd with the test client on it.
struct Conn {
    sock: TcpStream,
    c: Client<OsRng>,
    events: Vec<ClientEvent>,
}

impl Conn {
    fn open() -> Conn {
        let deadline = Instant::after(Duration::from_secs(10));
        let sock = loop {
            match TcpStream::connect_deadline(("127.0.0.1", PORT), Some(deadline)) {
                Ok(s) => break s,
                Err(Error::CONN_REFUSED) if Instant::now() < deadline => {
                    // sshd is still starting (first start makes the host key).
                    sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("connect to sshd: {e:?}"),
            }
        };
        let mut sock = sock;
        sock.set_read_timeout(Some(Duration::from_millis(100)));
        Conn {
            sock,
            c: Client::new(OsRng),
            events: Vec::new(),
        }
    }

    /// Moves bytes until `done(events)` or 10 s; false on timeout or a closed connection.
    fn drive(&mut self, done: impl Fn(&[ClientEvent]) -> bool) -> bool {
        let deadline = Instant::after(Duration::from_secs(10));
        let mut buf = [0u8; 4096];
        loop {
            let out = self.c.take_output();
            if !out.is_empty() && self.sock.write_all(&out).is_err() {
                return false;
            }
            self.events.extend(self.c.take_events());
            if done(&self.events) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            match self.sock.read(&mut buf) {
                Ok(0) => {
                    self.events.extend(self.c.take_events());
                    return done(&self.events);
                }
                Ok(n) => {
                    if self.c.input(&buf[..n]).is_err() {
                        return false;
                    }
                }
                Err(Error::TIMED_OUT) => {}
                Err(_) => return false,
            }
        }
    }

    fn take(&mut self) -> Vec<ClientEvent> {
        core::mem::take(&mut self.events)
    }

    /// Key exchange + `ssh-userauth`; returns the host key.
    fn handshake(&mut self) -> [u8; 32] {
        check!(self.drive(|e| e.iter().any(|x| matches!(x, ClientEvent::KexDone(_)))));
        self.c.service_request(b"ssh-userauth").unwrap();
        check!(self.drive(|e| e.contains(&ClientEvent::ServiceAccept)));
        self.take();
        self.c.host_key.unwrap()
    }

    /// Opens a session; returns (our id, the server's id).
    fn session(&mut self) -> (u32, u32) {
        let local = self.c.open_session(1 << 20, 32768).unwrap();
        check!(self.drive(|e| e.iter().any(|x| matches!(x, ClientEvent::Opened { .. }))));
        let ids = self.take().iter().find_map(|x| match x {
            ClientEvent::Opened { local: l, remote } if *l == local => Some((local, *remote)),
            _ => None,
        });
        ids.expect("session opened")
    }

    /// Output of channel `local`, its error stream (extended data) and its exit status,
    /// until the server closes it.
    fn collect(&mut self, local: u32) -> (String, String, Option<u32>) {
        check!(self.drive(|e| e.contains(&ClientEvent::Close(local))));
        let (mut text, mut err) = (String::new(), String::new());
        let mut status = None;
        for e in self.take() {
            match e {
                ClientEvent::Data(l, d) if l == local => {
                    text.push_str(&String::from_utf8_lossy(&d))
                }
                ClientEvent::ExtData(l, 1, d) if l == local => {
                    err.push_str(&String::from_utf8_lossy(&d))
                }
                ClientEvent::ExitStatus(l, s) if l == local => status = Some(s),
                _ => {}
            }
        }
        (text, err, status)
    }
}

fn sshd_loopback() {
    if !random::available() {
        // Fail closed: no entropy, no server.
        let p = spawn_sshd();
        let code = p.wait_deadline(Some(Instant::after(Duration::from_secs(10))));
        check_eq!(code, Ok(3)); // sshd's EXIT_REFUSED: a clean refusal, not restarted
        check!(TcpStream::connect(("127.0.0.1", PORT)).is_err());
        println!("  no entropy source: sshd refused to start");
        return;
    }
    if !fs::exists("/data") {
        println!("  skipped: no /data");
        return;
    }
    fs::create_dir_all("/data/etc/ssh").unwrap();
    let line = format!("{}\n", openssh_line(user_key().public(), "utest"));
    fs::write("/data/etc/ssh/authorized_keys", line.as_bytes()).unwrap();
    let p = spawn_sshd();

    // A stranger is refused (and the host key is the one sshd wrote to disk).
    let mut c = Conn::open();
    let host = c.handshake();
    let pub_line = fs::read_to_string("/data/etc/ssh/host_ed25519_key.pub").unwrap();
    check_eq!(parse_public_line(pub_line.trim()), Ok(host));
    c.c.userauth_request("vibe", &stranger(), true).unwrap();
    check!(c.drive(|e| e.contains(&ClientEvent::AuthFailure)));
    check!(!c.take().contains(&ClientEvent::AuthSuccess));

    // The authorized key: a command with output and an exit status.
    let mut c = Conn::open();
    check_eq!(c.handshake(), host);
    c.c.userauth_request("vibe", &user_key(), true).unwrap();
    check!(c.drive(|e| e.contains(&ClientEvent::AuthSuccess)));
    let (l, r) = c.session();
    c.c.exec(r, "echo guest-$TERM; echo two | wc -l; exit 3")
        .unwrap();
    let (text, err, status) = c.collect(l);
    check!(text.starts_with("guest-dumb\n"), "{:?}", text);
    check!(text.trim_end().ends_with('1'), "{:?}", text);
    check_eq!((err.as_str(), status), ("", Some(3)));
    c.c.close(r).unwrap();

    // Without a pty, messages are the client's stderr (extended data), the output its stdout.
    let (l, r) = c.session();
    c.c.exec(r, "echo out; echo e1 >&2; head /no/such; echo end")
        .unwrap();
    let (text, err, status) = c.collect(l);
    check_eq!(text, "out\nend\n");
    check!(
        err.starts_with("e1\nhead: ") && err.contains("/no/such"),
        "{:?}",
        err
    );
    check_eq!(status, Some(0));
    c.c.close(r).unwrap();

    // A pty shell on the same connection: a typed command, then Ctrl-C on a running grep
    // (the shell reports 130), then exit.
    let (l, r) = c.session();
    c.c.pty(r, "xterm", 80, 24).unwrap();
    c.c.request(r, "shell", true, &[]).unwrap();
    check!(c.drive(|e| {
        e.iter()
            .filter(|x| matches!(x, ClientEvent::Success(_)))
            .count()
            == 2
    }));
    c.c.data(r, b"echo pty-$TERM\r").unwrap();
    check!(c.drive(|e| text_of(e).contains("pty-xterm\r\n")));
    // Each step waits for the shell's answer to the previous one (the client sends only
    // inside `drive`): the echoed line ends with CR LF once the shell accepted it, and the
    // next thing it reads from its control channel is in its wait for `grep`, so the Ctrl-C
    // reaches grep, not the prompt.
    c.c.data(r, b"grep never\r").unwrap();
    check!(c.drive(|e| text_of(e).contains("grep never\r\n")));
    let before = text_of(&c.events).len();
    c.c.data(r, &[3]).unwrap();
    check!(
        c.drive(|e| text_of(e)[before..].contains("^C")),
        "{:?}",
        text_of(&c.events)
    );
    c.c.data(r, b"echo after-$?\r").unwrap();
    check!(
        c.drive(|e| text_of(e).contains("after-130")),
        "{:?}",
        text_of(&c.events)
    );
    // In a pty, one stream (as on a terminal): a message comes as output.
    c.c.data(r, b"echo pty-err >&2; exit\r").unwrap();
    let (text, err, status) = c.collect(l);
    check!(text.contains("pty-err\r\n"), "{:?}", text);
    check_eq!((err.as_str(), status), ("", Some(0)));

    let _ = p.kill();
    let _ = p.wait();
}

fn text_of(e: &[ClientEvent]) -> String {
    let mut t = String::new();
    for x in e {
        if let ClientEvent::Data(_, d) = x {
            t.push_str(&String::from_utf8_lossy(d));
        }
    }
    t
}
