//! Shell builtins that are not file commands: `help`, `clear`, `history`, `uname`, `date`,
//! `uptime`, `export`, `unset`, `shift`; the `help` table and the builtin names.

use alloc::string::String;
use alloc::vec::Vec;

use sh::syntax::valid_name;
use vibe_rt::sysinfo;
use vibe_rt::time::DateTime;

use crate::Shell;

/// Every builtin (for Tab completion; `run` is a prefix, not a command).
pub const NAMES: &[&str] = &[
    "cat", "cd", "clear", "cp", "date", "df", "echo", "exit", "export", "help", "history", "jobs",
    "kill", "ls", "mem", "mkdir", "mv", "poweroff", "ps", "pwd", "reboot", "rm", "rmdir", "run",
    "shift", "stat", "sync", "threads", "touch", "uname", "unset", "uptime", "write", ":", ".",
    "[", "break", "continue", "false", "local", "printf", "read", "return", "set", "source",
    "test", "true", "wait", "basename", "command", "dirname", "mktemp", "seq", "sleep", "tee",
    "type", "which",
];

/// `name` runs inside the shell rather than as `/bin/<name>` (the bash builtins the shell
/// refuses too: they say what to use instead).
pub fn is_builtin(name: &str) -> bool {
    name != "run" && (NAMES.contains(&name) || crate::tools::unsupported(name).is_some())
}

/// `help`: (group, usage, description). New commands: add a row (and the name to `NAMES`).
const HELP: &[(&str, &str, &str)] = &[
    (
        "Files",
        "ls [-l] [path...]",
        "list directories (-l: kind, size, time)",
    ),
    ("", "cat [file...]", "print files (none: copy the input)"),
    ("", "cd [dir], pwd", "change / print the working directory"),
    (
        "",
        "mkdir [-p] <dir>...",
        "create directories (-p: with parents)",
    ),
    (
        "",
        "rm [-r] [-f] <path>...",
        "remove files (-r: directories too)",
    ),
    ("", "rmdir <dir>...", "remove empty directories"),
    ("", "mv <src>... <dst>", "move or rename"),
    ("", "cp [-r] <src>... <dst>", "copy (-r: directories)"),
    ("", "touch <file>...", "create or update the time"),
    (
        "",
        "write <file> <text...>",
        "replace a file's content with a line",
    ),
    (
        "",
        "df [path], stat <path>",
        "filesystem usage; file details",
    ),
    ("", "sync", "commit /data to disk now"),
    (
        "Programs",
        "<prog> [args] [&]",
        "run /bin/<prog> (or a path); & = background",
    ),
    (
        "",
        "run <prog> [args] [&]",
        "the same (also for a name a builtin has)",
    ),
    ("", "jobs, kill <pid>", "list / stop background jobs"),
    ("System", "ps, threads", "processes, threads"),
    ("", "mem, uptime", "memory and CPU use; time since boot"),
    ("", "uname [-a], date", "system name; date and time"),
    ("", "poweroff, reboot", "turn the machine off / restart it"),
    (
        "Shell",
        "echo [-n] [-e] ...",
        "print arguments (-e: '\\e' '\\n' '\\xHH')",
    ),
    (
        "",
        "NAME=value, export, unset",
        "set a variable; pass it to programs; remove it",
    ),
    (
        "",
        "shift [n]",
        "drop the first n (1) arguments: $2 becomes $1",
    ),
    (
        "",
        "printf [-v V] FMT ARG..., read [-r] [-p P] V...",
        "formatted output; read a line into variables",
    ),
    (
        "",
        "test/[ ], set -euxo pipefail, local, wait",
        "conditions; options; function variables",
    ),
    (
        "",
        "command -v, type, which",
        "what a name runs (function, builtin, /bin/...)",
    ),
    (
        "",
        "sleep, seq, basename, dirname, mktemp, tee",
        "small tools, built in",
    ),
    ("", "clear, history", "clear the screen; list the history"),
    ("", "help, exit [n]", ""),
];

const NOTES: &[(&str, &str)] = &[
    (
        "Syntax",
        "\"a b\", 'a b' and \\ quote; $NAME ${NAME} $?; * and ? match files",
    ),
    (
        "",
        "$0 name, $1..$9 ${10} arguments, $# count, $@ each one, $* joined",
    ),
    (
        "",
        "a | b, a; b, a && b, a || b, > f, >> f, < f, <<EOF, # comment",
    ),
    (
        "",
        "if/elif/else/fi, while/until/for ... do ... done, case ... esac, { ...; }",
    ),
    (
        "",
        "f() { ...; } (local, return), $(...), $((...)), ${x:-d} ${x#p} ${x/a/b}",
    ),
    ("", "2> f, 2>> f, 2>&1, >&2, &> f, a |& b: the error stream"),
    (
        "Keys",
        "Tab completes, Up/Down history, Ctrl-C interrupts, Ctrl-D exits",
    ),
    (
        "",
        "Ctrl-A/E start/end, Ctrl-W/K/U delete word/to end/to start",
    ),
    ("", "Ctrl-L clears the screen"),
];

impl Shell {
    /// SGR `code` in a terminal, nothing elsewhere (the serial log stays plain text).
    pub fn sgr<'a>(&self, code: &'a str) -> &'a str {
        if self.term.color && !self.redirected {
            code
        } else {
            ""
        }
    }

    /// Runs `cmd` if it is one of these builtins; `false` if it is not.
    pub fn shell_builtin(&mut self, cmd: &str, args: &[&str]) -> bool {
        match cmd {
            "export" => self.export(args),
            "unset" => match args.split_first() {
                Some((&"-f", names)) => {
                    for a in names {
                        alloc::rc::Rc::make_mut(&mut self.funcs).remove(*a);
                    }
                }
                _ => {
                    // Without `-v`, a name that is no variable but a function is the function.
                    let only_vars = args.first() == Some(&"-v");
                    for a in args.iter().filter(|a| **a != "-v") {
                        if !only_vars && self.vars.get(a).is_none() && self.funcs.contains_key(*a) {
                            alloc::rc::Rc::make_mut(&mut self.funcs).remove(*a);
                        } else {
                            self.vars.unset(a);
                            self.gone |= crate::shell::default_bit(a);
                        }
                    }
                }
            },
            "help" => self.help(),
            "shift" => self.shift(args.first().copied()),
            "clear" => self.out.push(b"\x1b[H\x1b[2J\x1b[3J"),
            "history" => {
                let h: Vec<String> = self.term.editor.history().to_vec();
                for (i, l) in h.iter().enumerate() {
                    out!(self, "{:>5}  {}\n", i + 1, l);
                }
            }
            "uname" => {
                if args.first() == Some(&"-a") {
                    #[cfg(target_arch = "aarch64")]
                    const ARCH_NAME: &str = "arm64";
                    #[cfg(target_arch = "x86_64")]
                    const ARCH_NAME: &str = "x86_64";
                    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                    const ARCH_NAME: &str = "unknown";

                    #[cfg(target_arch = "aarch64")]
                    const PLATFORM_NAME: &str = "QEMU virt";
                    #[cfg(target_arch = "x86_64")]
                    const PLATFORM_NAME: &str = "QEMU q35";
                    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
                    const PLATFORM_NAME: &str = "unknown";

                    let cpus = sysinfo::system().map_or(1, |s| s.cpu_count);
                    out!(
                        self,
                        "vibeOS {} {} {} ({} CPU{})\n",
                        env!("CARGO_PKG_VERSION"),
                        ARCH_NAME,
                        PLATFORM_NAME,
                        cpus,
                        if cpus == 1 { "" } else { "s" }
                    );
                } else {
                    out!(self, "vibeOS\n");
                }
            }
            "date" => self.date(args),
            "uptime" => {
                if let Ok(s) = sysinfo::system() {
                    let t = s.uptime_ns / 1_000_000_000;
                    out!(
                        self,
                        "up {}:{:02}:{:02}, {} processes, {} threads\n",
                        t / 3600,
                        t / 60 % 60,
                        t % 60,
                        s.process_count,
                        s.thread_count
                    );
                }
            }
            _ => return false,
        }
        true
    }

    /// `export` lists the exported variables; `export NAME[=value]...` exports them.
    fn export(&mut self, args: &[&str]) {
        if args.is_empty() {
            let mut s = String::new();
            for (k, v) in self.vars.iter().filter(|(_, v)| v.exported) {
                s.push_str(k);
                s.push('=');
                s.push_str(&v.value);
                s.push('\n');
            }
            self.out.push(s.as_bytes());
            return;
        }
        for a in args {
            let (name, mut value) = match a.split_once('=') {
                Some((n, v)) => (n, Some(String::from(v))),
                None => (*a, None),
            };
            let name = match name.strip_suffix('+') {
                Some(n) if value.is_some() => {
                    if let Some(v) = &mut value {
                        v.insert_str(0, sh::expand::Env::var(self, n).unwrap_or(""));
                    }
                    n
                }
                _ => name,
            };
            if !valid_name(name) {
                err!(self, "export: {}: not a valid name\n", name);
                continue;
            }
            // `export HOME` (and the other defaults) exports the value `$HOME` reads.
            if value.is_none()
                && self.vars.get(name).is_none()
                && matches!(name, "HOME" | "PWD" | "SHELL" | "USER" | "TMPDIR")
            {
                value = sh::expand::Env::var(self, name).map(String::from);
            }
            if let Err(why) = self.vars.export(name, value.as_deref()) {
                err!(self, "export: {}: {}\n", name, why);
            }
        }
    }

    /// `shift [n]`: `$n+1` becomes `$1`; more than `$#` is an error and changes nothing.
    fn shift(&mut self, arg: Option<&str>) {
        let count = self.params.len().saturating_sub(1);
        match arg.map_or(Ok(1), str::parse::<usize>) {
            Ok(n) if n <= count => {
                self.params.drain(1..=n);
            }
            Ok(n) => err!(self, "shift: {}: more than the {} arguments\n", n, count),
            Err(_) => err!(self, "shift: {}: not a number\n", arg.unwrap_or("")),
        }
    }

    fn help(&mut self) {
        let (b, d, r) = (
            self.sgr("\x1b[1m"),
            self.sgr("\x1b[2m"),
            self.sgr("\x1b[0m"),
        );
        let uw = HELP.iter().map(|h| h.1.len()).max().unwrap_or(0);
        for (g, usage, desc) in HELP {
            out!(self, "{b}{:<10}{r}{:<uw$}  {d}{}{r}\n", g, usage, desc);
        }
        for (g, text) in NOTES {
            out!(self, "{b}{:<10}{r}{}\n", g, text);
        }
    }

    /// `date [-u] [+FORMAT]`.
    fn date(&mut self, args: &[&str]) {
        let mut utc = false;
        let mut format = None;
        for a in args {
            match *a {
                "-u" => utc = true,
                f if f.starts_with('+') => format = Some(&f[1..]),
                o => return err!(self, "date: {}: not supported (only -u and +FORMAT)\n", o),
            }
        }
        let Ok(ns) = vibe_rt::time::wall_clock_ns() else {
            return err!(self, "date: no real-time clock\n");
        };
        // The desktop's `tz=<minutes>` boot option, if any.
        let tz: i64 = if utc {
            0
        } else {
            sysinfo::cmdline()
                .ok()
                .and_then(|c| {
                    c.split_whitespace()
                        .find_map(|a| a.strip_prefix("tz=").and_then(|v| v.parse().ok()))
                })
                .unwrap_or(0)
        };
        let local = (ns as i64 + tz * 60_000_000_000).max(0) as u64;
        let d = DateTime::from_unix_ns(local);
        if let Some(f) = format {
            return match date_format(f, &d, ns) {
                Ok(t) => out!(self, "{}\n", t),
                Err(c) => err!(
                    self,
                    "date: %{}: not supported (%Y %m %d %H %M %S %N %s %F %T %j %a %b %%)\n",
                    c
                ),
            };
        }
        let zone = if tz == 0 {
            String::from("UTC")
        } else {
            alloc::format!(
                "UTC{}{:02}:{:02}",
                if tz < 0 { '-' } else { '+' },
                tz.abs() / 60,
                tz.abs() % 60
            )
        };
        out!(
            self,
            "{} {} {:>2} {:02}:{:02}:{:02} {} {}\n",
            d.weekday_name(),
            d.month_name(),
            d.day,
            d.hour,
            d.minute,
            d.second,
            zone,
            d.year
        );
    }
}

/// `date +FORMAT`: the conversions scripts use; another is an error (its character).
fn date_format(f: &str, d: &DateTime, unix_ns: u64) -> Result<String, char> {
    use core::fmt::Write;
    let mut o = String::new();
    let mut it = f.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            o.push(c);
            continue;
        }
        let _ = match it.next() {
            Some('Y') => write!(o, "{}", d.year),
            Some('m') => write!(o, "{:02}", d.month),
            Some('d') => write!(o, "{:02}", d.day),
            Some('H') => write!(o, "{:02}", d.hour),
            Some('M') => write!(o, "{:02}", d.minute),
            Some('S') => write!(o, "{:02}", d.second),
            Some('N') => write!(o, "{:09}", d.nanosecond),
            Some('s') => write!(o, "{}", unix_ns / 1_000_000_000),
            Some('F') => write!(o, "{}-{:02}-{:02}", d.year, d.month, d.day),
            Some('T') => write!(o, "{:02}:{:02}:{:02}", d.hour, d.minute, d.second),
            Some('j') => {
                const DAYS: [u32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
                let leap = d.year.is_multiple_of(4)
                    && (!d.year.is_multiple_of(100) || d.year.is_multiple_of(400));
                let n = DAYS[(d.month as usize - 1) % 12] + d.day + (leap && d.month > 2) as u32;
                write!(o, "{n:03}")
            }
            Some('a') => write!(o, "{}", d.weekday_name()),
            Some('b') => write!(o, "{}", d.month_name()),
            Some('%') => write!(o, "%"),
            Some(c) => return Err(c),
            None => return Err('%'),
        };
    }
    Ok(o)
}
