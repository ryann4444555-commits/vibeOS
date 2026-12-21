//! about: the "About vibeOS" window — OS version, CPUs, memory, live uptime (a periodic
//! source of the event loop), process count, display, kernel command line; copy it all to the
//! clipboard or close.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;

use vibe_app::{Context, WindowOptions};
use vibe_rt::sysinfo;
use vibe_ui::*;

vibe_rt::entry!(main);

#[derive(Clone)]
enum Msg {
    Second,
    Copy,
    Close,
}

struct About {
    cx: Context<Msg>,
    uptime: WidgetId,
    memory: WidgetId,
    procs: WidgetId,
    status: WidgetId,
    cmdline: String,
    cpus: u32,
}

fn mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

fn uptime_text(ns: u64) -> String {
    let s = ns / 1_000_000_000;
    match (s / 86_400, s / 3600 % 24, s / 60 % 60, s % 60) {
        (0, 0, m, s) => format!("{m} min {s:02} s"),
        (0, h, m, s) => format!("{h} h {m:02} min {s:02} s"),
        (d, h, m, _) => format!("{d} d {h} h {m:02} min"),
    }
}

/// A "Label ........ value" row; returns the value label.
fn row(b: &mut Builder<'_, Msg>, name: &str, value: &str) -> WidgetId {
    let mut id = WidgetId::NONE;
    b.row().spacing(16).min_height(26).children(|b| {
        b.label(name).dim().width(110);
        b.label(value).fill().bind(&mut id);
    });
    id
}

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

impl About {
    fn new(ui: &mut Ui<Msg>, cx: &Context<Msg>) -> About {
        let si = sysinfo::system().ok();
        let cmdline = sysinfo::cmdline().unwrap_or_default();
        let cpus = si.map_or(1, |s| s.cpu_count);
        let mut a = About {
            cx: cx.clone(),
            uptime: WidgetId::NONE,
            memory: WidgetId::NONE,
            procs: WidgetId::NONE,
            status: WidgetId::NONE,
            cmdline,
            cpus,
        };
        let screen = cx.screen_size();
        ui.build(|b| {
            b.column().fill().children(|b| {
                b.column().fill().padding(24).spacing(18).children(|b| {
                    b.row().spacing(16).children(|b| {
                        b.icon(Icon::Info, 48).tone(Tone::Accent);
                        b.column().spacing(2).fill().children(|b| {
                            b.title("vibeOS");
                            b.caption(&format!(
                                "Version {} \u{b7} {} \u{b7} {}",
                                env!("CARGO_PKG_VERSION"),
                                ARCH_NAME,
                                PLATFORM_NAME
                            ));
                        });
                    });
                    b.card().spacing(2).children(|b| {
                        row(
                            b,
                            "Processor",
                            &format!(
                                "{} \u{d7} {} CPU{}",
                                cpus,
                                ARCH_NAME,
                                if cpus == 1 { "" } else { "s" }
                            ),
                        );
                        b.separator();
                        a.memory = row(b, "Memory", "");
                        b.separator();
                        a.uptime = row(b, "Uptime", "");
                        b.separator();
                        a.procs = row(b, "Processes", "");
                        b.separator();
                        row(b, "Display", &format!("{} \u{d7} {}", screen.w, screen.h));
                    });
                    b.column().spacing(6).children(|b| {
                        b.label("Kernel command line").small().dim();
                        let shown = if a.cmdline.is_empty() {
                            "(empty)"
                        } else {
                            a.cmdline.as_str()
                        };
                        b.label(shown).mono().wrap().max_lines(3);
                    });
                });
                b.row()
                    .insets(Insets::new(24, 12, 24, 12))
                    .spacing(8)
                    .style(PanelStyle::StatusBar)
                    .children(|b| {
                        b.label("").dim().small().fill().bind(&mut a.status);
                        b.button("Copy info").icon(Icon::Copy).on_click(Msg::Copy);
                        b.button("Close")
                            .primary()
                            .default_button()
                            .cancel_button()
                            .on_click(Msg::Close);
                    });
            });
        });
        a.refresh(ui);
        cx.every(1000, Msg::Second);
        a
    }

    fn refresh(&self, ui: &mut Ui<Msg>) {
        let Ok(s) = sysinfo::system() else { return };
        let used = s.total_ram.saturating_sub(s.free_ram);
        ui.set_text(
            self.memory,
            &format!("{} MiB used of {} MiB", mib(used), mib(s.total_ram)),
        );
        ui.set_text(self.uptime, &uptime_text(s.uptime_ns));
        ui.set_text(
            self.procs,
            &format!("{} processes, {} threads", s.process_count, s.thread_count),
        );
    }

    fn summary(&self) -> String {
        let s = sysinfo::system().ok();
        format!(
            "vibeOS {} ({}, {})\nCPUs: {}\nMemory: {} MiB\nUptime: {}\nCommand line: {}\n",
            env!("CARGO_PKG_VERSION"),
            ARCH_NAME,
            PLATFORM_NAME,
            self.cpus,
            s.map_or(0, |s| mib(s.total_ram)),
            s.map_or(String::new(), |s| uptime_text(s.uptime_ns)),
            self.cmdline
        )
    }
}

impl App for About {
    type Msg = Msg;
    fn update(&mut self, ui: &mut Ui<Msg>, msg: Msg) {
        match msg {
            // Nothing to show while minimized: skip the work.
            Msg::Second if self.cx.visible() => self.refresh(ui),
            Msg::Second => {}
            Msg::Copy => {
                ui.request(Request::SetClipboard(self.summary()));
                ui.set_text(self.status, "Copied to the clipboard");
            }
            Msg::Close => ui.close(),
        }
    }
}

fn main() -> i32 {
    vibe_app::run(
        WindowOptions::new("About vibeOS", 460, 440)
            .app("About", Icon::Info)
            .min_size(380, 400)
            .centered(),
        About::new,
    )
}
