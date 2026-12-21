//! The widget tree: a sidebar of sections and one page per section.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use vibe_app::{Resolution, Settings};
use vibe_rt::sysinfo;
use vibe_ui::*;

use crate::clock;
use crate::{Msg, SECTIONS};

/// Widgets the app changes after building.
#[derive(Default)]
pub struct Ids {
    pub sidebar: WidgetId,
    pub pages: Vec<WidgetId>,
    pub tiles: [WidgetId; 2],
    pub theme_caption: WidgetId,
    pub motion: WidgetId,
    pub layout: WidgetId,
    pub layout_hint: WidgetId,
    pub test_field: WidgetId,
    pub time: WidgetId,
    pub date: WidgetId,
    pub zone_caption: WidgetId,
    pub zone: WidgetId,
    pub offset: WidgetId,
    pub offset_value: WidgetId,
    pub clock24: WidgetId,
    pub disk_box: WidgetId,
    pub nodisk_box: WidgetId,
    pub ro_box: WidgetId,
    pub disk_state: WidgetId,
    pub usage: WidgetId,
    pub usage_text: WidgetId,
    pub free_text: WidgetId,
    pub prefs_text: WidgetId,
    pub resolution: WidgetId,
    pub scale: WidgetId,
    pub looks_like: WidgetId,
    pub scale_note: WidgetId,
    pub display_error: WidgetId,
    pub net: crate::network::NetIds,
    pub remote: crate::remote::RemoteIds,
}

/// The UI scales offered, as on the segmented control.
pub const SCALES: [u16; 5] = Scale::STEPS;

/// "1920 × 1200".
pub fn res_text(r: Resolution) -> String {
    format!("{} \u{d7} {}", r.width, r.height)
}

/// A "title + hint ........ control" row inside a card.
pub(crate) fn setting_row(
    b: &mut Builder<'_, Msg>,
    title: &str,
    hint: &str,
    control: impl FnOnce(&mut Builder<'_, Msg>),
) {
    b.row()
        .spacing(16)
        .min_height(44)
        .align_items(Align::Center)
        .children(|b| {
            b.column().spacing(2).fill().children(|b| {
                b.label(title);
                if !hint.is_empty() {
                    b.caption(hint).wrap();
                }
            });
            control(b);
        });
}

/// A page: scrolls, with a large title and an intro line.
pub(crate) fn page(
    b: &mut Builder<'_, Msg>,
    title: &str,
    intro: &str,
    body: impl FnOnce(&mut Builder<'_, Msg>),
) -> WidgetId {
    b.scroll()
        .fill()
        .insets(Insets::new(28, 22, 28, 24))
        .spacing(16)
        .visible(false)
        .children(|b| {
            b.column().spacing(4).children(|b| {
                b.title(title);
                b.label(intro).dim().wrap();
            });
            body(b);
        })
}

pub fn build(ui: &mut Ui<Msg>, s: &Settings) -> Ids {
    let mut ids = Ids::default();
    let items = SECTIONS
        .iter()
        .map(|(name, icon)| ListItem::new(name).icon(*icon, Tone::Accent))
        .collect();
    ui.build(|b| {
        b.row()
            .fill()
            .align(Align::Stretch)
            .align_items(Align::Stretch)
            .children(|b| {
                b.column()
                    .width(196)
                    .style(PanelStyle::Sidebar)
                    .insets(Insets::new(10, 18, 10, 12))
                    .spacing(12)
                    .children(|b| {
                        b.row()
                            .spacing(10)
                            .insets(Insets::new(8, 0, 0, 0))
                            .align_items(Align::Center)
                            .children(|b| {
                                b.icon(Icon::Settings, 22).tone(Tone::Accent);
                                b.heading("Settings");
                            });
                        b.list(VecModel { items })
                            .transparent()
                            .row_height(38)
                            .fill()
                            .on_select(Msg::Section)
                            .bind(&mut ids.sidebar);
                    });
                b.stack().fill().style(PanelStyle::Window).children(|b| {
                    let p = appearance(b, &mut ids, s);
                    ids.pages.push(p);
                    let p = display(b, &mut ids, s);
                    ids.pages.push(p);
                    let p = crate::network::build(b, &mut ids.net);
                    ids.pages.push(p);
                    let p = crate::remote::build(b, &mut ids.remote);
                    ids.pages.push(p);
                    let p = keyboard(b, &mut ids);
                    ids.pages.push(p);
                    let p = date_time(b, &mut ids, s);
                    ids.pages.push(p);
                    let p = storage(b, &mut ids);
                    ids.pages.push(p);
                    let p = about(b);
                    ids.pages.push(p);
                });
            });
    });
    ids
}

fn appearance(b: &mut Builder<'_, Msg>, ids: &mut Ids, s: &Settings) -> WidgetId {
    page(
        b,
        "Appearance",
        "How the desktop and every app look. Changes apply at once.",
        |b| {
            b.card().spacing(12).children(|b| {
                b.heading("Theme");
                b.row().spacing(18).children(|b| {
                    for (k, (name, dark)) in
                        [("Light", false), ("Dark", true)].into_iter().enumerate()
                    {
                        // Tiles share the width (up to 220 px each) at a fixed height.
                        b.column()
                            .spacing(8)
                            .fill()
                            .max_width(220)
                            .align_items(Align::Center)
                            .children(|b| {
                                b.canvas(Color::TRANSPARENT)
                                    .height(134)
                                    .align(Align::Stretch)
                                    .focusable()
                                    .cursor(CursorShape::Pointer)
                                    .on_event(if dark {
                                        |e| Msg::Tile(true, e)
                                    } else {
                                        |e| Msg::Tile(false, e)
                                    })
                                    .bind(&mut ids.tiles[k]);
                                b.label(name);
                            });
                    }
                });
                b.caption(crate::theme_caption(s.dark))
                    .wrap()
                    .bind(&mut ids.theme_caption);
            });
            b.card().children(|b| {
                b.heading("Motion");
                setting_row(
                    b,
                    "Reduce motion",
                    "Windows, menus and the launcher appear without animating.",
                    |b| {
                        b.switch(s.reduce_motion)
                            .on_toggle(Msg::Motion)
                            .bind(&mut ids.motion);
                    },
                );
            });
        },
    )
}

fn display(b: &mut Builder<'_, Msg>, ids: &mut Ids, s: &Settings) -> WidgetId {
    let choices: Vec<String> = s.resolution_choices().into_iter().map(res_text).collect();
    let refs: Vec<&str> = choices.iter().map(String::as_str).collect();
    let labels = SCALES.map(|p| format!("{p} %"));
    let scale_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let current = SCALES.iter().position(|&p| p == s.scale).unwrap_or(0);
    page(
        b,
        "Display",
        "Screen resolution and the size of everything on it. Changes apply at once.",
        |b| {
            b.card().children(|b| {
                b.heading("Resolution");
                setting_row(
                    b,
                    "Screen resolution",
                    "More pixels: sharper text at a larger scale, or more room at 100 %.",
                    |b| {
                        b.dropdown(&refs, 0)
                            .width(190)
                            .on_select(Msg::Resolution)
                            .bind(&mut ids.resolution);
                    },
                );
                b.label("")
                    .tone(Tone::Danger)
                    .small()
                    .wrap()
                    .visible(false)
                    .bind(&mut ids.display_error);
            });
            b.card().spacing(10).children(|b| {
                b.heading("Scale");
                b.caption("Makes text, controls and windows larger without blurring them.")
                    .wrap();
                b.segmented(&scale_refs, current)
                    .on_select(Msg::Scale)
                    .bind(&mut ids.scale);
                b.label("").bind(&mut ids.looks_like);
                b.caption("")
                    .wrap()
                    .visible(false)
                    .bind(&mut ids.scale_note);
            });
        },
    )
}

fn keyboard(b: &mut Builder<'_, Msg>, ids: &mut Ids) -> WidgetId {
    page(
        b,
        "Keyboard",
        "The layout applies to every app from the next key you press.",
        |b| {
            b.card().spacing(10).children(|b| {
                b.heading("Layout");
                b.radio(
                    &[
                        "English (US) \u{2014} QWERTY",
                        "Fran\u{e7}ais \u{2014} AZERTY",
                    ],
                    Some(0),
                )
                .on_select(Msg::Layout)
                .bind(&mut ids.layout);
                b.caption(crate::layout_hint("us"))
                    .wrap()
                    .bind(&mut ids.layout_hint);
            });
            b.card().spacing(10).children(|b| {
                b.heading("Try it");
                b.text_field("")
                    .placeholder("Type here to test the layout")
                    .on_change(Msg::Typed)
                    .bind(&mut ids.test_field);
                b.caption(
                    "Tip: the layout chip on the panel, next to the clock, switches layouts too.",
                )
                .wrap();
            });
        },
    )
}

fn date_time(b: &mut Builder<'_, Msg>, ids: &mut Ids, s: &Settings) -> WidgetId {
    let items = clock::zone_items();
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    page(
        b,
        "Date & time",
        "The panel clock and every app use this time zone.",
        |b| {
            b.card().spacing(4).children(|b| {
                b.row()
                    .spacing(16)
                    .align_items(Align::Center)
                    .children(|b| {
                        b.icon(Icon::Clock, 40).tone(Tone::Accent);
                        b.column().spacing(2).fill().children(|b| {
                            b.label("--:--:--")
                                .role(TextRole::Title)
                                .bind(&mut ids.time);
                            b.label("").bind(&mut ids.date);
                            b.caption(&clock::zone_caption(s.tz_minutes))
                                .bind(&mut ids.zone_caption);
                        });
                    });
            });
            b.card().children(|b| {
                b.heading("Time zone");
                setting_row(
                    b,
                    "Region",
                    "Fixed offsets: daylight saving time is not applied.",
                    |b| {
                        b.dropdown(&refs, clock::zone_index(s.tz_minutes))
                            .width(230)
                            .on_select(Msg::Zone)
                            .bind(&mut ids.zone);
                    },
                );
                b.separator();
                // The slider gets a line of its own: it stays usable in a half-screen window.
                b.column()
                    .spacing(6)
                    .insets(Insets::new(0, 6, 0, 4))
                    .children(|b| {
                        b.row().spacing(12).children(|b| {
                            b.column().spacing(2).fill().children(|b| {
                                b.label("Offset from UTC");
                                b.caption("Drag, or use the arrow keys: 15-minute steps.")
                                    .wrap();
                            });
                            b.label(&clock::offset_text(s.tz_minutes))
                                .width(96)
                                .text_align(TextAlign::Right)
                                .bind(&mut ids.offset_value);
                        });
                        b.slider(
                            clock::MIN_OFFSET as f32,
                            clock::MAX_OFFSET as f32,
                            s.tz_minutes as f32,
                        )
                        .step(15.0)
                        .align(Align::Stretch)
                        .on_change(Msg::Offset)
                        .bind(&mut ids.offset);
                    });
            });
            b.card().children(|b| {
                b.heading("Clock");
                setting_row(
                    b,
                    "24-hour time",
                    "Off: 12-hour time with AM and PM.",
                    |b| {
                        b.switch(s.clock_24h)
                            .on_toggle(Msg::Clock24)
                            .bind(&mut ids.clock24);
                    },
                );
            });
        },
    )
}

fn storage(b: &mut Builder<'_, Msg>, ids: &mut Ids) -> WidgetId {
    page(
        b,
        "Storage",
        "The persistent data volume, where your files and settings live.",
        |b| {
            ids.disk_box = b.card().spacing(10).children(|b| {
                b.row()
                    .spacing(14)
                    .align_items(Align::Center)
                    .children(|b| {
                        b.icon(Icon::Folder, 32).tone(Tone::Accent);
                        b.column().spacing(2).fill().children(|b| {
                            b.heading("Data volume");
                            b.caption("Mounted at /data \u{b7} vibe-fs, copy-on-write");
                        });
                        b.label("Writable").dim().bind(&mut ids.disk_state);
                    });
                b.progress(0.0).bind(&mut ids.usage);
                b.row().children(|b| {
                    b.label("").fill().bind(&mut ids.usage_text);
                    b.label("").dim().bind(&mut ids.free_text);
                });
                ids.ro_box = b.row().spacing(10).visible(false).children(|b| {
                    b.icon(Icon::Warning, 18).tone(Tone::Warning);
                    b.label("The volume is read-only: changes apply now but are lost at reboot.")
                        .wrap()
                        .fill();
                });
                b.separator();
                b.label("").small().dim().wrap().bind(&mut ids.prefs_text);
            });
            ids.nodisk_box = b.card().spacing(10).visible(false).children(|b| {
                b.row()
                    .spacing(14)
                    .align_items(Align::Center)
                    .children(|b| {
                        b.icon(Icon::Warning, 32).tone(Tone::Warning);
                        b.column().spacing(2).fill().children(|b| {
                            b.heading("No disk attached");
                            b.caption("There is no /data volume on this machine.");
                        });
                    });
                b.label(
                    "Settings still apply right away, but they last only until the next reboot. \
                 Start the machine with a disk (cargo xtask run attaches one) to keep them.",
                )
                .wrap();
            });
            b.row().children(|b| {
                b.spacer();
                b.button("Refresh")
                    .icon(Icon::Refresh)
                    .on_click(Msg::Refresh);
            });
        },
    )
}

fn about(b: &mut Builder<'_, Msg>) -> WidgetId {
    let si = sysinfo::system().ok();
    let cpus = si.map_or(1, |s| s.cpu_count);
    let mem = si.map_or(0, |s| s.total_ram / (1024 * 1024));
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

    page(
        b,
        "About",
        "This computer and the system running on it.",
        |b| {
            b.card().spacing(12).children(|b| {
                b.row()
                    .spacing(16)
                    .align_items(Align::Center)
                    .children(|b| {
                        b.icon(Icon::Info, 44).tone(Tone::Accent);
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
                b.separator();
                for (k, v) in [
                    (
                        "Processor",
                        format!(
                            "{} \u{d7} {} CPU{}",
                            cpus,
                            ARCH_NAME,
                            if cpus == 1 { "" } else { "s" }
                        ),
                    ),
                    ("Memory", format!("{} MiB", mem)),
                ] {
                    b.row().spacing(16).min_height(28).children(|b| {
                        b.label(k).dim().width(110);
                        b.label(&v).fill();
                    });
                }
            });
            b.row().children(|b| {
                b.spacer();
                b.button("More about this system\u{2026}")
                    .icon(Icon::Info)
                    .on_click(Msg::OpenAbout);
            });
        },
    )
}
