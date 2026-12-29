//! `vnforge-gui`: the egui frontend of vnforge.
//!
//! Consumes only the public core API: `Registry` + `EngineAdapter::open`
//! (an `OpenArchive` handle browses entries at O(entry) cost), `*_with`
//! operations driven by `OpContext` (keys via `EngineOptions`, progress
//! via a channel-fed `ProgressSink`, cancellation via `CancelToken`),
//! `capabilities()` for the per-engine chips and the key dialog, and the
//! typed `MissingKey` error as the prompt trigger.
//!
//! The look is [modern-egui](https://github.com/marc0x71/modern-egui)
//! (MIT/Apache-2.0): one `theme::apply` call installs the modern dark
//! style; cards, semantic buttons and text helpers come from its
//! `Ui`-extension traits.

#![forbid(unsafe_code)]

mod app;
mod fonts;
mod keydialog;
mod preview;
mod state;
mod worker;

fn main() -> eframe::Result {
    // `vnforge-gui [archive]` opens the archive right away (detection
    // decides the engine) — the same drop-the-file flow, scriptable.
    let boot_path = std::env::args().nth(1).map(std::path::PathBuf::from);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 720.0])
            .with_min_inner_size([900.0, 540.0]),
        ..Default::default()
    };
    eframe::run_native(
        "vnforge",
        options,
        Box::new(|cc| Ok(Box::new(app::Gui::new(cc, boot_path)))),
    )
}
