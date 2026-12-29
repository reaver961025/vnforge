//! CJK font registration so Shift-JIS / UTF-16 previews render.
//!
//! eframe's `system_fonts` feature already installs OS fonts as
//! fallbacks on most systems; this explicit probe makes the common
//! Japanese system fonts deterministic (registered at `Lowest`
//! priority: the bundled Latin fonts keep handling ASCII, the CJK font
//! answers the rest). `None` means no candidate was found — the UI then
//! says so in the status bar instead of silently showing tofu.

/// Known-good Japanese-capable system fonts, per platform. Paths that
/// don't exist simply fail the probe.
const CANDIDATES: &[&str] = &[
    // Windows
    r"C:\Windows\Fonts\YuGothic.ttc",
    r"C:\Windows\Fonts\msgothic.ttc",
    r"C:\Windows\Fonts\meiryo.ttc",
    // macOS
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    // Linux (Debian / Fedora / Arch naming variants)
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/google-noto-sans-cjk-fonts/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/source-han-sans/SourceHanSans-Regular.ttc",
    "/usr/share/fonts/truetype/fonts-japanese-gothic.ttf",
    "/usr/share/fonts/truetype/takao-gothic/TakaoGothic.ttf",
];

/// Register the first available CJK font; returns the path used.
pub fn install_cjk_fonts(ctx: &egui::Context) -> Option<&'static str> {
    for path in CANDIDATES {
        if let Ok(bytes) = std::fs::read(path) {
            ctx.add_font(egui::FontInsert::new(
                "vnforge-cjk",
                egui::FontData::from_owned(bytes),
                vec![
                    egui::InsertFontFamily {
                        family: egui::FontFamily::Proportional,
                        priority: egui::FontPriority::Lowest,
                    },
                    egui::InsertFontFamily {
                        family: egui::FontFamily::Monospace,
                        priority: egui::FontPriority::Lowest,
                    },
                ],
            ));
            return Some(path);
        }
    }
    None
}
