//! Preview decoding heuristics — pure functions, no UI dependency.
//!
//! Order (cheapest-signal first):
//! 1. image decode (by file extension — VN archives are full of
//!    PNG/BMP/TGA; decoded under explicit size limits),
//! 2. strict UTF-8 (Ren'Py `.rpy` scripts),
//! 3. UTF-16 with BOM (many `.ss`/document files),
//! 4. BOM-less UTF-16LE (detected by the zero-high-byte ratio of
//!    ASCII-heavy text — how several engines store UTF-16),
//! 5. Shift-JIS (the dominant VN script encoding; accepted when the
//!    lossy decode produces few replacement characters),
//! 6. otherwise binary (hex view).

use encoding_rs::{UTF_16BE, UTF_16LE};

/// How a decoded entry is displayed.
#[derive(Debug)]
pub enum Preview {
    /// Decoded text plus the encoding label for the UI.
    Text { label: &'static str, text: String },
    /// Decoded raster image (the UI uploads it as a texture).
    Image { image: egui::ColorImage },
    /// Not decodable text — the UI shows a hex dump.
    Binary,
}

/// Entries larger than this are not read for the inline preview (they
/// would stall the UI thread); the user unpacks instead.
pub const MAX_INLINE_ENTRY: u64 = 16 * 1024 * 1024;
/// Only this many bytes of an entry are decoded for the preview.
pub const MAX_PREVIEW_BYTES: usize = 64 * 1024;
/// Bytes fed to the hex view.
pub const MAX_HEX_BYTES: usize = 512;

/// A U+FFFD ratio above ~5% means the encoding guess is wrong.
fn too_many_replacements(s: &str) -> bool {
    let replacements = s.matches('\u{FFFD}').count();
    replacements * 20 > s.chars().count()
}

/// Extensions the image decode path claims (case-insensitive). Anything
/// else keeps the text cascade; a listed extension that fails to
/// decode falls back to hex — engine mislabeling is common enough.
const IMAGE_EXTENSIONS: &[&str] = &[
    "bmp", "dds", "gif", "ico", "jpg", "jpeg", "png", "qoi", "tga", "tif", "tiff", "webp",
];

/// Does this entry name look like an image we can decode?
pub fn is_image_name(name: &str) -> bool {
    let Some(ext) = name.rsplit(['.', '/']).next() else {
        return false;
    };
    IMAGE_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
}

/// Hard decode caps so a hostile archive can't exhaust memory through
/// the preview path: no side beyond 16384 px, no more than 512 MiB
/// allocated by the decoder.
const MAX_IMAGE_SIDE: u32 = 16_384;
const MAX_IMAGE_ALLOC: u64 = 512 * 1024 * 1024;

/// Decode an image (by content sniffing, not extension) into pixels.
pub fn decode_image(bytes: &[u8]) -> Result<egui::ColorImage, String> {
    // `image::Limits` is `#[non_exhaustive]`: build from `default()` and
    // tighten the three fields we care about.
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_SIDE);
    limits.max_image_height = Some(MAX_IMAGE_SIDE);
    limits.max_alloc = Some(MAX_IMAGE_ALLOC);
    let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| e.to_string())?;
    let mut reader = reader;
    reader.limits(limits);
    let img = reader.decode().map_err(|e| e.to_string())?;
    let size = [img.width() as usize, img.height() as usize];
    let rgba = img.to_rgba8();
    Ok(egui::ColorImage::from_rgba_unmultiplied(size, &rgba))
}

/// Extension-aware decode for one entry: the load_preview path.
///
/// Images decode from the **full** bytes — the [`MAX_PREVIEW_BYTES`]
/// slice is a text-cascade cap, and a truncated image is a corrupt
/// image (PNG `IDAT` cut mid-stream, JPEG without its EOI, …). Text
/// keeps the cap and reports it in the returned note.
pub fn decode_entry_preview(name: &str, bytes: &[u8]) -> (Preview, Option<String>) {
    if is_image_name(name) {
        match decode_image(bytes) {
            Ok(image) => return (Preview::Image { image }, None),
            Err(reason) => {
                // Engine mislabeling happens; say why, then fall through
                // to the text/hex cascade below.
                let note = format!("Imagen no decodificable ({reason}) — mostrando bytes.");
                return decode_text_cascade(name, bytes, Some(note));
            }
        }
    }
    decode_text_cascade(name, bytes, None)
}

/// The text cascade with the preview cap applied; `note` (why an image
/// fell back) is preserved and extended, never overwritten.
fn decode_text_cascade(
    _name: &str,
    bytes: &[u8],
    note: Option<String>,
) -> (Preview, Option<String>) {
    let truncated = bytes.len() > MAX_PREVIEW_BYTES;
    let slice = &bytes[..bytes.len().min(MAX_PREVIEW_BYTES)];
    let preview = decode_preview(slice);
    let note = match (note, truncated) {
        (Some(n), true) => Some(format!(
            "{n} Mostrando los primeros {}.",
            crate::state::human_bytes(MAX_PREVIEW_BYTES as u64)
        )),
        (Some(n), false) => Some(n),
        (None, true) => Some(format!(
            "Mostrando los primeros {}.",
            crate::state::human_bytes(MAX_PREVIEW_BYTES as u64)
        )),
        (None, false) => None,
    };
    (preview, note)
}

/// Decode entry bytes for display.
pub fn decode_preview(bytes: &[u8]) -> Preview {
    if let Ok(text) = std::str::from_utf8(bytes) {
        // BOM-less UTF-16LE of ASCII-heavy text also validates as UTF-8
        // (NUL is a legal UTF-8 byte): when the NUL ratio says UTF-16,
        // route it there instead.
        if text.contains('\0') && bytes.len() % 2 == 0 {
            let zero_high = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .filter(|p| p[1] == 0)
                .count();
            if zero_high * 2 >= bytes.len() {
                let (text, _, _) = UTF_16LE.decode(bytes);
                return Preview::Text {
                    label: "UTF-16LE",
                    text: text.into_owned(),
                };
            }
        }
        return Preview::Text {
            label: "UTF-8",
            text: text.to_owned(),
        };
    }
    if bytes.len() >= 4 && bytes.len() % 2 == 0 {
        if bytes[0] == 0xFF && bytes[1] == 0xFE {
            let (text, _, _) = UTF_16LE.decode(&bytes[2..]);
            return Preview::Text {
                label: "UTF-16LE (BOM)",
                text: text.into_owned(),
            };
        }
        if bytes[0] == 0xFE && bytes[1] == 0xFF {
            let (text, _, _) = UTF_16BE.decode(&bytes[2..]);
            return Preview::Text {
                label: "UTF-16BE (BOM)",
                text: text.into_owned(),
            };
        }
    }
    // BOM-less UTF-16LE: with ASCII-heavy text over half of the high
    // bytes are zero — a strong, cheap signal.
    if bytes.len() >= 16 && bytes.len() % 2 == 0 {
        let zero_high = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|p| p[1] == 0)
            .count();
        if zero_high * 4 > bytes.len() {
            let (text, _, _) = UTF_16LE.decode(bytes);
            let text = text.into_owned();
            if !too_many_replacements(&text) {
                return Preview::Text {
                    label: "UTF-16LE",
                    text,
                };
            }
        }
    }
    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(bytes);
    let text = text.into_owned();
    if !too_many_replacements(&text) {
        return Preview::Text {
            label: "Shift-JIS",
            text,
        };
    }
    Preview::Binary
}

/// Hex-dump head: `OFFSET  xx xx …  |ascii|` lines, 16 bytes per line.
pub fn hex_dump(bytes: &[u8]) -> String {
    let mut out = String::new();
    for (li, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", li * 16));
        for (i, b) in chunk.iter().enumerate() {
            out.push_str(&format!("{b:02x} "));
            if i == 7 {
                out.push(' ');
            }
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" |");
        for b in chunk {
            let c = *b as char;
            out.push(if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// encoding_rs's high-level `Encoding::encode` for UTF-16LE does not
    /// produce UTF-16LE bytes (it prepends a BOM and emits UTF-8), so the
    /// tests build UTF-16LE the explicit way.
    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn utf8_goes_first() {
        let p = decode_preview(b"hello \xe3\x81\x82"); // あ
        match p {
            Preview::Text { label, text } => {
                assert_eq!(label, "UTF-8");
                assert!(text.contains('\u{3042}'));
            }
            Preview::Binary | Preview::Image { .. } => panic!("expected text"),
        }
    }

    #[test]
    fn shift_jis_decodes_japanese() {
        let (bytes, _, _) = encoding_rs::SHIFT_JIS.encode("こんにちは、世界。");
        let p = decode_preview(&bytes);
        match p {
            Preview::Text { label, text } => {
                assert_eq!(label, "Shift-JIS");
                assert!(text.contains("こんにちは"));
            }
            Preview::Binary | Preview::Image { .. } => panic!("expected text"),
        }
    }

    #[test]
    fn utf16_with_bom_is_recognized() {
        let mut with_bom = vec![0xFF, 0xFE];
        with_bom.extend_from_slice(&utf16le("テスト"));
        assert_eq!(with_bom.len(), 2 + 3 * 2, "3 chars x 2 bytes + BOM");
        let p = decode_preview(&with_bom);
        match p {
            Preview::Text { label, text } => {
                assert_eq!(label, "UTF-16LE (BOM)");
                assert!(text.contains("テスト"), "decoded: {text:?}");
            }
            Preview::Binary | Preview::Image { .. } => panic!("expected text"),
        }
    }

    #[test]
    fn bomless_utf16_detected_by_nul_ratio() {
        // Pure-ASCII UTF-16LE validates as UTF-8 (NUL bytes are legal);
        // the NUL-ratio heuristic must still route it to UTF-16.
        let bytes = utf16le("scenario text, plain ascii");
        let p = decode_preview(&bytes);
        match p {
            Preview::Text { label, text } => {
                assert_eq!(label, "UTF-16LE");
                assert!(text.contains("scenario"));
            }
            Preview::Binary | Preview::Image { .. } => panic!("expected text"),
        }
    }

    #[test]
    fn utf8_with_stray_nul_stays_utf8() {
        // A UTF-8 file with a few NULs must not be misrouted to UTF-16.
        let bytes = b"hello\0world\0again and more text here";
        let p = decode_preview(bytes);
        match p {
            Preview::Text { label, text } => {
                assert_eq!(label, "UTF-8");
                assert!(text.contains("hello"));
            }
            Preview::Binary | Preview::Image { .. } => panic!("expected text"),
        }
    }

    #[test]
    fn garbage_falls_back_to_binary() {
        // 0x81 needs a valid Shift-JIS trail byte; 0x3F is not one, so
        // every pair decodes to U+FFFD → replacement ratio 100%.
        let bytes = [0x81u8, 0x3F, 0x81, 0x3F, 0x81, 0x3F, 0x81, 0x3F];
        assert!(matches!(decode_preview(&bytes), Preview::Binary));
    }

    #[test]
    fn hex_dump_layout() {
        let out = hex_dump(&[0x00, 0x41, 0xFF]);
        assert!(out.starts_with("00000000  00 41 ff"), "{out}");
        assert!(out.contains("|.A.|"), "{out}");
    }

    /// 2×1 PNG, RGB: a red pixel then a blue pixel (generated with
    /// Python's zlib and reference-decoded with PIL; kept inline so the
    /// test has no fixture files).
    const TINY_PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x7b,
        0x40, 0xe8, 0xdd, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8,
        0xcf, 0x00, 0x04, 0xff, 0x01, 0x07, 0x00, 0x01, 0xff, 0xe2, 0x23, 0x9e, 0x59, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    /// Same PNG with an IHDR claiming 50000×50000 — must be rejected by
    /// the decode limits before any allocation happens.
    const HUGE_PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0xc3, 0x50, 0x00, 0x00, 0xc3, 0x50, 0x08, 0x02, 0x00, 0x00, 0x00, 0xc4,
        0xcd, 0xaa, 0x9d, 0x00, 0x00, 0x00, 0x09, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x01, 0x5e, 0xff, 0x7d, 0xf9, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45,
        0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    #[test]
    fn image_extension_detection() {
        assert!(is_image_name("bg_01.png"));
        assert!(is_image_name("data/BG.PNG"));
        assert!(is_image_name("cg\\ev15.tga"));
        assert!(is_image_name("still.jpeg"));
        assert!(is_image_name("icon.ico"));
        assert!(!is_image_name("scenario.ks"));
        assert!(!is_image_name("0.dat"));
        assert!(!is_image_name("noext"));
        // rsplit over separators must not be fooled by a dotted dir.
        assert!(!is_image_name("v1.2/sprite"));
    }

    #[test]
    fn decodes_a_real_png() {
        let img = decode_image(TINY_PNG).expect("valid png");
        assert_eq!((img.width(), img.height()), (2, 1));
        let pixels = img.pixels();
        assert_eq!(pixels.len(), 2);
        // opaque red, then opaque blue (RGBA, unpremultiplied)
        assert_eq!(pixels[0].r(), 0xFF);
        assert_eq!(pixels[0].g(), 0x00);
        assert_eq!(pixels[0].a(), 0xFF);
        assert_eq!(pixels[1].b(), 0xFF);
        assert_eq!(pixels[1].r(), 0x00);
    }

    #[test]
    fn huge_dimensions_hit_the_decode_limits() {
        let err = decode_image(HUGE_PNG).expect_err("50000x50000 must be rejected");
        assert!(!err.is_empty());
    }

    #[test]
    fn corrupt_image_fails_cleanly() {
        let err = decode_image(&TINY_PNG[..20]).expect_err("truncated png");
        assert!(!err.is_empty());
        // and something that is not an image at all
        assert!(decode_image(b"hello world, definitely not a bitmap").is_err());
    }

    #[test]
    fn image_bigger_than_the_text_cap_still_decodes() {
        // Regression: load_preview used to slice entries to
        // MAX_PREVIEW_BYTES *before* the image decode, so any CG larger
        // than 64 KiB arrived truncated and failed. The extension-aware
        // path must feed the decoder the full bytes.
        let mut encoded = Vec::new();
        {
            // Noisy pixels so the PNG payload exceeds MAX_PREVIEW_BYTES.
            let img = image::RgbaImage::from_fn(300, 300, |x, y| {
                image::Rgba([(x * 7 + y) as u8, (x ^ y) as u8, (x * 13) as u8, 255])
            });
            image::DynamicImage::ImageRgba8(img)
                .write_to(
                    &mut std::io::Cursor::new(&mut encoded),
                    image::ImageFormat::Png,
                )
                .expect("encode test png");
        }
        assert!(
            encoded.len() > MAX_PREVIEW_BYTES,
            "test premise: encoded png {} must exceed the {} text cap",
            encoded.len(),
            MAX_PREVIEW_BYTES
        );
        let (preview, note) = decode_entry_preview("cg/ev01.png", &encoded);
        assert!(matches!(preview, Preview::Image { .. }), "must decode");
        assert!(note.is_none());
    }

    #[test]
    fn text_keeps_the_preview_cap_and_reports_it() {
        let big = "línea de guion repetida muchas veces\n".repeat(4000);
        assert!(big.len() > MAX_PREVIEW_BYTES);
        let (preview, note) = decode_entry_preview("script/day01.ks", big.as_bytes());
        match preview {
            Preview::Text { label, text } => {
                assert_eq!(label, "UTF-8");
                assert!(text.contains("línea de guion"));
                assert!(text.len() < big.len());
            }
            other => panic!("expected text, got {other:?}"),
        }
        assert!(note.unwrap().contains("Mostrando los primeros"));
    }

    #[test]
    fn broken_image_falls_back_with_a_reasoned_note() {
        // 0x81 pairs with a trail byte 0x3F that is invalid in Shift-JIS
        // → 100% replacements → the text cascade also rejects it (Binary).
        let bytes = [0x81u8, 0x3F].repeat(256);
        let (preview, note) = decode_entry_preview("cg/broken.png", &bytes);
        assert!(matches!(preview, Preview::Binary));
        let note = note.expect("must explain the fallback");
        assert!(note.contains("Imagen no decodificable"), "{note}");
    }

    #[test]
    fn plain_text_file_preview_has_no_note() {
        let (preview, note) = decode_entry_preview("readme.txt", b"hola mundo");
        assert!(matches!(preview, Preview::Text { .. }));
        assert!(note.is_none());
    }
}
