//! Preview decoding heuristics — pure functions, no egui dependency.
//!
//! Order (cheapest-signal first):
//! 1. strict UTF-8 (Ren'Py `.rpy` scripts),
//! 2. UTF-16 with BOM (many `.ss`/document files),
//! 3. BOM-less UTF-16LE (detected by the zero-high-byte ratio of
//!    ASCII-heavy text — how several engines store UTF-16),
//! 4. Shift-JIS (the dominant VN script encoding; accepted when the
//!    lossy decode produces few replacement characters),
//! 5. otherwise binary (hex view).

use encoding_rs::{UTF_16BE, UTF_16LE};

/// How a decoded entry is displayed.
pub enum Preview {
    /// Decoded text plus the encoding label for the UI.
    Text { label: &'static str, text: String },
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
            Preview::Binary => panic!("expected text"),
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
            Preview::Binary => panic!("expected text"),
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
            Preview::Binary => panic!("expected text"),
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
            Preview::Binary => panic!("expected text"),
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
            Preview::Binary => panic!("expected text"),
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
}
