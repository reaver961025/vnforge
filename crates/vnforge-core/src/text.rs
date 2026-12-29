//! Normalized text model: the intermediate JSON format every engine's
//! `extract_text` emits and `repack` consumes.
//!
//! This is vnforge's answer to VNTools-rs exporting text as gettext PO
//! catalogs: one JSON document, one entry per translatable string, with the
//! entry id encoding source position (e.g. `script.ks:12`) so translations
//! can be applied back deterministically.

use std::collections::BTreeMap;

/// Text encoding an entry was decoded from. Declared per adapter, never
/// assumed (the "Shift-JIS is a trap" warning from the spec).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TextEncoding {
    ShiftJis,
    Utf8,
    Utf16Le,
    Utf16Be,
    EucJp,
}

impl TextEncoding {
    /// Decode `bytes` to a Rust String with this encoding (lossy: malformed
    /// bytes become U+FFFD rather than aborting the whole extraction).
    pub fn decode(self, bytes: &[u8]) -> String {
        let (cow, _had_errors, _replaced) = match self {
            Self::ShiftJis => encoding_rs::SHIFT_JIS.decode(bytes),
            Self::Utf8 => encoding_rs::UTF_8.decode(bytes),
            Self::Utf16Le => encoding_rs::UTF_16LE.decode(bytes),
            Self::Utf16Be => encoding_rs::UTF_16BE.decode(bytes),
            Self::EucJp => encoding_rs::EUC_JP.decode(bytes),
        };
        cow.into_owned()
    }

    /// Encode a Rust String back into this encoding (lossy where needed).
    ///
    /// The UTF-16 variants are encoded manually: `encoding_rs`'
    /// `Encoding::encode` implements the WHATWG *output encoding*
    /// semantics, which silently remap UTF-16LE/BE to UTF-8 (a
    /// form-submission legacy) — `UTF_16LE.encode("AB")` yields
    /// `[41, 42]`, not `[41, 00, 42, 00]`. std's `str::encode_utf16` emits
    /// surrogate pairs for astral characters, and a Rust `str` can never
    /// hold lone surrogates, so this path is error-free by construction.
    pub fn encode(self, text: &str) -> Vec<u8> {
        match self {
            Self::Utf16Le => utf16_bytes(text, false),
            Self::Utf16Be => utf16_bytes(text, true),
            Self::ShiftJis => encoding_rs::SHIFT_JIS.encode(text).0.into_owned(),
            Self::Utf8 => encoding_rs::UTF_8.encode(text).0.into_owned(),
            Self::EucJp => encoding_rs::EUC_JP.encode(text).0.into_owned(),
        }
    }
}

/// Encode `text` as UTF-16 code units in the requested byte order.
fn utf16_bytes(text: &str, big_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        if big_endian {
            out.extend_from_slice(&unit.to_be_bytes());
        } else {
            out.extend_from_slice(&unit.to_le_bytes());
        }
    }
    out
}

/// One extracted translatable string.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct TextEntry {
    /// Stable unique id, e.g. `first.ks:42` (file + line/index inside file).
    pub id: String,
    /// Original (Japanese) text, already decoded to Unicode.
    pub source: String,
    /// Optional context: speaker name, file, surrounding code, etc.
    pub context: Option<String>,
    /// Encoding the source bytes were read in.
    pub encoding: TextEncoding,
}

/// Translations keyed by [`TextEntry::id`]: what `repack` consumes.
/// Ordered (BTreeMap) so the JSON round-trip is deterministic.
pub type TranslationMap = BTreeMap<String, String>;

/// Serialize text entries to the normalized JSON document.
pub fn entries_to_json(entries: &[TextEntry]) -> String {
    serde_json::to_string_pretty(entries).expect("TextEntry is always serializable")
}

/// Parse a TranslationMap previously written as JSON.
/// Accepts both a bare `{"id": "translation"}` object and the
/// `{"entries": [{"id":..,"translation":..}]}` schema used by extract-text.
///
/// Blank translations are **skipped**, not mapped to `""`: the extract
/// schema represents an untranslated line as a missing-or-empty
/// `translation` field, and repacking with a present-but-empty value
/// would erase the original line. An empty map means "nothing to
/// change", which keeps the extract → repack round-trip lossless.
pub fn translations_from_json(json: &str) -> crate::Result<TranslationMap> {
    let value: serde_json::Value =
        serde_json::from_str(json).map_err(|e| crate::VnforgeError::Translation(e.to_string()))?;
    let mut map = TranslationMap::new();
    match &value {
        serde_json::Value::Object(obj) => {
            if let Some(entries) = obj.get("entries").and_then(|e| e.as_array()) {
                for e in entries {
                    let id = e.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
                        crate::VnforgeError::Translation("entry without string `id`".into())
                    })?;
                    let t = e
                        .get("translation")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default();
                    if !t.trim().is_empty() {
                        map.insert(id.to_string(), t.to_string());
                    }
                }
            } else {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        if !s.trim().is_empty() {
                            map.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }
        }
        serde_json::Value::Array(items) => {
            for e in items {
                let id = e.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
                    crate::VnforgeError::Translation("entry without string `id`".into())
                })?;
                let t = e
                    .get("translation")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                if !t.trim().is_empty() {
                    map.insert(id.to_string(), t.to_string());
                }
            }
        }
        _ => {
            return Err(crate::VnforgeError::Translation(
                "expected a JSON object or array of entries".into(),
            ))
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_shift_jis() {
        let enc = TextEncoding::ShiftJis;
        let bytes = enc.encode("こんにちは");
        assert_eq!(enc.decode(&bytes), "こんにちは");
    }

    #[test]
    fn utf16_encode_is_real_utf16_not_output_encoding() {
        // Regression: encoding_rs' `Encoding::encode` applies WHATWG
        // *output encoding* semantics (UTF-16 -> UTF-8); the core must
        // encode actual UTF-16 code units.
        let le = TextEncoding::Utf16Le.encode("AB");
        assert_eq!(le, b"A\x00B\x00");
        let be = TextEncoding::Utf16Be.encode("AB");
        assert_eq!(be, b"\x00A\x00B");
    }

    #[test]
    fn utf16_roundtrip_with_surrogate_pairs() {
        // ASCII + BMP kana + one astral char (surrogate pair, 2 units).
        let text = "ABこんにちは𠀀";
        let le = TextEncoding::Utf16Le.encode(text);
        assert_eq!(le.len(), (2 + 5 + 2) * 2);
        assert_eq!(TextEncoding::Utf16Le.decode(&le), text);
        let be = TextEncoding::Utf16Be.encode(text);
        assert_eq!(TextEncoding::Utf16Be.decode(&be), text);
        // astral char encodes as a proper surrogate pair (0xD840 0xDC00)
        let tail = &le[le.len() - 4..];
        assert_eq!(tail, &[0x40, 0xD8, 0x00, 0xDC]);
    }

    #[test]
    fn utf16_encode_of_empty_string_is_empty() {
        assert!(TextEncoding::Utf16Le.encode("").is_empty());
        assert!(TextEncoding::Utf16Be.encode("").is_empty());
    }

    #[test]
    fn json_schemas_both_accepted() {
        let a = r#"{"first.ks:1": "hola"}"#;
        let b = r#"{"entries":[{"id":"first.ks:1","translation":"hola"}]}"#;
        let c = r#"[{"id":"first.ks:1","translation":"hola"}]"#;
        for doc in [a, b, c] {
            let map = translations_from_json(doc).unwrap();
            assert_eq!(map.get("first.ks:1").map(String::as_str), Some("hola"));
        }
    }

    #[test]
    fn blank_translations_are_skipped_not_erased() {
        // Regression: an extract document represents an untranslated line
        // as a missing-or-empty `translation` field. A present-but-empty
        // value used to land in the map and repack would then replace
        // the original line with "" — erasing the script. Blank must
        // mean "keep the original", in every accepted schema.
        let a = r#"{"first.ks:1": "", "first.ks:2": "hola", "x:1": "  "}"#;
        let b = r#"{"entries":[{"id":"first.ks:1"},{"id":"first.ks:2","translation":"hola"},{"id":"x:1","translation":""}]}"#;
        let c =
            r#"[{"id":"first.ks:1","translation":""},{"id":"first.ks:2","translation":"hola"}]"#;
        for doc in [a, b, c] {
            let map = translations_from_json(doc).unwrap();
            assert_eq!(map.len(), 1, "only the real translation: {map:?}");
            assert_eq!(map.get("first.ks:2").map(String::as_str), Some("hola"));
        }
        // Consequence: extract → repack with the untouched document is a
        // no-op map (the byte-identical round-trip path), never an erasure.
        let extracted =
            r#"[{"id":"a:1","source":"こんにちは","context":null,"encoding":"shift_jis"}]"#;
        assert!(translations_from_json(extracted).unwrap().is_empty());
    }

    #[test]
    fn rejects_bogus_json() {
        assert!(translations_from_json("not json").is_err());
        assert!(translations_from_json("[]").is_ok()); // empty array is fine
    }
}
