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
    pub fn encode(self, text: &str) -> Vec<u8> {
        let (cow, _had_errors, _replaced) = match self {
            Self::ShiftJis => encoding_rs::SHIFT_JIS.encode(text),
            Self::Utf8 => encoding_rs::UTF_8.encode(text),
            Self::Utf16Le => encoding_rs::UTF_16LE.encode(text),
            Self::Utf16Be => encoding_rs::UTF_16BE.encode(text),
            Self::EucJp => encoding_rs::EUC_JP.encode(text),
        };
        cow.into_owned()
    }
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
                    map.insert(id.to_string(), t.to_string());
                }
            } else {
                for (k, v) in obj {
                    if let Some(s) = v.as_str() {
                        map.insert(k.clone(), s.to_string());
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
                map.insert(id.to_string(), t.to_string());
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
    fn rejects_bogus_json() {
        assert!(translations_from_json("not json").is_err());
        assert!(translations_from_json("[]").is_ok()); // empty array is fine
    }
}
