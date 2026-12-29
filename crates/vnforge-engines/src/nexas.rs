//! NeXAS engine `datu8` data-table adapter.
//!
//! Port of minirop/nexas-datu8 (MIT, Rust — verified line-by-line against
//! `src/main.rs`):
//! ```text
//! u32 field_count + field_count x u32 type ids
//!   (1 = string, 2 = dword, 3 = byte, 5 = word, 6 = lstring)
//! records until EOF, one value per field:
//!   string/lstring = u32 byte count (INCLUDING the trailing NUL) + bytes + NUL
//!   dword = i32, byte = i8, word = i16; strings are UTF-8
//! ```
//! Unpack dumps one CSV-ish line per record (the reference's decompile
//! format); extract_text exposes the string/lstring fields; repack rebuilds
//! the table with translated strings (UTF-8, same framing). The reference's
//! compiler leaves `lstring` unimplemented (`todo!()`), so translating an
//! lstring field is a typed Unsupported — those records keep their bytes.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldType {
    Str,
    Dword,
    Byte,
    Word,
    LStr,
}

impl FieldType {
    fn from_id(id: u32, offset: u64) -> Result<Self> {
        Ok(match id {
            1 => Self::Str,
            2 => Self::Dword,
            3 => Self::Byte,
            5 => Self::Word,
            6 => Self::LStr,
            _ => {
                return Err(bad(offset, "field type 1/2/3/5/6", &id.to_string()));
            }
        })
    }
    fn id(self) -> u32 {
        match self {
            Self::Str => 1,
            Self::Dword => 2,
            Self::Byte => 3,
            Self::Word => 5,
            Self::LStr => 6,
        }
    }
}

#[derive(Debug, Clone)]
enum Value {
    Str(Vec<u8>),
    LStr(Vec<u8>),
    Dword(i32),
    Byte(i8),
    Word(i16),
}

#[derive(Debug)]
struct Datu8 {
    fields: Vec<FieldType>,
    records: Vec<Vec<Value>>,
}

fn parse_datu8(data: &[u8]) -> Result<Datu8> {
    if data.len() < 4 {
        return Err(bad(0, "datu8 header", "short file"));
    }
    let field_count = le32(data, 0)? as usize;
    if field_count == 0 || field_count > 10_000 {
        return Err(bad(0, "sane field count", &field_count.to_string()));
    }
    let mut fields = Vec::with_capacity(field_count);
    for i in 0..field_count {
        fields.push(FieldType::from_id(
            le32(data, 4 + 4 * i)?,
            (4 + 4 * i) as u64,
        )?);
    }
    let mut pos = 4 + 4 * field_count;
    let mut records = Vec::new();
    while pos < data.len() {
        let mut record = Vec::with_capacity(field_count);
        for field in &fields {
            let value = match field {
                FieldType::Str | FieldType::LStr => {
                    let n = le32(data, pos)? as usize;
                    if n == 0 {
                        return Err(bad(pos as u64, "non-zero string length", "0"));
                    }
                    let bytes = data
                        .get(pos + 4..pos + 4 + n)
                        .ok_or_else(|| bad(pos as u64, "string bytes", "EOF"))?;
                    if bytes.last() != Some(&0) {
                        return Err(bad(pos as u64, "NUL-terminated string", "missing NUL"));
                    }
                    let payload = bytes[..n - 1].to_vec();
                    pos += 4 + n;
                    if *field == FieldType::Str {
                        Value::Str(payload)
                    } else {
                        Value::LStr(payload)
                    }
                }
                FieldType::Dword => {
                    let s = data
                        .get(pos..pos + 4)
                        .ok_or_else(|| bad(pos as u64, "i32", "EOF"))?;
                    pos += 4;
                    Value::Dword(i32::from_le_bytes(s.try_into().unwrap()))
                }
                FieldType::Byte => {
                    let &b = data.get(pos).ok_or_else(|| bad(pos as u64, "i8", "EOF"))?;
                    pos += 1;
                    Value::Byte(b as i8)
                }
                FieldType::Word => {
                    let s = data
                        .get(pos..pos + 2)
                        .ok_or_else(|| bad(pos as u64, "i16", "EOF"))?;
                    pos += 2;
                    Value::Word(i16::from_le_bytes(s.try_into().unwrap()))
                }
            };
            record.push(value);
        }
        records.push(record);
    }
    Ok(Datu8 { fields, records })
}

fn build_datu8(fields: &[FieldType], records: &[Vec<Value>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    for f in fields {
        out.extend_from_slice(&f.id().to_le_bytes());
    }
    for record in records {
        for value in record {
            match value {
                Value::Str(b) | Value::LStr(b) => {
                    out.extend_from_slice(&(b.len() as u32 + 1).to_le_bytes());
                    out.extend_from_slice(b);
                    out.push(0);
                }
                Value::Dword(v) => out.extend_from_slice(&v.to_le_bytes()),
                Value::Byte(v) => out.push(*v as u8),
                Value::Word(v) => out.extend_from_slice(&v.to_le_bytes()),
            }
        }
    }
    out
}

fn record_line(record: &[Value]) -> String {
    let mut parts = Vec::with_capacity(record.len());
    for v in record {
        let s = match v {
            Value::Str(b) | Value::LStr(b) => {
                format!("\"{}\"", String::from_utf8_lossy(b))
            }
            Value::Dword(v) => v.to_string(),
            Value::Byte(v) => v.to_string(),
            Value::Word(v) => v.to_string(),
        };
        parts.push(s);
    }
    parts.join(", ")
}

pub struct NexasAdapter;

impl EngineAdapter for NexasAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "nexas"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial(
                "UTF-8 string re-framing; lstring translations are a typed \
Unsupported (the reference compiler has no lstring writer)",
            ),
            extract_text: Support::Full,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic; require the .datu8 extension and a plausible type table.
        if path.extension().and_then(|e| e.to_str()) != Some("datu8") {
            return None;
        }
        let head = vnforge_core::probe_prefix(path, 64);
        if head.len() < 8 {
            return None;
        }
        let count = u32::from_le_bytes(head[0..4].try_into().ok()?) as usize;
        if count == 0 || count > 10_000 || 4 + 4 * count > head.len() {
            return None;
        }
        let types_ok = (0..count).all(|i| {
            matches!(
                u32::from_le_bytes(head[4 + 4 * i..8 + 4 * i].try_into().unwrap()),
                1 | 2 | 3 | 5 | 6
            )
        });
        if types_ok {
            return Some(Detection::heuristic(
                "nexas",
                0.4,
                vec![format!("datu8 type table ({count} fields, ids 1/2/3/5/6)")],
            ));
        }
        None
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let table = parse_datu8(&data)?;
        let mut dump = String::new();
        for record in &table.records {
            dump.push_str(&record_line(record));
            dump.push('\n');
        }
        let name = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("table")
            .to_string();
        write_entry(output_dir, &format!("{name}.txt"), dump.as_bytes())?;
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 1,
            total_bytes: dump.len() as u64,
            entry_names: vec![format!("{name}.txt")],
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let table = parse_datu8(&data)?;
        let mut out = Vec::new();
        for (r, record) in table.records.iter().enumerate() {
            for (f, value) in record.iter().enumerate() {
                let bytes = match value {
                    Value::Str(b) | Value::LStr(b) => b,
                    _ => continue,
                };
                if bytes.is_empty() {
                    continue;
                }
                out.push(TextEntry {
                    id: format!("{r}:{f}"),
                    source: String::from_utf8_lossy(bytes).into_owned(),
                    context: Some(format!(
                        "record {r}, field {f} ({})",
                        if matches!(value, Value::LStr(_)) {
                            "lstring"
                        } else {
                            "string"
                        }
                    )),
                    encoding: vnforge_core::TextEncoding::Utf8,
                });
            }
        }
        Ok(out)
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        _ctx: &OpContext,
    ) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let table = parse_datu8(&data)?;
        let mut lstring_touched = false;
        let records: Vec<Vec<Value>> = table
            .records
            .iter()
            .enumerate()
            .map(|(r, record)| {
                record
                    .iter()
                    .enumerate()
                    .map(|(f, value)| {
                        let Value::Str(bytes) = value else {
                            if let Value::LStr(_) = value {
                                if let Some(new_text) = translations.get(&format!("{r}:{f}")) {
                                    if !new_text.is_empty() {
                                        lstring_touched = true;
                                    }
                                }
                            }
                            return value.clone();
                        };
                        if let Some(new_text) = translations.get(&format!("{r}:{f}")) {
                            if !new_text.is_empty() {
                                return Value::Str(new_text.as_bytes().to_vec());
                            }
                        }
                        Value::Str(bytes.clone())
                    })
                    .collect()
            })
            .collect();
        if lstring_touched {
            // The reference compiler has no lstring writer (`todo!()`).
            return Err(VnforgeError::Unsupported {
                engine: "nexas",
                op: "repack with translated lstring fields (no reference writer)",
            });
        }
        let out = build_datu8(&table.fields, &records);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = NexasAdapter
            .unpack(&fixture("nexas.datu8"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 1);
        let dump = std::fs::read_to_string(dir.path().join("nexas.txt")).unwrap();
        let lines: Vec<&str> = dump.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("\"第一章\", 1,"));
    }

    #[test]
    fn corrupt_structure_errors_typed() {
        let data = std::fs::read(fixture("nexas.datu8")).unwrap();
        // bad type id
        let mut bad_types = data.clone();
        bad_types[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(matches!(
            parse_datu8(&bad_types),
            Err(VnforgeError::Parse { .. })
        ));
        // truncated record
        let mut short = data.clone();
        short.truncate(short.len() - 3);
        assert!(matches!(
            parse_datu8(&short),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("nexas.datu8")).unwrap();
        assert_eq!(det.engine, "nexas");
    }

    #[test]
    fn extract_text_finds_strings() {
        let entries = NexasAdapter.extract_text(&fixture("nexas.datu8")).unwrap();
        let by_id = |id: &str| {
            entries
                .iter()
                .find(|e| e.id == id)
                .map(|e| e.source.clone())
        };
        assert_eq!(by_id("0:0").as_deref(), Some("第一章"));
        assert_eq!(
            by_id("0:2").as_deref(),
            Some("これがNeXASのテストテキストです。")
        );
        assert_eq!(by_id("0:5").as_deref(), Some("ロング文字列１"));
        assert_eq!(entries[0].encoding, vnforge_core::TextEncoding::Utf8);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical_and_translated_rebuild() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.datu8");
        NexasAdapter
            .repack(&fixture("nexas.datu8"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("nexas.datu8")).unwrap(),
            std::fs::read(out).unwrap()
        );
        let mut map = TranslationMap::new();
        map.insert("0:2".into(), "Texto traducido de NeXAS.".into());
        map.insert("1:0".into(), "capítulo 2".into());
        let out2 = dir.path().join("out2.datu8");
        NexasAdapter
            .repack(&fixture("nexas.datu8"), &map, &out2)
            .unwrap();
        let entries = NexasAdapter.extract_text(&out2).unwrap();
        assert!(entries
            .iter()
            .any(|e| e.source == "Texto traducido de NeXAS."));
        assert!(entries.iter().any(|e| e.source == "capítulo 2"));
        assert!(entries.iter().any(|e| e.source == "二行目のメッセージ。"));
        // lstring translations are typed-Unsupported
        let mut map2 = TranslationMap::new();
        map2.insert("0:5".into(), "long traducido".into());
        let err = NexasAdapter
            .repack(&fixture("nexas.datu8"), &map2, &dir.path().join("x.datu8"))
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
    }
}
