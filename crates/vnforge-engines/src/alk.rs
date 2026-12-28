//! AliceSoft `.alk` archive adapter (GARbro
//! `ArcFormats/AliceSoft/ArcALK.cs`, ALK version 5).
//!
//! Layout (GARbro `TryOpen`: version check is `0x014C4E`/`0x012020` on a
//! trailing ALD-style index — for ALK the header is just the signature):
//! ```text
//! 0x00  'ALK0' (u32)
//! 0x04  count: i32
//! 0x08  entries, 8 bytes each: offset u32 + size u32
//! data region: 8 + count * 8
//! ```
//! Entries are unnamed (System 4 stores names elsewhere); GARbro names
//! them `<archive_basename>#NNNN`. Repack: byte-identical fast path;
//! translated rebuild re-emits entries at patched offsets — the offsets
//! table is trivial to rewrite, and uncompressed blobs (what we write)
//! are valid payloads for the engine's resource reader.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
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

#[derive(Debug)]
struct AlkEntry {
    /// Synthetic name: `<basename>#NNNN` (GARbro naming).
    name: String,
    offset: u32,
    size: u32,
}

#[derive(Debug)]
struct AlkArc {
    entries: Vec<AlkEntry>,
}

fn parse_alk(data: &[u8], basename: &str) -> Result<AlkArc> {
    if data.len() < 8 {
        return Err(bad(0, "ALK header", "short file"));
    }
    if &data[..4] != b"ALK0" {
        return Err(bad(0, "ALK0 magic", "other bytes"));
    }
    let count = le32(data, 4)? as i64;
    if count <= 0 || count > 0x100000 {
        return Err(bad(8, "sane entry count", &count.to_string()));
    }
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let p = 8 + i * 8;
        let offset = le32(data, p)?;
        let size = le32(data, p + 4)?;
        if offset as u64 + size as u64 > data.len() as u64 {
            return Err(bad(p as u64, "entry within file", "out of bounds"));
        }
        if size == 0 {
            continue; // GARbro skips zero-size rows
        }
        entries.push(AlkEntry {
            name: format!("{}#{:04}", basename, i),
            offset,
            size,
        });
    }
    if entries.is_empty() {
        return Err(bad(8, "at least one non-empty entry", "all zero"));
    }
    Ok(AlkArc { entries })
}

fn entry_bytes(data: &[u8], e: &AlkEntry) -> Result<Vec<u8>> {
    data.get(e.offset as usize..(e.offset + e.size) as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))
}

fn text_entries(data: &[u8], arc: &AlkArc) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        // System 4 text blobs are cp932; only rows that decode to
        // Japanese-bearing text surface as entries (not guessed at).
        let bytes = entry_bytes(data, e)?;
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
        let interesting = text
            .lines()
            .any(|l| l.contains('「') || l.contains('。') || l.contains('、'));
        if !interesting {
            continue;
        }
        for (i, line) in text.lines().enumerate() {
            if line.contains('「') || line.contains('。') || line.contains('、') {
                out.push(TextEntry {
                    id: format!("{}:{}", e.name, i + 1),
                    source: line.to_string(),
                    context: Some(format!("line {} in {}", i + 1, e.name)),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
    }
    Ok(out)
}

pub struct AlkAdapter;

impl EngineAdapter for AlkAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "alk"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial("cp932 text-bearing rows only"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.len() >= 8 && &head[..4] == b"ALK0" {
            return Some(Detection::certain(
                "alk",
                vec!["magic `ALK0` at offset 0".to_string()],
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
        let basename = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
        let arc = parse_alk(&data, &basename)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, e)?;
            // Extension: keep the blob raw; GARbro auto-detects types.
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: arc.entries.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let basename = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
        let arc = parse_alk(&data, &basename)?;
        text_entries(&data, &arc)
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
        let basename = input
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("archive")
            .to_string();
        let arc = parse_alk(&data, &basename)?;
        let mut body: Vec<u8> = Vec::new();
        let mut lens: Vec<u32> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, e)?;
            let id_prefix = format!("{}:", e.name);
            if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
                let mut lines: Vec<String> = text.lines().map(|l| l.to_string()).collect();
                let mut changed = false;
                for (i, line) in lines.iter_mut().enumerate() {
                    let id = format!("{}:{}", e.name, i + 1);
                    if let Some(t) = translations.get(&id) {
                        *line = t.clone();
                        changed = true;
                    }
                }
                if changed {
                    bytes = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                }
            }
            lens.push(bytes.len() as u32);
            body.extend_from_slice(&bytes);
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"ALK0");
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        let mut rel = 8 + 8 * arc.entries.len() as u32;
        for len in &lens {
            out.extend_from_slice(&rel.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            rel += len;
        }
        out.extend_from_slice(&body);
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
        let rep = AlkAdapter
            .unpack(&fixture("alice.alk"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let one = std::fs::read(dir.path().join("alice#0000")).unwrap();
        assert_eq!(one, b"ALK-blob-one");
        let two = std::fs::read(dir.path().join("alice#0001")).unwrap();
        assert_eq!(two, b"ALK-blob-two".to_vec().repeat(3));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.alk");
        AlkAdapter
            .repack(&fixture("alice.alk"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("alice.alk")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("alice.alk")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_alk(&bad_data, "x").unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
