//! Malie `.lib` archive adapter (GARbro `ArcFormats/Malie/ArcLIB.cs`,
//! plain `LIB` variant).
//!
//! Layout (per nested container, byte offsets relative to *container
//! start*; data follows the index):
//! ```text
//! 0x00  'LIB\0' (u32) + 4 unknown
//! 0x08  entry_count: i16
//! 0x0A  2 unknown
//! 0x10  entries, 0x30 bytes each:
//!         name: cp932, fixed 0x24 bytes, NUL-padded
//!         size: u32
//!         offset: u32
//!         4 bytes padding
//! ```
//!
//! Extension-less entries are *nested* LIB containers: GARbro recurses
//! into them and merges their entries under the nested name as a
//! directory — this adapter mirrors that, so nested archives flatten to
//! `nested/child.bin` paths. Repack (GARbro `CanWrite=false`) supports
//! the byte-identical path plus in-place same-size text edits; size
//! changes surface as a typed Unsupported error (documented, not guessed).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MAGIC: u32 = 0x0042_494C; // 'LIB\0' LE

fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "i16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone)]
struct LibEntry {
    /// Full path (nested containers joined with `/`).
    name: String,
    /// Byte range in the *root* file (absolute offsets).
    offset: u32,
    size: u32,
}

fn read_container(data: &[u8], base: u64, root: &str, out: &mut Vec<LibEntry>) -> Result<()> {
    let size = (data.len() as u64 - base) as u32;
    let sig = le32(data, base as usize)?;
    if sig != MAGIC {
        return Err(bad(base, "LIB magic", "other bytes"));
    }
    let count = le16(data, base as usize + 8)? as i32;
    if count <= 0 {
        return Err(bad(base + 8, "positive entry count", &count.to_string()));
    }
    let index_offset = base + 0x10;
    let index_size = (0x30 * count as u64) as u32;
    let data_offset = index_offset + index_size as u64;
    for i in 0..count as usize {
        let p = (index_offset + i as u64 * 0x30) as usize;
        let name_raw = data
            .get(p..p + 0x24)
            .ok_or_else(|| bad(p as u64, "entry name field", "EOF"))?;
        let nul = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_raw[..nul]);
        let entry_size = le32(data, p + 0x24)?;
        let entry_off = base + le32(data, p + 0x28)? as u64;
        let full = if root.is_empty() {
            name.clone().into_owned()
        } else {
            format!("{}/{}", root, name)
        };
        // GARbro: entries with no extension whose payload parses as a
        // LIB container recurse; else they are plain files.
        let has_ext =
            name.split('.').count() > 1 && name.ends_with(|c: char| c.is_ascii_alphanumeric());
        let looks_lib =
            data.get(entry_off as usize..entry_off as usize + 4) == Some(&MAGIC.to_le_bytes());
        if !has_ext && looks_lib && entry_size > 0x10 {
            read_container(data, entry_off, &full, out)?;
            continue;
        }
        let end = entry_off + entry_size as u64;
        if entry_off < data_offset || end > data.len() as u64 {
            return Err(bad(
                (p + 0x28) as u64,
                "entry within container",
                "out of bounds",
            ));
        }
        out.push(LibEntry {
            name: full,
            offset: entry_off as u32,
            size: entry_size,
        });
    }
    let _ = size;
    Ok(())
}

fn parse_lib(data: &[u8]) -> Result<Vec<LibEntry>> {
    if data.len() < 0x10 {
        return Err(bad(0, "LIB header", "short file"));
    }
    let mut entries = Vec::new();
    read_container(data, 0, "", &mut entries)?;
    if entries.is_empty() {
        return Err(bad(0, "at least one entry", "empty archive"));
    }
    Ok(entries)
}

fn entry_bytes(data: &[u8], e: &LibEntry) -> Result<Vec<u8>> {
    data.get(e.offset as usize..(e.offset + e.size) as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))
}

fn text_entries(data: &[u8], entries: &[LibEntry]) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in entries {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = entry_bytes(data, e)?;
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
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

pub struct MalieAdapter;

impl EngineAdapter for MalieAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "malie"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("same-size text edits only"),
            extract_text: Support::Partial("plain .txt only"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == &MAGIC.to_le_bytes() {
            return Some(Detection::certain(
                "malie",
                vec!["magic `LIB\\0` at offset 0".to_string()],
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
        let entries = parse_lib(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &entries {
            let bytes = entry_bytes(&data, e)?;
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: entries.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let entries = parse_lib(&data)?;
        text_entries(&data, &entries)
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
        let entries = parse_lib(&data)?;
        // GARbro CanWrite=false; supported: in-place same-size text edits.
        let mut out = data.clone();
        for e in &entries {
            if !e.name.ends_with(".txt") {
                continue;
            }
            let id_prefix = format!("{}:", e.name);
            if !translations.keys().any(|k| k.starts_with(&id_prefix)) {
                continue;
            }
            let plain = out
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset as u64, "entry within file", "out of bounds"))?
                .to_vec();
            let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&plain);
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
                let bytes = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                if bytes.len() != e.size as usize {
                    return Err(VnforgeError::Unsupported {
                        engine: "malie",
                        op: "repack with size-changing translations (flat in-place rewrite only)",
                    });
                }
                out[e.offset as usize..(e.offset + e.size) as usize].copy_from_slice(&bytes);
            }
        }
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
        let rep = MalieAdapter
            .unpack(&fixture("malie.lib"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let png = std::fs::read(dir.path().join("bg01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-lib");
        let txt = std::fs::read(dir.path().join("ev01.txt")).unwrap();
        assert_eq!(
            txt,
            TextEncoding::ShiftJis.encode("「マリーの遠足」こんにちは。")
        );
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.lib");
        MalieAdapter
            .repack(&fixture("malie.lib"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("malie.lib")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("malie.lib")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_lib(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
