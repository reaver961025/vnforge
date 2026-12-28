//! LINK6 archive adapter (Willplus / AdvPlayer engine family).
//!
//! Format reference: akaibu `src/scheme/link6.rs`
//! (https://github.com/Forlos/akaibu). Layout:
//!
//! ```text
//! magic "LINK6\x86\x31" (7 bytes) + u8 name_size + archive name
//! entries until a 0-size record:
//!   entry_size: u32   (total record: 15 + name_len + data_len)
//!   9 bytes unknown (flags/type)
//!   name_len: u16
//!   name: UTF-16LE
//!   data: entry_size - 15 - name_len bytes
//! terminator: u32 0
//! ```
//!
//! BMP entries in "cg" archives are pixel-XORed with a key derived from
//! the sibling `params.dat` file; that requires a second input file, so it
//! is out of scope for the single-file adapter contract (documented
//! limitation — the archive itself is stored unencrypted, which is what
//! unpack reproduces).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MAGIC: &[u8] = b"LINK6\x86\x31";

fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug)]
struct Link6Entry {
    name: String,
    /// Record start (for auditing); data lives at record end.
    data_offset: u64,
    data_size: u64,
}

#[derive(Debug)]
struct Link6Archive {
    entries: Vec<Link6Entry>,
}

fn parse_link6(data: &[u8]) -> Result<Link6Archive> {
    if data.len() < 9 {
        return Err(bad(0, "LINK6 header", "short file"));
    }
    if &data[..7] != MAGIC {
        return Err(bad(0, "LINK6\\x86\\x31 magic", "other bytes"));
    }
    let name_size = data[7] as usize;
    let mut pos = 8 + name_size;
    let mut entries = Vec::new();
    while pos + 4 <= data.len() {
        let entry_size = le32(data, pos)? as usize;
        if entry_size == 0 {
            break; // terminator
        }
        if entry_size < 15 || pos + entry_size > data.len() {
            return Err(bad(pos as u64, "sane entry size", "out of bounds"));
        }
        let record = &data[pos..pos + entry_size];
        let name_len = le16(record, 13)? as usize;
        if name_len == 0 || name_len % 2 != 0 || 15 + name_len > entry_size {
            return Err(bad((pos + 13) as u64, "sane name length", "out of bounds"));
        }
        let nb = &record[15..15 + name_len];
        let units: Vec<u16> = nb
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let name = String::from_utf16(&units)
            .map_err(|_| VnforgeError::parse((pos + 15) as u64, "UTF-16LE name", "invalid"))?;
        let data_size = (entry_size - 15 - name_len) as u64;
        entries.push(Link6Entry {
            name,
            data_offset: (pos + 15 + name_len) as u64,
            data_size,
        });
        pos += entry_size;
    }
    if entries.is_empty() {
        return Err(bad(0, "at least one entry", "empty archive"));
    }
    Ok(Link6Archive { entries })
}

fn entry_bytes(data: &[u8], e: &Link6Entry) -> Result<Vec<u8>> {
    data.get(e.data_offset as usize..(e.data_offset + e.data_size) as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(e.data_offset, "entry slice", "out of bounds"))
}

fn text_entries(data: &[u8], arc: &Link6Archive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = entry_bytes(data, e)?;
        // LINK6 names are UTF-16LE; payload text is cp932.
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

pub struct Link6Adapter;

impl EngineAdapter for Link6Adapter {
    fn id(&self) -> vnforge_core::EngineId {
        "link6"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial("plain .txt only"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 7);
        if head.as_slice() == MAGIC {
            return Some(Detection::certain(
                "link6",
                vec!["magic `LINK6\\x86\\x31` at offset 0".to_string()],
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
        let arc = parse_link6(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, e)?;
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
        let arc = parse_link6(&data)?;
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
        let arc = parse_link6(&data)?;
        // Rebuild: header preserved from source; entries rebuilt in the
        // same order with (possibly) translated .txt payloads.
        let name_size = data[7] as usize;
        let mut out = data[..8 + name_size].to_vec();
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, e)?;
            if e.name.ends_with(".txt") {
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
            }
            let nb: Vec<u8> = e
                .name
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect();
            let entry_size = 15 + nb.len() + bytes.len();
            out.extend_from_slice(&(entry_size as u32).to_le_bytes());
            out.extend(std::iter::repeat(0u8).take(9));
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&nb);
            out.extend_from_slice(&bytes);
        }
        out.extend_from_slice(&0u32.to_le_bytes());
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
        let rep = Link6Adapter
            .unpack(&fixture("link6.arc"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let png = std::fs::read(dir.path().join("link_logo.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-1");
        let txt = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert_eq!(txt, b"link6 readme");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        Link6Adapter
            .repack(&fixture("link6.arc"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("link6.arc")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("link6.arc")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_link6(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
