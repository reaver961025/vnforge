//! FVP engine audio archive adapter (`.bin`).
//!
//! Port of lxl66566/fvp-rs (MIT) — the reference is Rust, so the semantics
//! are verified line-by-line against `FvpReader`/`FvpBuilder`:
//! ```text
//! u32 file_count · u32 file_names_size
//! count x {name_offset u32 (into names blob) · offset u32 (absolute) ·
//!           size u32}
//! names blob (Shift-JIS, NUL-terminated; games store `.ogg` without the
//!             extension) · entry data
//! ```
//! Unpack applies the reference's smart-mode rename: entries whose payload
//! starts with `OggS` get `.ogg` appended unless the name already ends with
//! it. Repack rebuilds the archive in the reference writer layout (header,
//! table, names blob, sequential data).
//!
//! FVP archives are audio-only: there is no text layer to extract (documented
//! gap, not a failure — the roadmap entry says "audio").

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

#[derive(Debug, Clone)]
struct FvpEntry {
    name: String,
    name_offset: u32,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct FvpArc {
    entries: Vec<FvpEntry>,
    names_size: u64,
}

fn parse_fvp(data: &[u8]) -> Result<FvpArc> {
    if data.len() < 8 {
        return Err(bad(0, "FVP header", "short file"));
    }
    let count = le32(data, 0)? as usize;
    if count == 0 || count > 1_000_000 {
        return Err(bad(0, "sane entry count", &count.to_string()));
    }
    let names_size = le32(data, 4)? as u64;
    let names_start = 8u64 + 12 * count as u64;
    let names_end = names_start + names_size;
    if names_end > data.len() as u64 {
        return Err(bad(4, "names blob within file", "out of bounds"));
    }
    let names_blob = &data[names_start as usize..names_end as usize];
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = 8 + 12 * i;
        let name_offset = le32(data, at)? as usize;
        let offset = le32(data, at + 4)? as u64;
        let size = le32(data, at + 8)? as u64;
        if name_offset > names_blob.len() {
            return Err(bad(
                at as u64,
                "name offset within names blob",
                "out of bounds",
            ));
        }
        let name_bytes = names_blob
            .get(name_offset..)
            .and_then(|s| s.split(|&b| b == 0).next())
            .unwrap_or(&[]);
        if name_bytes.is_empty() {
            return Err(bad(at as u64, "non-empty entry name", "empty"));
        }
        let end = offset
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("fvp", "entry size overflow"))?;
        if end > data.len() as u64 {
            return Err(bad(at as u64, "entry within file", "out of bounds"));
        }
        entries.push(FvpEntry {
            name: vnforge_core::TextEncoding::ShiftJis.decode(name_bytes),
            name_offset: name_offset as u32,
            offset,
            size,
        });
    }
    Ok(FvpArc {
        entries,
        names_size,
    })
}

/// Reference smart-mode rename: OggS payload -> `.ogg` suffix.
fn resolve_name(data: &[u8], e: &FvpEntry) -> String {
    let head = data
        .get(e.offset as usize..e.offset as usize + 4)
        .unwrap_or(&[]);
    if head == b"OggS" && !e.name.to_lowercase().ends_with(".ogg") {
        format!("{}.ogg", e.name)
    } else {
        e.name.clone()
    }
}

pub struct FvpAdapter;

impl EngineAdapter for FvpAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "fvp"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Unsupported,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: structural probe (count + names blob + first entry name).
        let head = vnforge_core::probe_prefix(path, 4096);
        if head.len() < 8 + 12 {
            return None;
        }
        let count = u32::from_le_bytes(head[0..4].try_into().unwrap()) as usize;
        let names_size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
        if count == 0 || count > 1_000_000 || names_size < count || names_size > (64 << 20) {
            return None;
        }
        let names_start = 8 + 12 * count;
        if names_start >= head.len() {
            return None;
        }
        let noff = u32::from_le_bytes(head[8..12].try_into().unwrap()) as usize;
        let blob = &head[names_start.min(head.len())..];
        let name_ok = noff < blob.len()
            && blob.get(noff).is_some_and(|&b| b != 0)
            && blob[noff..].contains(&0);
        if name_ok {
            return Some(Detection::heuristic(
                "fvp",
                0.3,
                vec!["FVP index structure (count + names blob + Shift-JIS names)".into()],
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
        let arc = parse_fvp(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &arc.entries {
            let blob = data
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
            let name = resolve_name(&data, e);
            write_entry(output_dir, &name, blob)?;
            files += 1;
            total_bytes += blob.len() as u64;
            names.push(name);
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // Audio-only engine (roadmap: "fvp-rs (audio)"): no text layer.
        Err(VnforgeError::Unsupported {
            engine: "fvp",
            op: "extract_text (audio-only archives)",
        })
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
        // No text ids exist, so this only exercises the rebuild path in the
        // reference writer layout (header + table + names blob + data).
        let arc = parse_fvp(&data)?;
        let names_start = 8 + 12 * arc.entries.len();
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&(arc.names_size as u32).to_le_bytes());
        let mut running = (names_start + arc.names_size as usize) as u64;
        for e in &arc.entries {
            out.extend_from_slice(&e.name_offset.to_le_bytes());
            out.extend_from_slice(&(running as u32).to_le_bytes());
            out.extend_from_slice(&(e.size as u32).to_le_bytes());
            running += e.size;
        }
        out.extend_from_slice(&data[names_start..names_start + arc.names_size as usize]);
        for e in &arc.entries {
            out.extend_from_slice(
                data.get(e.offset as usize..(e.offset + e.size) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?,
            );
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
        let rep = FvpAdapter.unpack(&fixture("fvp.bin"), dir.path()).unwrap();
        assert_eq!(rep.files, 3);
        // smart rename: OggS payload + extensionless name -> .ogg
        assert_eq!(rep.entry_names[0], "bgm01.ogg");
        assert_eq!(rep.entry_names[1], "voice_0001.ogg");
        assert_eq!(rep.entry_names[2], "readme");
        let ogg = std::fs::read(dir.path().join("bgm01.ogg")).unwrap();
        assert_eq!(&ogg[..4], b"OggS");
        assert_eq!(ogg.len(), 4 + 21 * 3);
    }

    #[test]
    fn corrupt_structure_errors_typed() {
        let data = std::fs::read(fixture("fvp.bin")).unwrap();
        // names blob size beyond file end
        let mut bad_data = data.clone();
        bad_data[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = parse_fvp(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
        // empty first name
        let mut bad_name = data.clone();
        bad_name[8..12].copy_from_slice(&9999u32.to_le_bytes());
        assert!(matches!(
            parse_fvp(&bad_name),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("fvp.bin")).unwrap();
        assert_eq!(det.engine, "fvp");
        assert!(det.confidence <= 0.5);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical_and_rebuild_reparses() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        FvpAdapter
            .repack(&fixture("fvp.bin"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("fvp.bin")).unwrap(),
            std::fs::read(out).unwrap()
        );
        // non-empty map exercises the rebuild path
        let mut map = TranslationMap::new();
        map.insert("x".into(), "y".into());
        let out2 = dir.path().join("out2.bin");
        FvpAdapter.repack(&fixture("fvp.bin"), &map, &out2).unwrap();
        let rebuilt = std::fs::read(&out2).unwrap();
        let arc2 = parse_fvp(&rebuilt).unwrap();
        assert_eq!(arc2.entries.len(), 3);
        assert_eq!(arc2.entries[0].name, "bgm01");
        assert_eq!(resolve_name(&rebuilt, &arc2.entries[0]), "bgm01.ogg");
    }
}
