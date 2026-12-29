//! Edoire engine archive adapter (`@ARCH000` `.arc`).
//!
//! Port of crskycode/EdoireTools `ArchiveTool/ArchiveFile.cs` (MIT):
//! ```text
//! 0x00  "@ARCH000" (8 bytes) + 0x0E + 14-char ASCII timestamp  (23-byte
//!       header)
//!       entry data blobs (UnityFS bundles in real games — opaque here)
//! idx   indexPos: i64 (stored in the last 8 bytes of the file)
//! index: count i32, then per entry:
//!         name: short-string (u8 len + UTF-8; 0 = empty)
//!         position i64 · length i64 · 0x4E byte · path short-string
//!         (path uses '/' separators, leading '/', empty for the root)
//! ```
//! Every entry payload is a UnityFS bundle — the reference validates the
//! 7-byte "UnityFS" prefix before extracting, and so do we. The Unity asset
//! layer itself (DataPackTool in the reference) is out of scope: engine id
//! `edoire`, unpack/repack of the container only, text is a documented
//! limitation (no script layer outside the Unity bundle).
//!
//! Repack: empty translation map ⇒ byte-identical copy. Translated rebuild
//! keeps the 23-byte header verbatim (the reference writer stamps a fresh
//! timestamp; we preserve the original for determinism), rewrites the
//! payloads in original order with recomputed positions and re-emits the
//! index.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIGNATURE: &[u8; 8] = b"@ARCH000";
const HEADER_LEN: usize = 23;

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "i64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

/// Short-string: u8 length (0 = empty) + UTF-8 bytes.
fn read_short_string(data: &[u8], pos: &mut usize) -> Result<String> {
    let len = *data
        .get(*pos)
        .ok_or_else(|| bad(*pos as u64, "string length", "EOF"))? as usize;
    *pos += 1;
    let s = data
        .get(*pos..*pos + len)
        .ok_or_else(|| bad(*pos as u64, "string bytes", "EOF"))?;
    *pos += len;
    Ok(String::from_utf8_lossy(s).into_owned())
}

fn write_short_string(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.push(bytes.len().min(255) as u8);
    out.extend_from_slice(&bytes[..bytes.len().min(255)]);
}

#[derive(Debug, Clone)]
struct EdoireEntry {
    /// Index name (extensionless; the reference appends ".unity3d" on extract).
    name: String,
    /// Directory path, '/'-separated with a leading '/', empty for the root.
    path: String,
    offset: u64,
    len: u64,
}

#[derive(Debug)]
struct EdoireArc {
    entries: Vec<EdoireEntry>,
    index_pos: u64,
}

fn parse_edoire(data: &[u8]) -> Result<EdoireArc> {
    if data.len() < HEADER_LEN + 8 + 8 {
        return Err(bad(0, "@ARCH000 header", "short file"));
    }
    if &data[..8] != SIGNATURE {
        return Err(bad(0, "@ARCH000", "other bytes"));
    }
    if data[8] != 0x0E {
        return Err(bad(8, "header version 0x0E", &data[8].to_string()));
    }
    let index_pos = le64(data, data.len() - 8)? as usize;
    if index_pos + 4 > data.len() - 8 || index_pos < HEADER_LEN {
        return Err(bad(
            (data.len() - 8) as u64,
            "index position within file",
            &index_pos.to_string(),
        ));
    }
    let count = le32(data, index_pos)? as usize;
    if count > 100_000 {
        return Err(bad(
            index_pos as u64,
            "sane entry count",
            &count.to_string(),
        ));
    }
    let mut pos = index_pos + 4;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let name = read_short_string(data, &mut pos)?;
        let offset = le64(data, pos)?;
        pos += 8;
        let len = le64(data, pos)?;
        pos += 8;
        let marker = *data
            .get(pos)
            .ok_or_else(|| bad(pos as u64, "0x4E marker", "EOF"))?;
        if marker != 0x4E {
            return Err(bad(pos as u64, "0x4E entry marker", &marker.to_string()));
        }
        pos += 1;
        let path = read_short_string(data, &mut pos)?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| VnforgeError::engine("edoire", "entry length overflow"))?;
        if end > data.len() as u64 {
            return Err(bad(offset, "entry within file", "out of bounds"));
        }
        entries.push(EdoireEntry {
            name,
            path,
            offset,
            len,
        });
    }
    if pos != data.len() - 8 {
        return Err(bad(pos as u64, "index ends at the trailer", "layout drift"));
    }
    Ok(EdoireArc {
        entries,
        index_pos: index_pos as u64,
    })
}

fn entry_bytes(data: &[u8], e: &EdoireEntry) -> Result<Vec<u8>> {
    let start = e.offset as usize;
    let end = start + e.len as usize;
    let bytes = data
        .get(start..end)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    // The reference validates the UnityFS signature of every entry.
    if bytes.len() < 7 || &bytes[..7] != b"UnityFS" {
        return Err(bad(e.offset, "UnityFS entry signature", "other bytes"));
    }
    Ok(bytes.to_vec())
}

/// Extraction path: `{path}/{name}.unity3d` (the reference layout).
fn output_path(e: &EdoireEntry) -> String {
    let dir = e.path.trim_start_matches('/');
    if dir.is_empty() {
        format!("{}.unity3d", e.name)
    } else {
        format!("{}/{}.unity3d", dir, e.name)
    }
}

pub struct EdoireAdapter;

impl EngineAdapter for EdoireAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "edoire"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "none: text lives inside UnityFS asset bundles (out of scope)",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == SIGNATURE {
            return Some(Detection::certain(
                "edoire",
                vec!["magic `@ARCH000` at offset 0".into()],
            ));
        } else if path.extension().and_then(|e| e.to_str()) == Some("arc") {
            return Some(Detection::heuristic(
                "edoire",
                0.25,
                vec!["`.arc` extension".into()],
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
        let arc = parse_edoire(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, e)?;
            let rel = output_path(e);
            write_entry(output_dir, &rel, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: arc.entries.iter().map(output_path).collect(),
        })
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // The scenario text lives inside the UnityFS asset bundles — the
        // Unity asset layer (DataPackTool) is out of scope per the roadmap's
        // Unity deprioritization; documented limitation, not guessed at.
        tracing::warn!("edoire: text lives inside UnityFS asset bundles (out of scope)");
        Ok(Vec::new())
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
        let arc = parse_edoire(&data)?;
        // Payloads: verbatim (the UnityFS blobs are opaque; no text ids are
        // ever produced, so translations can only trigger a rebuild).
        let blobs: Vec<Vec<u8>> = arc
            .entries
            .iter()
            .map(|e| entry_bytes(&data, e))
            .collect::<Result<Vec<_>>>()?;
        // Rebuild: header verbatim (timestamp preserved), payloads in the
        // original order, index with recomputed positions.
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&data[..HEADER_LEN]);
        let mut positions = Vec::with_capacity(arc.entries.len());
        for blob in &blobs {
            positions.push(out.len() as u64);
            out.extend_from_slice(blob);
        }
        let index_pos = out.len() as u64;
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        for ((e, blob), pos) in arc.entries.iter().zip(blobs.iter()).zip(positions.iter()) {
            write_short_string(&mut out, &e.name);
            out.extend_from_slice(&pos.to_le_bytes());
            out.extend_from_slice(&(blob.len() as u64).to_le_bytes());
            out.push(0x4E);
            write_short_string(&mut out, &e.path);
        }
        out.extend_from_slice(&index_pos.to_le_bytes());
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
        let rep = EdoireAdapter
            .unpack(&fixture("edoire.arc"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let top = std::fs::read(dir.path().join("bg01.unity3d")).unwrap();
        assert!(top.starts_with(b"UnityFS\x00\x00\x01payload-A"));
        let nested = std::fs::read(dir.path().join("data/scenario/s01.unity3d")).unwrap();
        assert!(nested.starts_with(b"UnityFS"));
        assert!(nested.ends_with(b"scenario-blob"));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        EdoireAdapter
            .repack(&fixture("edoire.arc"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("edoire.arc")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn rebuild_with_empty_payloads_reparses() {
        // Even with no matching text ids, a non-empty translation map must
        // exercise the rebuild path and produce a re-parseable archive.
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        EdoireAdapter
            .repack(&fixture("edoire.arc"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let arc2 = parse_edoire(&rebuilt).unwrap();
        assert_eq!(arc2.entries.len(), 2);
        assert_eq!(arc2.entries[0].name, "bg01");
        assert_eq!(arc2.entries[1].path, "/data/scenario");
        let e = &arc2.entries[1];
        assert_eq!(entry_bytes(&rebuilt, e).unwrap().len(), e.len as usize);
    }

    #[test]
    fn corrupt_signature_errors_typed() {
        let data = std::fs::read(fixture("edoire.arc")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_edoire(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
