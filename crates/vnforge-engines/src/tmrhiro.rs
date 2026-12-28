//! Tmr-Hiro ADV System adapter (`.PAC` v1/v2, Marigold-era titles).
//!
//! Port of TheVNConnoisseur/PACkager (MIT): `Pac/Unpacker.cs`,
//! `Pac/Packer.cs`. Layout:
//!
//! ```text
//! 0x00  u16 count · u8 name_len · u32 raw_data_offset   (7-byte header)
//! index (at 0x07): count ×
//!   v1: name[name_len] · u32 offset · u32 size           (rel. to data)
//!   v2: name[name_len] · u64 offset · u32 size
//! data (at raw_data_offset): file blobs back to back
//! ```
//! Version detection is arithmetic (Unpacker.GetVersion): the raw offset
//! must equal 7 + count·(name_len+8) for v1 or 7 + count·(name_len+12) for
//! v2 — a strong structural signature (the only difference between the
//! versions is the offset width). Names are CP932, space/NUL padded, and
//! carry no extension: PACkager guesses extensions from content (`.srp`
//! scripts, `.grd` images, `.ogg`, `.var`, `.twav`), which we reproduce.
//!
//! No script-text layer: the `.srp` script format has no public reference
//! (PACkager stops at the container), so text stays a documented
//! limitation rather than a guess. Repack: empty map ⇒ byte-identical
//! copy; rebuild rewrites header + index (name fields verbatim) and keeps
//! the data region verbatim — with no text layer the rebuild is
//! structurally identical to the original.

use std::path::Path;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEncoding, TextEntry, TranslationMap,
    UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const HEADER_LEN: usize = 7;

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

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "u64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn record_len(self, name_len: usize) -> usize {
        match self {
            Self::V1 => name_len + 8,
            Self::V2 => name_len + 12,
        }
    }
}

#[derive(Debug, Clone)]
struct PacEntry {
    /// Verbatim fixed-width name field (original padding preserved).
    name_field: Vec<u8>,
    /// Decoded display name (trimmed CP932).
    name: String,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct TmrPac {
    version: Version,
    name_len: usize,
    raw_data_offset: usize,
    entries: Vec<PacEntry>,
}

fn parse_pac(data: &[u8]) -> Result<TmrPac> {
    if data.len() < HEADER_LEN {
        return Err(bad(0, "7-byte PAC header", "short file"));
    }
    let count = le16(data, 0)? as usize;
    let name_len = data[2] as usize;
    let raw_data_offset = le32(data, 3)? as usize;
    if name_len == 0 || name_len > 0x40 {
        return Err(bad(2, "name length 1..=0x40", name_len.to_string()));
    }
    // Unpacker.GetVersion: the raw offset is derived from the index size.
    let v1_end = HEADER_LEN + count.checked_mul(name_len + 8).ok_or_else(|| {
        VnforgeError::engine("tmrhiro", "index size overflow")
    })?;
    let v2_end = HEADER_LEN + count.checked_mul(name_len + 12).ok_or_else(|| {
        VnforgeError::engine("tmrhiro", "index size overflow")
    })?;
    let version = if raw_data_offset == v1_end && raw_data_offset <= data.len() {
        Version::V1
    } else if raw_data_offset == v2_end && raw_data_offset <= data.len() {
        Version::V2
    } else {
        return Err(bad(
            3,
            format!("raw data offset {v1_end} (v1) or {v2_end} (v2)"),
            raw_data_offset.to_string(),
        ));
    };
    if count > 100_000 {
        return Err(bad(0, "sane entry count", count.to_string()));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = HEADER_LEN + i * version.record_len(name_len);
        let rec = data
            .get(base..base + version.record_len(name_len))
            .ok_or_else(|| bad(base as u64, "index record", "truncated"))?;
        let name_field = rec[..name_len].to_vec();
        // The reference does `.Trim().Replace("\0", "")`: drop NULs, then
        // leading/trailing whitespace.
        let mut name_trim: Vec<u8> =
            name_field.iter().copied().filter(|&b| b != 0).collect();
        while matches!(name_trim.last(), Some(b' ') | Some(b'\t')) {
            name_trim.pop();
        }
        let name_trim: Vec<u8> = name_trim
            .iter()
            .skip_while(|&&b| b == b' ' || b == b'\t')
            .copied()
            .collect();
        let _ = &name_trim;
        let name = TextEncoding::ShiftJis.decode(&name_trim);
        let (offset, size) = match version {
            Version::V1 => (le32(rec, name_len)? as u64, le32(rec, name_len + 4)? as u64),
            Version::V2 => (le64(rec, name_len)?, le32(rec, name_len + 8)? as u64),
        };
        let end = offset
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("tmrhiro", "entry size overflow"))?;
        if raw_data_offset as u64 + end > data.len() as u64 {
            return Err(bad(
                (base + name_len) as u64,
                "entry within file",
                format!("offset {offset}, size {size}"),
            ));
        }
        entries.push(PacEntry {
            name_field,
            name,
            offset,
            size,
        });
    }
    Ok(TmrPac {
        version,
        name_len,
        raw_data_offset,
        entries,
    })
}

fn entry_bytes<'a>(data: &'a [u8], pac: &TmrPac, e: &PacEntry) -> Result<&'a [u8]> {
    let start = pac.raw_data_offset + e.offset as usize;
    let end = start
        .checked_add(e.size as usize)
        .ok_or_else(|| VnforgeError::engine("tmrhiro", "entry size overflow"))?;
    data.get(start..end).ok_or_else(|| {
        bad(
            start as u64,
            "entry within file bounds",
            format!("end {end} beyond file length {}", data.len()),
        )
    })
}

/// PACkager `GetExtensions` content sniffing (names carry no extension).
fn guess_extension(blob: &[u8]) -> &'static str {
    let n = blob.len();
    // SRP: i16 at end-2 == 3 and i16 at end-4 == 0x10
    if n >= 4 {
        let a = u16::from_le_bytes(blob[n - 2..].try_into().unwrap());
        let b = u16::from_le_bytes(blob[n - 4..n - 2].try_into().unwrap());
        if a == 3 && b == 0x10 {
            return "srp";
        }
    }
    // OggS
    if n >= 4 && &blob[..4] == b"OggS" {
        return "ogg";
    }
    // GRD: version 1/2, channel byte A1/A2/01, bpp 24/32, size equation
    if n >= 32
        && matches!(blob.first(), Some(1) | Some(2))
        && matches!(blob.get(1), Some(0xA1) | Some(0xA2) | Some(1))
        && blob
            .get(6..8)
            .and_then(|s| s.try_into().ok())
            .map(u16::from_le_bytes)
            .is_some_and(|bpp| bpp == 24 || bpp == 32)
        && 32u64
            .checked_add(
                le32(blob, 16).unwrap_or(u32::MAX) as u64
                    + le32(blob, 20).unwrap_or(u32::MAX) as u64
                    + le32(blob, 24).unwrap_or(u32::MAX) as u64
                    + le32(blob, 28).unwrap_or(u32::MAX) as u64,
            )
            .is_some_and(|sum| sum == n as u64)
    {
        return "grd";
    }
    // var: "[END]" trailer
    if n >= 5 {
        let trailer = &blob[n - 5..];
        if trailer == b"[END]" {
            return "var";
        }
    }
    // twav: 0x44 first byte, size check (PCM stereo 44.1kHz 16-bit)
    if n >= 9 && blob.first() == Some(&0x44) {
        if let Some(sz) = blob.get(5..9).and_then(|s| s.try_into().ok()).map(u32::from_le_bytes) {
            if n as u64 == sz as u64 + 9 {
                return "twav";
            }
        }
    }
    ""
}

fn output_name(e: &PacEntry, data: &[u8], pac: &TmrPac) -> String {
    match guess_extension(entry_bytes(data, pac, e).unwrap_or_default()) {
        "" => e.name.clone(),
        ext => format!("{}.{}", e.name, ext),
    }
}

// ---------------------------------------------------------------------------

pub struct TmrHiroAdapter;

impl EngineAdapter for TmrHiroAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "tmrhiro"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: the arithmetic version check IS the signature.
        if let Ok(data) = std::fs::read(path) {
            if parse_pac(&data).is_ok() {
                return Some(Detection::heuristic(
                    "tmrhiro",
                    0.45,
                    vec![
                        "7-byte header, index arithmetic matches PAC v1/v2 layout".into(),
                    ],
                ));
            }
        }
        match path.extension().and_then(|e| e.to_str())? {
            "pac" | "PAC" => Some(Detection::heuristic(
                "tmrhiro",
                0.25,
                vec!["`.pac` extension (validated on parse)".into()],
            )),
            _ => None,
        }
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let pac = parse_pac(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &pac.entries {
            let blob = entry_bytes(&data, &pac, e)?;
            let name = output_name(e, &data, &pac);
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

    fn extract_text(&self, _input: &Path) -> Result<Vec<TextEntry>> {
        // SRP script semantics are not publicly documented (PACkager has no
        // script layer) — documented limitation, not a guess.
        tracing::warn!("tmrhiro: `.srp` script text has no public reference");
        Ok(Vec::new())
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let pac = parse_pac(&data)?;
        // Rebuild: header + index with verbatim name fields and offsets,
        // data region verbatim. There is no text layer, so translations
        // cannot modify any payload — the rebuild exercises the rewrite
        // path and stays structurally identical.
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&(pac.entries.len() as u16).to_le_bytes());
        out.push(pac.name_len as u8);
        out.extend_from_slice(&(pac.raw_data_offset as u32).to_le_bytes());
        for e in &pac.entries {
            out.extend_from_slice(&e.name_field);
            match pac.version {
                Version::V1 => out.extend_from_slice(&(e.offset as u32).to_le_bytes()),
                Version::V2 => out.extend_from_slice(&e.offset.to_le_bytes()),
            }
            out.extend_from_slice(&(e.size as u32).to_le_bytes());
        }
        out.extend_from_slice(&data[pac.raw_data_offset..]);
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
        let rep = TmrHiroAdapter
            .unpack(&fixture("tmrhiro.pac"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert!(std::fs::read(dir.path().join("script1.srp")).is_ok());
        assert!(std::fs::read(dir.path().join("bg001.grd")).is_ok());
        assert!(std::fs::read(dir.path().join("bgm001.ogg")).is_ok());
        let v1 = parse_pac(&std::fs::read(fixture("tmrhiro_v1.pac")).unwrap()).unwrap();
        assert_eq!(v1.version, Version::V1);
        assert_eq!(v1.entries.len(), 2);
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("tmrhiro.pac")).unwrap();
        // Break the arithmetic: name_len that no longer matches.
        let mut bad_data = data.clone();
        bad_data[2] = 0x11;
        let err = parse_pac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // Zero name length is typed too.
        let mut bad_data = data.clone();
        bad_data[2] = 0;
        let err = parse_pac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("tmrhiro.pac")).unwrap();
        assert_eq!(det.engine, "tmrhiro");
        assert!(det.confidence > 0.4);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["tmrhiro.pac", "tmrhiro_v1.pac"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.pac");
            TmrHiroAdapter
                .repack(&fixture(fix), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(fix)).unwrap(),
                std::fs::read(&out).unwrap(),
                "{fix}"
            );
        }
    }

    #[test]
    fn rebuild_with_nonempty_map_reparses() {
        let mut map = TranslationMap::new();
        map.insert("unused".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pac");
        TmrHiroAdapter
            .repack(&fixture("tmrhiro.pac"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        // The rebuild is structurally identical (no text layer).
        assert_eq!(rebuilt, std::fs::read(fixture("tmrhiro.pac")).unwrap());
        let pac2 = parse_pac(&rebuilt).unwrap();
        assert_eq!(pac2.version, Version::V2);
        assert_eq!(pac2.entries.len(), 3);
    }
}
