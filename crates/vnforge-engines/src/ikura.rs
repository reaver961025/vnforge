//! Ikura GDL engine SM2MPX10 container adapter.
//!
//! Reference: mnakamura1337/engine_ikura `sm2mpx10.ksy` (Kaitai Struct —
//! the spec is the executable reference; the repo's Ruby extractor is
//! generated from it). Layout:
//! ```text
//! "SM2MPX10" + num_files u32 + index_size u32 (header + index span) +
//! archive_name[12] (SJIS, NUL padded) + header_size u32 (0x20) +
//! num_files x {filename[12] SJIS, offset u32 (absolute), size u32} + data
//! ```
//! The GGP image entries keep their engine-internal XOR (the key is stored
//! inside each GGP file); vnforge does not convert images. The reference
//! toolset is extract-only — no public writer exists — so repack is
//! verbatim-only and the script format inside real archives has no public
//! documentation, leaving text a documented gap.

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
struct IkuraEntry {
    name: String,
    offset: u64,
    size: u64,
}

fn parse_ikura(data: &[u8]) -> Result<Vec<IkuraEntry>> {
    if data.len() < 0x20 {
        return Err(bad(0, "SM2MPX10 header", "short file"));
    }
    if &data[..8] != b"SM2MPX10" {
        return Err(bad(0, "SM2MPX10", "other bytes"));
    }
    let count = le32(data, 8)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(8, "sane entry count", &count.to_string()));
    }
    let index_size = le32(data, 12)? as usize;
    let header_size = le32(data, 28)? as usize;
    if header_size < 0x20 || index_size < header_size {
        return Err(bad(28, "header_size <= index_size", "inconsistent"));
    }
    if index_size > data.len() {
        return Err(bad(12, "index within file", &index_size.to_string()));
    }
    let index_end = 0x20 + 20 * count;
    if index_end > index_size {
        return Err(bad(8, "index spanning index_size", "count too large"));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = 0x20 + 20 * i;
        let region = data
            .get(at..at + 12)
            .ok_or_else(|| bad(at as u64, "name field", "truncated"))?;
        let nul = region.iter().position(|&b| b == 0).unwrap_or(12);
        let name = vnforge_core::TextEncoding::ShiftJis.decode(&region[..nul]);
        if name.is_empty() {
            return Err(bad(at as u64, "non-empty entry name", "empty"));
        }
        let offset = le32(data, at + 12)? as u64;
        let size = le32(data, at + 16)? as u64;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("ikura", "entry size overflow"))?;
        if end > data.len() as u64 {
            return Err(bad((at + 12) as u64, "entry within file", "out of bounds"));
        }
        entries.push(IkuraEntry { name, offset, size });
    }
    Ok(entries)
}

pub struct IkuraAdapter;

impl EngineAdapter for IkuraAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "ikura"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("verbatim-only: extract-only reference"),
            extract_text: Support::Unsupported,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == b"SM2MPX10" {
            return Some(Detection::certain(
                "ikura",
                vec!["magic `SM2MPX10` at offset 0".into()],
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
        let entries = parse_ikura(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &entries {
            let blob = data
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
            write_entry(output_dir, &e.name, blob)?;
            files += 1;
            total_bytes += blob.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: entries.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // The Ikura GDL script format has no public reference (engine_ikura
        // documents GGP images and the SM2MPX10 container only).
        Err(VnforgeError::Unsupported {
            engine: "ikura",
            op: "extract_text (script format not documented)",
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
        // engine_ikura is extract-only; no public SM2MPX10 writer exists.
        Err(VnforgeError::Unsupported {
            engine: "ikura",
            op: "repack with translations (no public writer for SM2MPX10)",
        })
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
        let rep = IkuraAdapter
            .unpack(&fixture("ikura.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 4);
        assert_eq!(rep.entry_names[0], "title.ggp");
        let ggp = std::fs::read(dir.path().join("title.ggp")).unwrap();
        assert_eq!(&ggp[..8], b"GGPFAIKE");
        let scr = std::fs::read(dir.path().join("script.scr")).unwrap();
        assert_eq!(scr, b"ikura-gdl-free-script-placeholder");
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("ikura.dat")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_ikura(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        // entry count exceeding the index span
        let mut bad_count = data.clone();
        bad_count[8..12].copy_from_slice(&1_000u32.to_le_bytes());
        assert!(matches!(
            parse_ikura(&bad_count),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("ikura.dat")).unwrap();
        assert_eq!(det.engine, "ikura");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn roundtrip_empty_and_typed_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        IkuraAdapter
            .repack(&fixture("ikura.dat"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("ikura.dat")).unwrap(),
            std::fs::read(&out).unwrap()
        );
        let mut map = TranslationMap::new();
        map.insert("x".into(), "y".into());
        let err = IkuraAdapter
            .repack(&fixture("ikura.dat"), &map, &out)
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
        let err = IkuraAdapter
            .extract_text(&fixture("ikura.dat"))
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
    }
}
