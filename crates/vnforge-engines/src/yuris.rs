//! YU-RIS (Yatohime / YPF) adapter — unpack only, documented limitations.
//!
//! Format facts taken from akaibu's `scheme/ypf.rs`
//! (https://github.com/Forlos/akaibu) and its embedded
//! `resources/ypf/decrypt_name_tables.json`: header `YPF\0` + version +
//! entry count + entry table size + padding; entry names are bitwise-NOT
//! Shift-JIS (version 500 additionally XOR 0x36); the stored `name_size`
//! byte S satisfies `table[!S] == real_length` where `table` is the
//! per-version decrypt table (we ship v481's table as data).
//! Repack and YBN script text extraction are NOT implemented — documented
//! as planned; the spec explicitly forbids inventing formats without a
//! fixture/reference, and YBN script semantics (string pools, opcodes) are
//! not public. `extract_text` therefore returns empty with a log note.

use std::path::Path;

use rayon::prelude::*;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEntry, TranslationMap, UnpackReport,
    VnforgeError,
};

/// Decrypt-name table for archive_version 481 (from akaibu's
/// `ypf/decrypt_name_tables.json`; 256-byte position maps, not creative
/// content). `real_len = TABLE_481[!stored]`.
mod table {
    include!("ypf_table_481.rs");
}
pub(crate) use table::TABLE_481;

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
}

impl<'a> Cursor<'a> {
    fn u32(&mut self) -> Result<u32> {
        let s = self.b.get(self.pos..self.pos + 4).ok_or_else(|| {
            VnforgeError::parse(self.pos as u64, "u32", "EOF")
        })?;
        self.pos += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u8> {
        let v = *self.b.get(self.pos).ok_or_else(|| {
            VnforgeError::parse(self.pos as u64, "u8", "EOF")
        })?;
        self.pos += 1;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let s = self.b.get(self.pos..self.pos + n).ok_or_else(|| {
            VnforgeError::parse(self.pos as u64, "bytes", "EOF")
        })?;
        self.pos += n;
        Ok(s)
    }
}

#[derive(Debug, Clone)]
struct YpfEntry {
    name: String,
    compressed: bool,
    file_size: u32,
    stored_size: u32,
    offset: u64,
}

fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| VnforgeError::engine("yu-ris", format!("zlib: {e}")))?;
    Ok(out)
}

fn parse_ypf(data: Vec<u8>) -> Result<(u32, Vec<YpfEntry>)> {
    if data.len() < 32 || &data[..4] != b"YPF\x00" {
        return Err(VnforgeError::parse(0, "YPF\\0 magic", "other bytes"));
    }
    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if version != 481 {
        // Only v481's name table is embedded; others are planned.
        return Err(VnforgeError::engine(
            "yu-ris",
            format!("unsupported YPF version {version} (only 481 implemented)"),
        ));
    }
    let entry_count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let entry_table_size = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    if 32 + entry_table_size > data.len() {
        return Err(VnforgeError::parse(12, "entry table within file", "out of bounds"));
    }
    let mut c = Cursor::new(&data[32..32 + entry_table_size]);
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let _unk0 = c.u32()?;
        let stored_size_byte = c.u8()?;
        let real_len = TABLE_481[(!stored_size_byte) as usize] as usize;
        let enc_name = c.bytes(real_len)?.to_vec();
        let _unk1 = c.u8()?;
        let flags = c.u8()?;
        let file_size = c.u32()?;
        let stored = c.u32()?;
        let offset = u64::from_le_bytes(c.bytes(8)?.try_into().unwrap());
        let _unk2 = c.u32()?;
        let name = decode_name(&enc_name, version);
        entries.push(YpfEntry {
            name,
            compressed: flags == 1,
            file_size,
            stored_size: stored,
            offset,
        });
    }
    Ok((version, entries))
}

fn decode_name(enc: &[u8], version: u32) -> String {
    let mut raw: Vec<u8> = enc.iter().map(|b| !b).collect();
    if version == 500 {
        for b in raw.iter_mut() {
            *b ^= 0x36;
        }
    }
    raw.iter().position(|&b| b == 0).map(|z| raw.truncate(z));
    let (cow, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
    cow.replace('\\', "/")
}

pub struct YurisAdapter;

impl EngineAdapter for YurisAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "yu-ris"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == b"YPF\x00" {
            Some(Detection::certain("yu-ris", vec!["magic `YPF\\0` at offset 0".into()]))
        } else if path.extension().and_then(|e| e.to_str()) == Some("ypf") {
            Some(Detection::heuristic("yu-ris", 0.3, vec!["`.ypf` extension".into()]))
        } else {
            None
        }
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (_v, entries) = parse_ypf(data.clone())?;
        std::fs::create_dir_all(output_dir).map_err(|e| VnforgeError::io(output_dir, e))?;
        let results: Vec<Result<(String, u64)>> = entries
            .par_iter()
            .map(|e| {
                let start = e.offset as usize;
                let end = start
                    .checked_add(e.stored_size as usize)
                    .ok_or_else(|| VnforgeError::engine("yu-ris", "entry size overflow"))?;
                let stored = data.get(start..end).ok_or_else(|| {
                    VnforgeError::parse(e.offset, "entry within file", "out of bounds")
                })?;
                let bytes = if e.compressed { inflate(stored)? } else { stored.to_vec() };
                if bytes.len() != e.file_size as usize {
                    tracing::warn!(entry = %e.name, "size mismatch: index {} != decompressed {}", e.file_size, bytes.len());
                }
                write_entry(output_dir, &e.name, &bytes)?;
                Ok((e.name.clone(), bytes.len() as u64))
            })
            .collect();
        let mut report = UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 0,
            total_bytes: 0,
            entry_names: Vec::new(),
        };
        for r in results {
            let (name, len) = r?;
            report.files += 1;
            report.total_bytes += len;
            report.entry_names.push(name);
        }
        Ok(report)
    }

    fn extract_text(&self, _input: &Path) -> Result<Vec<TextEntry>> {
        // YBN script string pools are not publicly documented; per the
        // "do not invent formats" rule we return empty rather than guess.
        tracing::warn!("yu-ris: .ybn script text extraction not implemented (planned)");
        Ok(Vec::new())
    }

    fn repack(&self, _input: &Path, _translations: &TranslationMap, _output: &Path) -> Result<()> {
        Err(VnforgeError::Unsupported {
            engine: "yu-ris",
            op: "repack",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(name)
    }

    #[test]
    fn unpack_ypf_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let rep = YurisAdapter.unpack(&fixture("yuris.ypf"), dir.path()).unwrap();
        assert_eq!(rep.files, 2);
        let raw = std::fs::read(dir.path().join("scenario/first.ybn")).unwrap();
        let (ybn, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(ybn.contains("こんにちは、世界。"));
    }

    #[test]
    fn repack_unsupported_is_typed_error() {
        assert!(matches!(
            YurisAdapter.repack(Path::new("x"), &TranslationMap::new(), Path::new("y")),
            Err(VnforgeError::Unsupported { .. })
        ));
    }
}
