//! FamilyAdvSystem CSAF archive adapter.
//!
//! Port of akiWagashi/CSAF_Tool `CSAFArchive/Csaf.cs` (MIT). Layout:
//! ```text
//! "CSAF" + flags u32 (0x10000 = archive; 0x80000000 = DataEncrypt) +
//! entry_count u32 + catalog_size u32 + MD5[16] +
//! info section (padded to ((count*24 + 0x1F) & ~0xFFF) + 0xFE0; per entry
//!   16 unknown bytes + start_chunk i32 + size i32) +
//! entry-name section (UTF-16LE C-strings, +8 unknown bytes per name)
//! entry data at absolute (chunk << 12), 0x1000-granular
//! ```
//! Encrypted archives decrypt each 0x1000 chunk (and the name section, as
//! chunk 0) with AES-256-CBC: key halves are the CSAF_Tool `DefaultKey`
//! halves with bytes rotated by the chunk index and MD5-digested, IV is
//! `"FamilyAdvSystem "`, zero padding (only `size` bytes are kept).
//!
//! The reference is an extractor only: there is no public writer, so repack
//! is verbatim-only, and no script format is documented for CSAF payloads,
//! so text is a documented gap (both surface as typed Unsupported).

use std::path::Path;

use aes::cipher::{BlockDecryptMut, KeyIvInit};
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

const DEFAULT_KEY: [u8; 32] = [
    0x60, 0x21, 0x7D, 0xC6, 0x5E, 0x7B, 0x5D, 0x67, 0xA6, 0x51, 0xEA, 0x9B, 0x30, 0x54, 0xEA, 0x36,
    0x0C, 0xD5, 0x62, 0x6E, 0xFA, 0xB8, 0x68, 0x6C, 0xD5, 0x87, 0xE7, 0x7B, 0x9C, 0xA3, 0x92, 0x40,
];
const AES_IV: &[u8; 16] = b"FamilyAdvSystem ";
const CHUNK: usize = 0x1000;
const FLAG_ARCHIVE: u32 = 0x1_0000;
const FLAG_ENCRYPTED: u32 = 0x8000_0000;

type CbcDec = cbc::Decryptor<aes::Aes256>;

fn rotl8(x: u8, n: u32) -> u8 {
    x.rotate_left(n % 8)
}

/// CSAF_Tool DecryptData key derivation for one global chunk index.
fn chunk_key(chunk_index: u32) -> [u8; 32] {
    use md5::Digest as _;
    let start = (chunk_index >> 3) % 16;
    let mut key = [0u8; 32];
    for half in 0..2 {
        let mut k = [0u8; 16];
        for (i, slot) in k.iter_mut().enumerate() {
            *slot = rotl8(
                DEFAULT_KEY[16 * half + ((start as usize + i) % 16)],
                chunk_index,
            );
        }
        key[16 * half..16 * half + 16].copy_from_slice(&md5::Md5::digest(k));
    }
    key
}

/// AES-256-CBC decrypt with zero padding (length-preserving).
fn decrypt_chunk(data: &[u8], chunk_index: u32) -> Result<Vec<u8>> {
    if data.len() % 16 != 0 {
        return Err(bad(
            0,
            "16-aligned ciphertext chunk",
            &data.len().to_string(),
        ));
    }
    let mut buf = data.to_vec();
    let dec = CbcDec::new_from_slices(&chunk_key(chunk_index), AES_IV)
        .map_err(|e| VnforgeError::engine("familyadv", e.to_string()))?;
    dec.decrypt_padded_mut::<aes::cipher::block_padding::NoPadding>(&mut buf)
        .map_err(|e| VnforgeError::engine("familyadv", e.to_string()))?;
    Ok(buf)
}

#[derive(Debug, Clone)]
struct CsafEntry {
    name: String,
    start_chunk: u32,
    size: u32,
}

#[derive(Debug)]
struct CsafArc {
    encrypted: bool,
    entries: Vec<CsafEntry>,
}

fn parse_csaf(data: &[u8]) -> Result<CsafArc> {
    if data.len() < 32 {
        return Err(bad(0, "CSAF header", "short file"));
    }
    if &data[..4] != b"CSAF" {
        return Err(bad(0, "CSAF", "other bytes"));
    }
    let flags = le32(data, 4)?;
    if flags & FLAG_ARCHIVE == 0 {
        return Err(bad(4, "archive-enabled flag 0x10000", &flags.to_string()));
    }
    let encrypted = flags & FLAG_ENCRYPTED != 0;
    let count = le32(data, 8)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(8, "sane entry count", &count.to_string()));
    }
    let catalog_size = le32(data, 12)? as usize;
    let info_section_size = ((count * 24 + 0x1F) & !0xFFF) + 0xFE0;
    let names_at = 32 + info_section_size;
    let names_end = names_at + catalog_size;
    if names_end > data.len() {
        return Err(bad(12, "catalog within file", "out of bounds"));
    }
    // Name section (decrypt as chunk 0 when encrypted).
    let mut names = data[names_at..names_end].to_vec();
    if encrypted {
        names = decrypt_chunk(&names, 0)?;
    }
    let mut entries = Vec::with_capacity(count);
    let mut npos = 0usize;
    for i in 0..count {
        let at = 32 + 24 * i + 16;
        let start_chunk = le32(data, at)?;
        let size = le32(data, at + 4)?;
        // UTF-16LE C-string at npos.
        let mut end = npos;
        loop {
            let s = names
                .get(end..end + 2)
                .ok_or_else(|| bad((names_at + end) as u64, "UTF-16 name terminator", "EOF"))?;
            if s == [0, 0] {
                break;
            }
            end += 2;
        }
        let name_bytes = &names[npos..end];
        let name = String::from_utf16_lossy(
            &name_bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<u16>>(),
        );
        if name.is_empty() {
            return Err(bad(
                (names_at + npos) as u64,
                "non-empty entry name",
                "empty",
            ));
        }
        npos = end + 2 + 8; // NUL + 8 unknown bytes
        if npos > names.len() {
            return Err(bad(
                (names_at + npos) as u64,
                "name entry within section",
                "EOF",
            ));
        }
        let end_off = (start_chunk as u64) * CHUNK as u64 + size as u64;
        if end_off > data.len() as u64 {
            return Err(bad(at as u64, "entry within file", "out of bounds"));
        }
        entries.push(CsafEntry {
            name,
            start_chunk,
            size,
        });
    }
    Ok(CsafArc { encrypted, entries })
}

/// Decrypted entry payload (chunk-wise, only `size` bytes kept).
fn entry_bytes(data: &[u8], arc: &CsafArc, e: &CsafEntry) -> Result<Vec<u8>> {
    let size = e.size as usize;
    let padded = size.div_ceil(CHUNK) * CHUNK;
    let start = e.start_chunk as usize * CHUNK;
    let stored = data
        .get(start..start + padded)
        .ok_or_else(|| bad(start as u64, "entry chunks within file", "out of bounds"))?;
    if !arc.encrypted {
        return Ok(stored[..size].to_vec());
    }
    let mut out = Vec::with_capacity(size);
    for (i, chunk) in stored.chunks(CHUNK).enumerate() {
        let plain = decrypt_chunk(chunk, e.start_chunk + i as u32)?;
        let take = (size - out.len()).min(CHUNK);
        out.extend_from_slice(&plain[..take]);
    }
    Ok(out)
}

pub struct FamilyAdvAdapter;

impl EngineAdapter for FamilyAdvAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "familyadv"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("verbatim-only: no public writer"),
            extract_text: Support::Unsupported,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.starts_with(b"CSAF") {
            let flags = u32::from_le_bytes(head[4..8].try_into().unwrap());
            if flags & FLAG_ARCHIVE != 0 {
                return Some(Detection::certain(
                    "familyadv",
                    vec![format!(
                        "magic `CSAF` + archive flag ({})",
                        if flags & FLAG_ENCRYPTED != 0 {
                            "encrypted"
                        } else {
                            "plain"
                        }
                    )],
                ));
            }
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
        let arc = parse_csaf(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, &arc, e)?;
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

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // No public documentation of the CSAF script payload format.
        Err(VnforgeError::Unsupported {
            engine: "familyadv",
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
        // CSAF_Tool is an extractor only; no public writer exists.
        Err(VnforgeError::Unsupported {
            engine: "familyadv",
            op: "repack with translations (no public writer for CSAF)",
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
    fn parse_and_unpack_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let rep = FamilyAdvAdapter
            .unpack(&fixture("familyadv.csaf"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert_eq!(rep.entry_names[0], "bg/ev01.png");
        let png = std::fs::read(dir.path().join("bg/ev01.png")).unwrap();
        assert_eq!(&png[..4], b"\x89PNG");
        assert_eq!(png.len(), b"\x89PNGfake-image-data".len() * 20);
        // multi-chunk entry (1500 bytes -> 2 chunks)
        let adp = std::fs::read(dir.path().join("snd/bgm01.adp")).unwrap();
        assert_eq!(adp.len(), b"adp-audio-payload".len() * 100);
        assert_eq!(&adp[..8], b"adp-audi");
    }

    #[test]
    fn parse_and_unpack_plain() {
        let dir = tempfile::tempdir().unwrap();
        let rep = FamilyAdvAdapter
            .unpack(&fixture("familyadv_plain.csaf"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let scn = std::fs::read(dir.path().join("script/scn01.bin")).unwrap();
        assert_eq!(scn, b"scenario-bytes-".repeat(40));
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("familyadv.csaf")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_csaf(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        // archive flag missing
        let mut no_flag = data.clone();
        no_flag[4..8].copy_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            parse_csaf(&no_flag),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        for name in ["familyadv.csaf", "familyadv_plain.csaf"] {
            let det = reg.detect(&fixture(name)).unwrap();
            assert_eq!(det.engine, "familyadv");
            assert_eq!(det.confidence, 1.0);
        }
    }

    #[test]
    fn roundtrip_empty_is_byte_identical_and_unsupported_typed() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.csaf");
        FamilyAdvAdapter
            .repack(&fixture("familyadv.csaf"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("familyadv.csaf")).unwrap(),
            std::fs::read(&out).unwrap()
        );
        let mut map = TranslationMap::new();
        map.insert("x".into(), "y".into());
        let err = FamilyAdvAdapter
            .repack(&fixture("familyadv.csaf"), &map, &out)
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
        let err = FamilyAdvAdapter
            .extract_text(&fixture("familyadv.csaf"))
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
    }
}
