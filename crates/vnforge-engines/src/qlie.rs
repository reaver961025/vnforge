//! QLIE engine `.pack` archive adapter (QLIE engine / Smee: Making*Lovers,
//! Fureraba; CLOCKUP games).
//!
//! Format reference: GARbro `ArcFormats/Qlie/ArcQLIE.cs` +
//! `Encryption.cs` + `QlieMersenneTwister.cs`
//! (https://github.com/morkt/GARbro); akaibu `src/scheme/qliepack.rs` for the
//! Rust layout reading. Summary of what is reproduced here:
//!
//! * The index lives at the END of the file: footer `FilePackVerX.Y\0` at
//!   `len-0x1c`, with count i32 at +0x10 and index offset i64 at +0x14.
//! * Index records (V2 layout): `name_len u16` + encrypted name bytes +
//!   `offset i64` + `size u32` + `unpacked u32` + `is_packed i32` +
//!   `encryption_method i32` + `hash u32`.
//! * V1/V2 name decryption: `name[k] ^= ((k+1) ^ key) + k + 1` where
//!   V1 key = `0xC4 ^ 0x3E` and V2 key = `name_len + (0xC4 ^ 0x3E)`.
//! * V1/V2 entry decryption: 64-bit chained XOR with MMX-style lane-wise
//!   adds (`hash = PAddD(hash, C) ^ xor; xor = block ^ hash; block = xor`).
//! * V3/V3.1 (keyed by `key.fkey` / game key, Mersenne-Twister-derived
//!   tables) are surfaced as a typed Unsupported error — they need external
//!   per-game key material, out of the single-file adapter contract.
//! * `'1PC\xFF'` (0xFF435031) pack-compression is implemented port-free
//!   (Borland/LZ77-ish per GARbro `Decompress`).
//!
//! `forbid(unsafe)`: the u64 lanes are read with `u64::from_le_bytes`
//! instead of pointer casts; lane-wise ops implemented as below.

use std::path::Path;

use rayon::prelude::*;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEncoding, TextEntry, TranslationMap,
    UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const FOOTER: &[u8] = b"FilePackVer";
const NAME_KEY_BASE: u32 = 0xC4 ^ 0x3E;

// ---- MMX lane-wise helpers (GARbro ArcCommon.cs MMX class) ----
fn padd_d(x: u64, y: u64) -> u64 {
    let lo = (x as u32).wrapping_add(y as u32) as u64;
    let hi = ((x >> 32) as u32).wrapping_add((y >> 32) as u32) as u64;
    (lo & 0xFFFF_FFFF) | ((hi & 0xFFFF_FFFF) << 32)
}
fn padd_w(x: u64, y: u64) -> u64 {
    let mut r = 0u64;
    for i in 0..4 {
        let m = 0xFFFFu64 << (16 * i);
        r |= ((x & m).wrapping_add(y & m)) & m;
    }
    r
}
fn padd_b(x: u64, y: u64) -> u64 {
    let mut r = 0u64;
    for i in 0..8 {
        let m = 0xFFu64 << (8 * i);
        r |= ((x & m).wrapping_add(y & m)) & m;
    }
    r
}
fn psll_d(x: u64, count: u32) -> u64 {
    let c = count & 0x1F;
    let m: u64 = 0xFFFF_FFFF_u64
        .checked_shl(c)
        .map(|v| v | (v << 32))
        .unwrap_or(0);
    (x << c) & m
}

/// Decrypt a name buffer in place (V1: len-free key; V2: len-derived key).
fn decrypt_name_v1(name: &mut [u8]) {
    let key = NAME_KEY_BASE;
    for (k, b) in name.iter_mut().enumerate() {
        let kk = k as u32;
        *b ^= (((kk.wrapping_add(1)) ^ key).wrapping_add(kk.wrapping_add(1))) as u8;
    }
}
fn decrypt_name_v2(name: &mut [u8]) {
    let key = NAME_KEY_BASE.wrapping_add(name.len() as u32);
    for (k, b) in name.iter_mut().enumerate() {
        let kk = k as u32;
        *b ^= (((kk.wrapping_add(1)) ^ key).wrapping_add(kk.wrapping_add(1))) as u8;
    }
}

/// V1 entry decrypt (ArcKey = 0 fixed). GARbro EncryptionV1.DecryptEntry.
fn decrypt_entry_v1(data: &mut [u8]) {
    let arc_key: u32 = 0;
    let mut hash: u64 = 0xA73C_5F9D_A73C_5F9D;
    let mut xor: u64 = (u64::from(arc_key ^ 0xFEC9_753E_u32)) << 32
        | u64::from(arc_key ^ 0xFEC9_753E_u32);
    for chunk in data.chunks_exact_mut(8) {
        let block = u64::from_le_bytes(chunk.try_into().unwrap());
        hash = padd_d(hash, 0xCE24_F523_CE24_F523) ^ xor;
        xor = block ^ hash;
        chunk.copy_from_slice(&xor.to_le_bytes());
    }
}

/// V2 entry decrypt (ArcKey = 0; xor seeded with entry length).
fn decrypt_entry_v2(data: &mut [u8]) {
    let arc_key: u32 = 0;
    let len = data.len() as u32;
    let mut hash: u64 = 0xA73C_5F9D_A73C_5F9D;
    let seed = len.wrapping_add(arc_key) ^ 0xFEC9_753E;
    let mut xor = (u64::from(seed) << 32) | u64::from(seed);
    for chunk in data.chunks_exact_mut(8) {
        let block = u64::from_le_bytes(chunk.try_into().unwrap());
        hash = padd_d(hash, 0xCE24_F523_CE24_F523) ^ xor;
        xor = block ^ hash;
        chunk.copy_from_slice(&xor.to_le_bytes());
    }
}

/// `'1PC\xFF'` compressed entries (GARbro Qlie.Decompress).
fn decompress_1pc(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 12 || u32::from_le_bytes(input[0..4].try_into().unwrap()) != 0xFF43_5031 {
        return None;
    }
    let is_16bit = input[4] & 1 != 0;
    let output_length =
        i32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
    let mut output = vec![0u8; output_length];
    let mut node = [[0u8; 256]; 2];
    let mut child_node = [0u8; 256];
    let mut src = 12usize;
    let mut dst = 0usize;
    while src < input.len() {
        for i in 0..256 {
            node[0][i] = i as u8;
        }
        let mut i = 0usize;
        while i < 256 {
            if src >= input.len() {
                return None;
            }
            let mut count = input[src] as usize;
            src += 1;
            if count > 127 {
                i += count - 127;
                count = 0;
            }
            if i > 255 {
                break;
            }
            count += 1;
            for _ in 0..count {
                if src >= input.len() || i > 255 {
                    return None;
                }
                node[0][i] = input[src];
                src += 1;
                if node[0][i] != i as u8 {
                    if src >= input.len() {
                        return None;
                    }
                    node[1][i] = input[src];
                    src += 1;
                }
                i += 1;
            }
        }
        let mut count: usize;
        if is_16bit {
            if src + 2 > input.len() {
                return None;
            }
            count = u16::from_le_bytes(input[src..src + 2].try_into().unwrap()) as usize;
            src += 2;
        } else {
            if src + 4 > input.len() {
                return None;
            }
            count = u32::from_le_bytes(input[src..src + 4].try_into().unwrap()) as usize;
            src += 4;
        }
        let mut k = 0usize;
        loop {
            let index: usize;
            if k > 0 {
                k -= 1;
                index = child_node[k] as usize;
            } else {
                if count == 0 {
                    break;
                }
                count -= 1;
                if src >= input.len() {
                    return None;
                }
                index = input[src] as usize;
                src += 1;
            }
            if node[0][index] == index as u8 {
                if dst >= output.len() {
                    return None;
                }
                output[dst] = index as u8;
                dst += 1;
            } else {
                if k + 2 > child_node.len() {
                    return None;
                }
                child_node[k] = node[1][index];
                k += 1;
                child_node[k] = node[0][index];
                k += 1;
            }
        }
    }
    if dst != output.len() {
        return None;
    }
    Some(output)
}

#[derive(Debug)]
struct QlieEntry {
    name: String,
    offset: u64,
    size: u64,
    unpacked: u64,
    is_packed: bool,
    encryption_method: i32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum EncVersion {
    V1,
    V2,
    /// 3.x: keyed via key.fkey / RESKEY (unsupported, typed error).
    V3,
}

#[derive(Debug)]
struct QlieArchive {
    entries: Vec<QlieEntry>,
    enc: EncVersion,
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off + 4).ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn parse_qlie(data: &[u8]) -> Result<QlieArchive> {
    if data.len() <= 0x1c + FOOTER.len() {
        return Err(bad(0, "QLIE footer", "short file"));
    }
    let index_offset_end = data.len() - 0x1c;
    if data.get(index_offset_end..index_offset_end + FOOTER.len()) != Some(FOOTER) {
        return Err(bad(index_offset_end as u64, "FilePackVer footer", "other bytes"));
    }
    let major = data[index_offset_end + 0xb].wrapping_sub(b'0');
    let minor = data[index_offset_end + 0xd].wrapping_sub(b'0');
    if data.get(index_offset_end + 0xc) != Some(&b'.') {
        return Err(bad((index_offset_end + 0xc) as u64, "version dot", "other bytes"));
    }
    let enc = match (major, minor) {
        (1, _) => EncVersion::V1,
        (2, _) => EncVersion::V2,
        (3, _) => EncVersion::V3,
        _ => {
            return Err(bad(
                (index_offset_end + 0xb) as u64,
                "QLIE version 1/2/3",
                &format!("{}.{}", major as char, minor as char),
            ))
        }
    };
    if enc == EncVersion::V3 {
        return Err(VnforgeError::engine(
            "qlie",
            "QLIE 3.x needs key.fkey/game key (per-game crypto, single-file adapter out of scope)",
        ));
    }
    let count = le32(data, index_offset_end + 0x10)? as usize;
    if count == 0 || count > 4096 {
        return Err(bad((index_offset_end + 0x10) as u64, "sane entry count", &count.to_string()));
    }
    let idx_off_bytes = data
        .get(index_offset_end + 0x14..index_offset_end + 0x1c)
        .ok_or_else(|| bad((index_offset_end + 0x14) as u64, "i64", "EOF"))?;
    let idx_off = i64::from_le_bytes(idx_off_bytes.try_into().unwrap()) as usize;
    if idx_off >= data.len() {
        return Err(bad((index_offset_end + 0x14) as u64, "index within file", "out of bounds"));
    }
    let mut pos = idx_off;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 2 > data.len() {
            return Err(bad(pos as u64, "name length", "EOF"));
        }
        let name_len = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
        if name_len == 0 || name_len > 0x100 {
            return Err(bad(pos as u64, "sane name length", &name_len.to_string()));
        }
        pos += 2;
        if pos + name_len + 24 > data.len() {
            return Err(bad(pos as u64, "entry fields", "EOF"));
        }
        let mut name_raw = data[pos..pos + name_len].to_vec();
        match enc {
            EncVersion::V1 => decrypt_name_v1(&mut name_raw),
            _ => decrypt_name_v2(&mut name_raw),
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_raw);
        pos += name_len;
        let offset = i64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as u64;
        let size = le32(data, pos + 8)? as u64;
        let unpacked = le32(data, pos + 12)? as u64;
        let is_packed = le32(data, pos + 16)? != 0;
        let encryption_method = le32(data, pos + 20)? as i32;
        // hash u32 at +20 (V2 layout WithHash) closes the 28-byte record
        // (offset 8 + size 4 + unpacked 4 + packed 4 + method 4 + hash 4).
        pos += 28;
        if offset + size > data.len() as u64 {
            return Err(bad(pos as u64, "entry within file", "out of bounds"));
        }
        entries.push(QlieEntry {
            name: name.into_owned(),
            offset,
            size,
            unpacked,
            is_packed,
            encryption_method,
        });
    }
    Ok(QlieArchive { entries, enc })
}

/// Read + decrypt + decompress one entry.
fn entry_bytes(data: &[u8], arc: &QlieArchive, e: &QlieEntry) -> Result<Vec<u8>> {
    let raw = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
        .to_vec();
    let mut bytes = raw;
    if e.encryption_method != 0 {
        match arc.enc {
            EncVersion::V1 => decrypt_entry_v1(&mut bytes),
            _ => decrypt_entry_v2(&mut bytes),
        }
    }
    if e.is_packed {
        if let Some(out) = decompress_1pc(&bytes) {
            bytes = out;
        }
    }
    let _ = e.unpacked;
    Ok(bytes)
}

/// QLIE scripts (.s / .txt) decoded Shift-JIS; CJK punctuation heuristic.
fn text_entries(data: &[u8], arc: &QlieArchive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !(e.name.ends_with(".txt") || e.name.ends_with(".s")) {
            continue;
        }
        let bytes = entry_bytes(data, arc, e)?;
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

pub struct QlieAdapter;

impl EngineAdapter for QlieAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "qlie"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 16);
        // Footer check requires tail bytes; probe reads the prefix only, so
        // detection keys on `.pack` extension + later footer validation in
        // parse (GARbro also detects by footer scan; we keep probe cheap).
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "pack" {
            let evidence = vec!["`.pack` extension (footer magic verified at parse)".to_string()];
            if head.is_empty() {
                // empty file: still extension-only
            }
            return Some(Detection::heuristic("qlie", 0.4, evidence));
        }
        None
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_qlie(&data)?;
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

    fn extract_text(&self, input: &Path) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_qlie(&data)?;
        text_entries(&data, &arc)
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        // QLIE repack would need to re-encrypt names and data and rewrite the
        // footer index; GARbro marks CanWrite=false for this format. We keep
        // the archive contract: verbatim copy for empty maps, typed error
        // otherwise (documented limitation).
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        Err(VnforgeError::engine(
            "qlie",
            "QLIE repack not supported (GARbro CanWrite=false; encrypted index/data rewrite needed)",
        ))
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
        let rep = QlieAdapter
            .unpack(&fixture("qlie.pack"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let sc = std::fs::read(dir.path().join("data/scenario.txt")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&sc);
        assert!(t.contains("テスト"));
        let png = std::fs::read(dir.path().join("cg/ev01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-qlie-fake");
    }

    #[test]
    fn extract_text() {
        let entries = QlieAdapter.extract_text(&fixture("qlie.pack")).unwrap();
        assert!(entries.iter().any(|e| e.id == "data/scenario.txt:1"));
    }

    #[test]
    fn corrupt_footer_errors_typed() {
        let data = std::fs::read(fixture("qlie.pack")).unwrap();
        let mut bad_data = data.clone();
        let fpos = bad_data.len() - 0x1c;
        bad_data[fpos] = b'X';
        let err = parse_qlie(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn v3_rejected_typed() {
        let data = std::fs::read(fixture("qlie.pack")).unwrap();
        let mut v3 = data.clone();
        let fpos = v3.len() - 0x1c;
        v3[fpos + 0xb] = b'3';
        let err = parse_qlie(&v3).unwrap_err();
        assert!(matches!(err, VnforgeError::Engine { .. }), "got {err:?}");
    }
}
