//! TanukiSoft / Kaeru Soft `.tac` archive adapter.
//!
//! Port of GARbro `ArcFormats/TanukiSoft/ArcTAC.cs` (morkt, MIT). Layout:
//! ```text
//! 0x00  "TArc" + version "1.00"/"1.10" (4 ASCII)     (0x14-byte header)
//! 0x14  entry_count i32 · 0x18 bucket_count i32
//! 0x1C  index_size u32 · 0x20 arc_seed u32
//! 0x24/0x2C  index blob (index_size bytes; 0x2C for v1.10, 0x24 for v1.00):
//!       Blowfish-enciphered (key "TLibArchiveData", LE u32 blocks, len & ~7)
//!       wrapping a zlib stream of
//!         bucket_count x {hash u16, count u16, index i32}
//!         count      x {hash u64, is_packed i32, unpacked u32, offset u32
//!                        (relative to index end), size u32}
//! data  base = index_offset + index_size
//!       packed   -> zlib stream
//!       unpacked -> Blowfish with per-entry key "{hash:016X}_tlib_secure_"
//! ```
//! The full 64-bit entry hash is `index_hash << 16 | bucket_hash` (the u64 in
//! the index keeps its low 48 bits). GARbro resolves names through an external
//! `tanuki.lst` list hashed with `char + 0x19919*hash + seed`; that list does
//! not ship with GARbro's sources, so — like GARbro without the list — names
//! fall back to the 16-hex-digit hash.
//!
//! Image entries (detected by decrypted signature; GARbro uses its full
//! format catalog, we sniff PNG/JPEG/BMP/GIF/AMAP) are only encrypted in the
//! first `min(10240, size)` bytes, the rest is stored plain (GARbro
//! `EncryptedSize` rule). Everything else is fully enciphered, tail bytes
//! past 8-alignment left verbatim.
//!
//! Repack: GARbro marks TAC `CanWrite = false` and no public writer exists,
//! so repack is verbatim-only. Text: the script formats inside real TAC
//! archives have no public reference — documented limitation, not guessed.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, UnpackReport,
    VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const INDEX_KEY: &[u8] = b"TLibArchiveData";

// ---------------------------------------------------------------------------
// Minimal Blowfish (decipher only), GARbro Blowfish.cs semantics: the block
// halves are loaded/stored as *little-endian* u32 pairs. S-boxes shared with
// the catsystem module (standard constants).
const P_INIT: [u32; 18] = [
    0x243f_6a88,
    0x85a3_08d3,
    0x1319_8a2e,
    0x0370_7344,
    0xa409_3822,
    0x299f_31d0,
    0x082e_fa98,
    0xec4e_6c89,
    0x4528_21e6,
    0x38d0_1377,
    0xbe54_66cf,
    0x34e9_0c6c,
    0xc0ac_29b7,
    0xc97c_50dd,
    0x3f84_d5b5,
    0xb547_0917,
    0x9216_d5d9,
    0x8979_fb1b,
];

include!("blowfish_sboxes.rs");

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn new(key: &[u8]) -> Self {
        let mut bf = Blowfish {
            p: P_INIT,
            s: SBOXES,
        };
        let mut j = 0usize;
        for p in bf.p.iter_mut() {
            let mut data: u32 = 0;
            for _ in 0..4 {
                data = (data << 8) | key[j] as u32;
                j += 1;
                if j >= key.len() {
                    j = 0;
                }
            }
            *p ^= data;
        }
        let (mut xl, mut xr) = (0u32, 0u32);
        for i in (0..18).step_by(2) {
            let (a, b) = bf.encipher(xl, xr);
            xl = a;
            xr = b;
            bf.p[i] = xl;
            bf.p[i + 1] = xr;
        }
        for box_i in 0..4 {
            let mut jj = 0usize;
            while jj < 256 {
                let (a, b) = bf.encipher(xl, xr);
                xl = a;
                xr = b;
                bf.s[box_i][jj] = xl;
                bf.s[box_i][jj + 1] = xr;
                jj += 2;
            }
        }
        bf
    }

    fn f(&self, x: u32) -> u32 {
        let a = (x >> 24) as usize & 0xFF;
        let b = (x >> 16) as usize & 0xFF;
        let c = (x >> 8) as usize & 0xFF;
        let d = x as usize & 0xFF;
        let y = self.s[0][a].wrapping_add(self.s[1][b]);
        let y = y ^ self.s[2][c];
        y.wrapping_add(self.s[3][d])
    }

    fn encipher(&self, xl: u32, xr: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (xl, xr);
        for i in 0..16 {
            xl ^= self.p[i];
            xr ^= self.f(xl);
            std::mem::swap(&mut xl, &mut xr);
        }
        std::mem::swap(&mut xl, &mut xr);
        xr ^= self.p[16];
        xl ^= self.p[17];
        (xl, xr)
    }

    fn decipher(&self, xl: u32, xr: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (xl, xr);
        for i in (2..=17).rev() {
            xl ^= self.p[i];
            xr ^= self.f(xl);
            std::mem::swap(&mut xl, &mut xr);
        }
        std::mem::swap(&mut xl, &mut xr);
        xr ^= self.p[1];
        xl ^= self.p[0];
        (xl, xr)
    }

    /// In-place LE-block decipher over `len & !7` bytes (GARbro Decipher).
    fn decipher_bytes(&self, data: &mut [u8]) {
        let n = data.len() / 8 * 8;
        for i in (0..n).step_by(8) {
            let xl = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let xr = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap());
            let (xl, xr) = self.decipher(xl, xr);
            data[i..i + 4].copy_from_slice(&xl.to_le_bytes());
            data[i + 4..i + 8].copy_from_slice(&xr.to_le_bytes());
        }
    }
}

// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TacEntry {
    hash: u64,
    is_packed: bool,
    unpacked_size: u32,
    offset: u64,
    size: u64,
    /// How many leading bytes are actually enciphered (GARbro EncryptedSize).
    encrypted_size: u64,
}

#[derive(Debug)]
struct TacArc {
    entries: Vec<TacEntry>,
}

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

/// GARbro-style image sniff on the (decrypted) first bytes of an entry.
/// GARbro consults its whole format catalog; we cover the common image
/// magics — a documented reduction.
fn sniff_is_image(head: &[u8]) -> bool {
    if head.len() < 4 {
        return false;
    }
    matches!(
        &head[..4],
        b"\x89PNG" | b"AMAP" | b"GIF8" | b"\xff\xd8\xff\xe0" | b"\xff\xd8\xff\xe1"
    ) || &head[..2] == b"BM"
}

fn parse_tac(data: &[u8]) -> Result<TacArc> {
    if data.len() < 0x24 {
        return Err(bad(0, "TArc header", "short file"));
    }
    if &data[..4] != b"TArc" {
        return Err(bad(0, "TArc", "other bytes"));
    }
    let version: u32 = match &data[4..8] {
        b"1.00" => 100,
        b"1.10" => 110,
        other => {
            return Err(bad(
                4,
                "version 1.00 or 1.10",
                &String::from_utf8_lossy(other),
            ))
        }
    };
    let count = le32(data, 0x14)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(0x14, "sane entry count", &count.to_string()));
    }
    let bucket_count = le32(data, 0x18)? as usize;
    if bucket_count > 100_000 {
        return Err(bad(0x18, "sane bucket count", &bucket_count.to_string()));
    }
    let index_size = le32(data, 0x1C)? as usize;
    let _arc_seed = le32(data, 0x20)?;
    let index_offset = if version >= 110 { 0x2C } else { 0x24 };
    let base_offset = index_offset as u64 + index_size as u64;
    if base_offset >= data.len() as u64 {
        return Err(bad(
            0x1C,
            "index within file bounds",
            &index_size.to_string(),
        ));
    }

    let mut packed = data
        .get(index_offset..index_offset + index_size)
        .ok_or_else(|| bad(index_offset as u64, "index blob", "truncated"))?
        .to_vec();
    Blowfish::new(INDEX_KEY).decipher_bytes(&mut packed);
    let index = inflate_all(&packed, index_offset as u64)?;

    let mut pos = 0usize;
    let mut buckets = Vec::with_capacity(bucket_count);
    for _ in 0..bucket_count {
        let hash = le16(&index, pos)? as u64;
        let cnt = le16(&index, pos + 2)? as usize;
        let idx = le32(&index, pos + 4)? as i64;
        pos += 8;
        let idx = if idx < 0 || idx as usize > count {
            return Err(bad(
                pos as u64,
                "bucket index within entries",
                &idx.to_string(),
            ));
        } else {
            idx as usize
        };
        if idx.saturating_add(cnt) > count {
            return Err(bad(
                pos as u64,
                "bucket range within entries",
                &format!("{idx}+{cnt}"),
            ));
        }
        buckets.push((hash, cnt, idx));
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let hash = le64(&index, pos)?;
        let packed_flag = le32(&index, pos + 8)?;
        let unpacked_size = le32(&index, pos + 12)?;
        let offset = le32(&index, pos + 16)? as u64;
        let size = le32(&index, pos + 20)? as u64;
        pos += 24;
        if packed_flag != 0 && packed_flag != 1 {
            return Err(bad(pos as u64, "packed flag 0/1", &packed_flag.to_string()));
        }
        let abs = base_offset + offset;
        let end = abs
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("tanuki", "entry size overflow"))?;
        if end > data.len() as u64 {
            return Err(bad(abs, "entry within file", "out of bounds"));
        }
        entries.push(TacEntry {
            hash: hash << 16,
            is_packed: packed_flag != 0,
            unpacked_size,
            offset: abs,
            size,
            encrypted_size: size,
        });
    }
    // Bucket pass: full hash + image partial-encrypt rule (GARbro semantics).
    for (bhash, cnt, idx) in buckets {
        for e in entries.iter_mut().take(idx + cnt).skip(idx) {
            e.hash |= bhash;
        }
    }
    for e in entries.iter_mut() {
        if e.is_packed {
            continue;
        }
        let key = format!("{:016X}_tlib_secure_", e.hash).into_bytes();
        let bf = Blowfish::new(&key);
        let head = {
            let n = e.size.min(8) as usize;
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&data[e.offset as usize..e.offset as usize + n]);
            bf.decipher_bytes(&mut buf);
            buf
        };
        let is_image = sniff_is_image(&head);
        // GARbro: image && !name.HasExtension(".af") -> partial. Names here
        // are bare hashes, so the ".af" guard is applied through the sniffed
        // magic instead: AMAP *is* the .af format, and GARbro's rule with a
        // known `*.af` name decrypts those fully.
        if is_image && &head[..4] != b"AMAP" {
            e.encrypted_size = e.size.min(10240);
        }
    }
    Ok(TacArc { entries })
}

fn inflate_all(data: &[u8], offset: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| bad(offset, "zlib index stream", &e.to_string()))?;
    Ok(out)
}

/// Entry name: 16 hex digits of the full hash (GARbro fallback naming).
fn entry_name(e: &TacEntry) -> String {
    format!("{:016X}", e.hash)
}

fn entry_bytes(data: &[u8], e: &TacEntry) -> Result<Vec<u8>> {
    let start = e.offset as usize;
    let end = start + e.size as usize;
    let stored = data
        .get(start..end)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    if e.is_packed {
        let mut out = Vec::new();
        use std::io::Read;
        flate2::read::ZlibDecoder::new(stored)
            .read_to_end(&mut out)
            .map_err(|err| bad(e.offset, "zlib entry stream", &err.to_string()))?;
        if e.unpacked_size != 0 && out.len() as u32 != e.unpacked_size {
            return Err(bad(
                e.offset,
                &format!("decompressed size {}", e.unpacked_size),
                &out.len().to_string(),
            ));
        }
        Ok(out)
    } else {
        let mut buf = stored.to_vec();
        let n = (e.encrypted_size.min(buf.len() as u64) & !7) as usize;
        let key = format!("{:016X}_tlib_secure_", e.hash).into_bytes();
        Blowfish::new(&key).decipher_bytes(&mut buf[..n]);
        Ok(buf)
    }
}

pub struct TanukiAdapter;

impl EngineAdapter for TanukiAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "tanuki"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("verbatim-only: GARbro CanWrite=false"),
            extract_text: Support::Unsupported,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.starts_with(b"TArc") && (&head[4..8] == b"1.00" || &head[4..8] == b"1.10") {
            return Some(Detection::certain(
                "tanuki",
                vec![format!(
                    "magic `TArc` + version `{}` at offset 0",
                    String::from_utf8_lossy(&head[4..8])
                )],
            ));
        } else if path.extension().and_then(|e| e.to_str()) == Some("tac") {
            return Some(Detection::heuristic(
                "tanuki",
                0.25,
                vec!["`.tac` extension".into()],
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
        let arc = parse_tac(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, e)?;
            let name = entry_name(e);
            write_entry(output_dir, &name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: arc.entries.iter().map(entry_name).collect(),
        })
    }

    fn extract_text_with(
        &self,
        _input: &Path,
        _ctx: &OpContext,
    ) -> Result<Vec<vnforge_core::TextEntry>> {
        // No public reference documents the Tanuki script formats; GARbro
        // itself has no text layer for TAC. Documented limitation.
        Err(VnforgeError::Unsupported {
            engine: "tanuki",
            op: "extract_text",
        })
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &vnforge_core::TranslationMap,
        output: &Path,
        _ctx: &OpContext,
    ) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        // GARbro: CanWrite = false; no public TAC writer exists.
        Err(VnforgeError::Unsupported {
            engine: "tanuki",
            op: "repack with translations (no public writer for TAC)",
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
        let rep = TanukiAdapter
            .unpack(&fixture("tanuki.tac"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 4);
        // plain blowfish entry (8-aligned)
        let e0 = std::fs::read(dir.path().join("11223344556600A1")).unwrap();
        assert_eq!(e0, b"01234567".repeat(15));
        // zlib-packed entry with Shift-JIS text
        let e1 = std::fs::read(dir.path().join("778899AABBCC00B2")).unwrap();
        let sjis = vnforge_core::TextEncoding::ShiftJis.encode("たぬきソフトのテストデータ。");
        assert_eq!(e1, sjis.repeat(20));
        // >10240-byte PNG: header decrypted, tail was stored plain
        let e2 = std::fs::read(dir.path().join("01020304050600C3")).unwrap();
        assert_eq!(&e2[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(e2.len(), 8 + 256 * 45);
        assert_eq!(&e2[8..16], &[0, 1, 2, 3, 4, 5, 6, 7]);
        // AMAP image: fully encrypted (33 bytes -> 32 deciphered + tail)
        let e3 = std::fs::read(dir.path().join("FEDCBA98765400D4")).unwrap();
        assert_eq!(&e3[..4], b"AMAP");
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("tanuki.tac")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_tac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
        // wrong version string
        let mut bad_ver = data.clone();
        bad_ver[4..8].copy_from_slice(b"9.99");
        assert!(matches!(
            parse_tac(&bad_ver),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("tanuki.tac")).unwrap();
        assert_eq!(det.engine, "tanuki");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn unsupported_ops_are_typed() {
        let err = TanukiAdapter
            .extract_text(&fixture("tanuki.tac"))
            .unwrap_err();
        assert!(matches!(
            err,
            VnforgeError::Unsupported {
                engine: "tanuki",
                ..
            }
        ));
        let mut map = vnforge_core::TranslationMap::new();
        map.insert("x".to_string(), "y".to_string());
        let err = TanukiAdapter
            .repack(
                &fixture("tanuki.tac"),
                &map,
                std::path::Path::new("/tmp/x.tac"),
            )
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.tac");
        TanukiAdapter
            .repack(
                &fixture("tanuki.tac"),
                &vnforge_core::TranslationMap::new(),
                &out,
            )
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("tanuki.tac")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }
}
