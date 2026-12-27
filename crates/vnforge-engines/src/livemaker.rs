//! LiveMaker `.dat` (vff) archive adapter (GARbro
//! `ArcFormats/LiveMaker/ArcVF.cs`, `VffOpener`).
//!
//! Layout:
//! ```text
//! 0x00  'vff' (u32) + 2 unknown
//! 0x06  count: i32
//! 0x0A  per entry:
//!         name_len: u32 + name bytes (cp932, stored XOR keystream)
//!       then (count+1) i64 offsets, each XOR a fresh keystream u32
//!       (base 0), then count flag bytes:
//!         0/3 = zlib-packed, 2/3 = chunk-shuffled, 1 = raw
//! ```
//! The keystream is `TpRandom` (GARbro): `current += current<<2;
//! current += seed; return current` with seed `0x75D6EE39`. Names decode
//! by XOR with successive keystream bytes; offsets are relative to the
//! end of the header region (start of data). Payload flag `1` means raw
//! bytes; `0`/`3` means zlib; `2` means the 8-byte-header chunk
//! reshuffle (GARbro `ReshuffleStream` + `TpScramble`) — this adapter
//! implements raw and zlib (flate2 already in-tree) and reports a typed
//! Unsupported for the shuffle variant (documented, not guessed).

use std::path::Path;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEncoding, TextEntry, TranslationMap,
    UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b.get(off..off + 4).ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b.get(off..off + 8).ok_or_else(|| bad(off as u64, "i64", "EOF"))?;
    Ok(i64::from_le_bytes(s.try_into().unwrap()) as u64)
}

/// GARbro `TpRandom`: `current = current + (current << 2) + seed`.
struct TpRandom {
    seed: u32,
    current: u32,
}

impl TpRandom {
    fn new(seed: u32) -> Self {
        Self { seed, current: 0 }
    }

    fn next_u32(&mut self) -> u32 {
        self.current = self
            .current
            .wrapping_add(self.current << 2)
            .wrapping_add(self.seed);
        self.current
    }
}

const VFF: u32 = 0x66_6676; // 'vff' LE
const SEED: u32 = 0x75D6_EE39;

#[derive(Debug)]
struct VfEntry {
    name: String,
    offset: u32,
    size: u32,
    /// 0/3 = zlib, 1 = raw, 2 = shuffled.
    flag: u8,
}

#[derive(Debug)]
struct VfArc {
    entries: Vec<VfEntry>,
}

fn parse_vff(data: &[u8]) -> Result<VfArc> {
    if data.len() < 0xA {
        return Err(bad(0, "vff header", "short file"));
    }
    let sig = le32(data, 0)?;
    if sig != VFF {
        return Err(bad(0, "vff magic", "other bytes"));
    }
    let count = le32(data, 6)? as i64;
    if count <= 0 || count > 0x100000 {
        return Err(bad(6, "sane entry count", &count.to_string()));
    }
    let mut pos = 0xAusize;
    let mut names: Vec<String> = Vec::with_capacity(count as usize);
    let mut rnd = TpRandom::new(SEED);
    for _ in 0..count {
        let name_len = le32(data, pos)? as usize;
        pos += 4;
        if name_len == 0 || name_len > 0x100 {
            return Err(bad(pos as u64, "sane name length", &name_len.to_string()));
        }
        let enc = data
            .get(pos..pos + name_len)
            .ok_or_else(|| bad(pos as u64, "name bytes", "EOF"))?;
        let plain: Vec<u8> = enc
            .iter()
            .map(|&b| b ^ (rnd.next_u32() as u8))
            .collect();
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&plain);
        pos += name_len;
        names.push(name.into_owned());
    }
    // Offsets: (count+1) i64, each XOR one keystream u32 — the keystream
    // is RESET after the names (GARbro `rnd.Reset()` before the loop).
    rnd = TpRandom::new(SEED);
    let mut offsets: Vec<u64> = Vec::with_capacity(count as usize + 1);
    for _ in 0..count as usize + 1 {
        let raw = le64(data, pos)?;
        pos += 8;
        let v = (raw as u32) ^ rnd.next_u32();
        offsets.push(u64::from(v));
    }
    // Flags.
    let mut entries = Vec::with_capacity(count as usize);
    for (i, name) in names.iter().enumerate().take(count as usize) {
        let flag = *data
            .get(pos + i)
            .ok_or_else(|| bad((pos + i) as u64, "flag byte", "EOF"))?;
        let start = offsets[i];
        let end = offsets.get(i + 1).copied().unwrap_or(start);
        if end < start || end > data.len() as u64 {
            return Err(bad(pos as u64, "entry within file", "out of bounds"));
        }
        entries.push(VfEntry {
            name: name.clone(),
            offset: start as u32,
            size: (end - start) as u32,
            flag,
        });
    }
    if entries.is_empty() {
        return Err(bad(6, "at least one entry", "empty"));
    }
    Ok(VfArc { entries })
}

fn entry_bytes(data: &[u8], e: &VfEntry) -> Result<Vec<u8>> {
    let raw = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))?;
    match e.flag {
        1 => Ok(raw.to_vec()),
        0 | 3 => {
            use std::io::Read;
            let mut out = Vec::new();
            let mut z = flate2::read::ZlibDecoder::new(raw);
            z.read_to_end(&mut out)
                .map_err(|_| VnforgeError::engine("livemaker", "zlib payload failed to decompress"))?;
            Ok(out)
        }
        2 => Err(VnforgeError::Unsupported {
            engine: "livemaker",
            op: "chunk-shuffled (flag 2) payloads — GARbro ReshuffleStream variant, documented gap",
        }),
        f => Err(VnforgeError::engine(
            "livemaker",
            format!("unknown payload flag {}", f),
        )),
    }
}

fn text_entries(data: &[u8], arc: &VfArc) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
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

pub struct LiveMakerAdapter;

impl EngineAdapter for LiveMakerAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "livemaker"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == &VFF.to_le_bytes() {
            return Some(Detection::certain(
                "livemaker",
                vec!["magic `vff` at offset 0".to_string()],
            ));
        }
        None
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_vff(&data)?;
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

    fn extract_text(&self, input: &Path) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_vff(&data)?;
        text_entries(&data, &arc)
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let arc = parse_vff(&data)?;
        // Rebuild: names XOR keystream, offsets XOR keystream, flags
        // preserved (zlib payloads re-deflated; translated text raw+1).
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(arc.entries.len());
        let mut flags: Vec<u8> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let plain = entry_bytes(&data, e)?;
            let mut bytes = plain.clone();
            let mut flag = e.flag;
            if e.name.ends_with(".txt") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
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
                        bytes = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                        flag = 1; // raw payload: valid for the engine
                    }
                }
            }
            if flag == 1 {
                // raw
            } else if flag == 0 || flag == 3 {
                use std::io::Write;
                let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(&bytes)
                    .map_err(|_| VnforgeError::engine("livemaker", "zlib re-encode failed"))?;
                bytes = enc
                    .finish()
                    .map_err(|_| VnforgeError::engine("livemaker", "zlib re-encode failed"))?;
            } else {
                return Err(VnforgeError::Unsupported {
                    engine: "livemaker",
                    op: "repack of shuffled (flag 2) payloads",
                });
            }
            blobs.push(bytes);
            flags.push(flag);
        }
        // Emit header: names + offsets + flags, exactly as parsed.
        let mut out = Vec::new();
        out.extend_from_slice(&VFF.to_le_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        let mut rnd = TpRandom::new(SEED);
        for e in &arc.entries {
            let nb = encoding_rs::SHIFT_JIS.encode(&e.name).0;
            out.extend_from_slice(&(nb.len() as u32).to_le_bytes());
            let enc: Vec<u8> = nb.iter().map(|&b| b ^ (rnd.next_u32() as u8)).collect();
            out.extend_from_slice(&enc);
        }
        // data region begins right after flags.
        let data_start = out.len() + 8 * (arc.entries.len() + 1) + arc.entries.len();
        let mut offs: Vec<u32> = Vec::with_capacity(arc.entries.len() + 1);
        let mut rel = 0u32;
        for blob in &blobs {
            offs.push(rel);
            rel += blob.len() as u32;
        }
        offs.push(rel);
        for o in &offs {
            let v = (data_start as u32 + o) ^ rnd.next_u32();
            out.extend_from_slice(&(v as i64).to_le_bytes());
        }
        out.extend_from_slice(&flags);
        debug_assert_eq!(out.len(), data_start);
        for blob in &blobs {
            out.extend_from_slice(blob);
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
        let rep = LiveMakerAdapter
            .unpack(&fixture("livemaker.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let png = std::fs::read(dir.path().join("bg01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-vff");
        let txt = std::fs::read(dir.path().join("ev01.txt")).unwrap();
        assert_eq!(txt, TextEncoding::ShiftJis.encode("「ライブメーカー」テスト。"));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        LiveMakerAdapter
            .repack(&fixture("livemaker.dat"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("livemaker.dat")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("livemaker.dat")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_vff(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn tp_random_matches_garbro() {
        // First values of TpRandom(0x75D6EE39): 0x75D6EE39,
        // then current += current<<2 + seed each step.
        let mut r = TpRandom::new(SEED);
        let a = r.next_u32();
        assert_eq!(a, SEED);
        let b = r.next_u32();
        let expect = SEED.wrapping_add(SEED << 2).wrapping_add(SEED);
        assert_eq!(b, expect);
    }
}
