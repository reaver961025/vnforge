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
//! bytes; `0`/`3` means zlib; `2`/`3` means the 8-byte-header chunk
//! reshuffle (GARbro `ReshuffleStream`/`TpScramble` — identical to
//! pylivemaker's `LMScramble`), ported in `livemaker_scramble` and
//! differentially verified against pylivemaker. All three payload kinds
//! decode; on repack, unmodified entries keep their stored bytes verbatim
//! (flags preserved) and only translated `.txt` entries are re-stored raw
//! (flag 1 — a payload kind the engine always accepts).

use std::path::Path;

use crate::livemaker_scramble::unscramble;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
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

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "i64", "EOF"))?;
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
        let plain: Vec<u8> = enc.iter().map(|&b| b ^ (rnd.next_u32() as u8)).collect();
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
        0 => inflate_entry(raw),
        // GARbro order: `IsScrambled` is applied first, `IsPacked` second —
        // flag 2 = shuffle only, flag 3 = shuffle THEN zlib.
        2 => unscramble(raw).map_err(|reason| {
            VnforgeError::engine("livemaker", format!("scrambled payload: {reason}"))
        }),
        3 => {
            let plain = unscramble(raw).map_err(|reason| {
                VnforgeError::engine("livemaker", format!("scrambled payload: {reason}"))
            })?;
            inflate_entry(&plain)
        }
        f => Err(VnforgeError::engine(
            "livemaker",
            format!("unknown payload flag {}", f),
        )),
    }
}

fn inflate_entry(raw: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(raw)
        .read_to_end(&mut out)
        .map_err(|_| VnforgeError::engine("livemaker", "zlib payload failed to decompress"))?;
    Ok(out)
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

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial("plain .txt only"),
            required_keys: Vec::new(),
        }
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

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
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

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_vff(&data)?;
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
        let arc = parse_vff(&data)?;
        // Rebuild: names XOR keystream, offsets XOR keystream. Unmodified
        // entries keep their ORIGINAL stored blob + flag verbatim (raw,
        // zlib, or chunk-shuffled — all equally valid for the engine);
        // only translated `.txt` entries are re-stored raw (flag 1).
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(arc.entries.len());
        let mut flags: Vec<u8> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let stored = data
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))?
                .to_vec();
            let mut blob = stored;
            let mut flag = e.flag;
            if e.name.ends_with(".txt") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let plain = entry_bytes(&data, e)?;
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
                        blob = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                        flag = 1; // raw payload: valid for the engine
                    }
                }
            }
            blobs.push(blob);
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
        // The offsets keystream is RESET after the names (parse does the
        // same; GARbro `rnd.Reset()`), otherwise the directory re-encrypts
        // with a continuation keystream and the archive won't re-parse.
        rnd = TpRandom::new(SEED);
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
        assert_eq!(rep.files, 4);
        let png = std::fs::read(dir.path().join("bg01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-vff");
        let txt = std::fs::read(dir.path().join("ev01.txt")).unwrap();
        assert_eq!(
            txt,
            TextEncoding::ShiftJis.encode("「ライブメーカー」テスト。")
        );
        // flag 2: chunk-shuffled .txt decodes through the LMScramble port
        let scram = std::fs::read(dir.path().join("scram.txt")).unwrap();
        assert_eq!(
            scram,
            TextEncoding::ShiftJis.encode("スクランブルされたテキスト。\n")
        );
        // flag 3: shuffled + zlib
        let mixed = std::fs::read(dir.path().join("mixed.bin")).unwrap();
        assert_eq!(mixed.len(), 300);
        assert_eq!(mixed[0], 3);
        assert_eq!(mixed[42], (42usize * 7 + 3) as u8);
    }

    #[test]
    fn repack_translated_keeps_unmodified_stored_blobs() {
        let dir = tempfile::tempdir().unwrap();
        // Translate a line in the scrambled .txt entry (flag 2): the entry
        // is re-stored raw; the OTHER entries keep their stored bytes
        // verbatim (same flag, same bytes), including the flag-2/3 ones.
        let mut map = TranslationMap::new();
        map.insert("scram.txt:1".into(), "テキストを翻訳しました。".into());
        let out = dir.path().join("out.dat");
        LiveMakerAdapter
            .repack(&fixture("livemaker.dat"), &map, &out)
            .unwrap();
        let data = std::fs::read(&out).unwrap();
        // reparsing the rebuilt archive must give the new text
        let arc = parse_vff(&data).unwrap();
        let e = arc.entries.iter().find(|e| e.name == "scram.txt").unwrap();
        assert_eq!(e.flag, 1);
        // lines()/join("\n") drops the original trailing newline (the
        // established codebase behaviour, same as majiro et al.).
        assert_eq!(
            entry_bytes(&data, e).unwrap(),
            TextEncoding::ShiftJis.encode("テキストを翻訳しました。")
        );
        let mixed = arc.entries.iter().find(|e| e.name == "mixed.bin").unwrap();
        assert_eq!(mixed.flag, 3);
        assert_eq!(
            entry_bytes(&data, mixed).unwrap()[7],
            (7usize * 7 + 3) as u8
        );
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
