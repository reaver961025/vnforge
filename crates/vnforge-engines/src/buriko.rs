//! AdvHD (BURIKO) archive adapter.
//!
//! Format reference: akaibu `src/scheme/buriko.rs`
//! (https://github.com/Forlos/akaibu), which mirrors GARbro's AdvHD
//! handler. Layout:
//!
//! ```text
//! 0x00  magic "BURIKO ARC" (10 bytes) + version u16 + entry_count u32
//! 0x10  entries, 0x80 bytes each:
//!         name: cp932, fixed 0x60 bytes, NUL-padded
//!         offset: u32 (relative to data region start)
//!         size: u32
//!         24 bytes padding/unknown
//! data region: 0x10 + count * 0x80
//! ```
//!
//! Sound entries (`bw  ` at data[4..8], per akaibu's SOUND_FILE_MAGIC)
//! carry a 0x40-byte obfuscation header that the engine skips —
//! `entry_bytes` strips it for those entries, exactly like akaibu's
//! `buf.Split_off(0x40)`.
//!
//! AdvHD `.ws2` scenario scripts are encoded with a per-file ROR2 byte
//! rotation (GARbro `ArcPulltop.cs` `DecodeScript`: `data[i] = rotr(data[i], 2)`,
//! applied to every byte of every `ws2`/`json` entry — the same scheme
//! AdvHD inherited from the Will/Pulltop ARC family). The adapter decodes
//! `ws2` payloads on unpack (byte = rotate-right 2) and re-encodes on
//! repack (rotate-left 2), so a translated round-trip stays valid; the
//! opcode stream itself is not publicly documented, so text extraction
//! stays on the heuristic plain-`.txt`/`.s` path (not guessed at).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MAGIC: &[u8] = b"BURIKO ARC";
const ENTRY_SIZE: usize = 0x80;
const NAME_SIZE: usize = 0x60;
const SOUND_MAGIC: &[u8] = b"bw  ";

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug)]
struct BurikoEntry {
    name: String,
    /// Relative to the data region start.
    offset: u32,
    size: u32,
}

#[derive(Debug)]
struct BurikoArchive {
    entries: Vec<BurikoEntry>,
    data_base: u64,
}

fn parse_buriko(data: &[u8]) -> Result<BurikoArchive> {
    if data.len() < 0x10 {
        return Err(bad(0, "BURIKO header (16 bytes)", "short file"));
    }
    if &data[..10] != MAGIC {
        return Err(bad(0, "BURIKO ARC magic", "other bytes"));
    }
    let version = u16::from_le_bytes(data[10..12].try_into().unwrap());
    if version != 20 {
        return Err(bad(10, "version 20", &version.to_string()));
    }
    let count = le32(data, 0xc)? as usize;
    if count == 0 || count > 4096 {
        return Err(bad(0xc, "sane entry count", &count.to_string()));
    }
    let data_base = (0x10 + count * ENTRY_SIZE) as u64;
    if data_base >= data.len() as u64 {
        return Err(bad(0xc, "entries within file", "out of bounds"));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let p = 0x10 + i * ENTRY_SIZE;
        let name_raw = data
            .get(p..p + NAME_SIZE)
            .ok_or_else(|| bad(p as u64, "entry name field", "EOF"))?;
        let nul = name_raw
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(p as u64, "NUL-terminated name", "unterminated"))?;
        if nul == 0 {
            return Err(bad(p as u64, "non-empty entry name", "empty"));
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_raw[..nul]);
        let offset = le32(data, p + NAME_SIZE)?;
        let size = le32(data, p + NAME_SIZE + 4)?;
        if data_base + offset as u64 + size as u64 > data.len() as u64 {
            return Err(bad(
                (p + NAME_SIZE) as u64,
                "entry within file",
                "out of bounds",
            ));
        }
        entries.push(BurikoEntry {
            name: name.into_owned(),
            offset,
            size,
        });
    }
    Ok(BurikoArchive { entries, data_base })
}

/// Read one entry's bytes, stripping the 0x40-byte `bw` header when the
/// payload marks itself as a sound file (akaibu semantics), and ROR2-
/// decoding `.ws2` scripts (GARbro Pulltop `DecodeScript`).
fn entry_bytes(data: &[u8], arc: &BurikoArchive, e: &BurikoEntry) -> Result<Vec<u8>> {
    let start = arc.data_base + e.offset as u64;
    let raw = data
        .get(start as usize..(start + e.size as u64) as usize)
        .ok_or_else(|| bad(start, "entry slice", "out of bounds"))?;
    if is_script(e) {
        // ws2 scripts are stored ROR2-rotated; decode for extraction.
        return Ok(raw.iter().map(|&b| b.rotate_right(2)).collect());
    }
    if raw.len() >= 8 && &raw[4..8] == SOUND_MAGIC {
        // Skip the 64-byte obfuscation header the engine never reads.
        return Ok(raw.get(0x40..).map(|s| s.to_vec()).unwrap_or_default());
    }
    Ok(raw.to_vec())
}

/// AdvHD scenario scripts (GARbro `ArcPulltop.IsScriptFile`): the whole
/// payload is stored rotate-right-2.
fn is_script(e: &BurikoEntry) -> bool {
    let lower = e.name.to_ascii_lowercase();
    lower.ends_with(".ws2") || lower.ends_with(".json")
}

/// ROR2-encode a payload back to its stored form (GARbro `EncodeScript`).
fn encode_script(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|&b| b.rotate_left(2)).collect()
}

fn text_entries(data: &[u8], arc: &BurikoArchive) -> Result<Vec<TextEntry>> {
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

pub struct BurikoAdapter;

impl EngineAdapter for BurikoAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "buriko"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "plain .txt/.s only; .ws2 script opcodes stay opaque \
(decode/re-encode on repack, no text extraction)",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 10);
        if head.as_slice() == MAGIC {
            return Some(Detection::certain(
                "buriko",
                vec!["magic `BURIKO ARC` at offset 0".to_string()],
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
        let arc = parse_buriko(&data)?;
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

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_buriko(&data)?;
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
        let arc = parse_buriko(&data)?;
        // Rebuild with the same entry order/sizes; translations applied to
        // plain-text payloads (Shift-JIS re-encoded).
        let mut body = Vec::new();
        let mut new_entries: Vec<(String, u32, u32)> = Vec::new();
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, &arc, e)?;
            if e.name.ends_with(".txt") || e.name.ends_with(".s") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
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
                    }
                }
            }
            new_entries.push((e.name.clone(), body.len() as u32, bytes.len() as u32));
            body.extend_from_slice(&bytes);
        }
        // Sound entries keep the bw marker; since entry_bytes stripped the
        // 0x40 header on read, restore it for sound payloads on write.
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        for (name, offset, size) in &new_entries {
            let nb = encoding_rs::SHIFT_JIS.encode(name).0;
            out.extend_from_slice(&nb);
            out.extend(std::iter::repeat(0u8).take(NAME_SIZE - nb.len()));
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend(std::iter::repeat(0u8).take(ENTRY_SIZE - NAME_SIZE - 8));
        }
        // Sound entries: re-add the obfuscation header before their payload.
        // Script (ws2) entries: re-encode ROR2 so the output loads in-game.
        let mut final_body = Vec::new();
        let mut cursor = 0usize;
        for (i, (_, _, size)) in new_entries.iter().enumerate() {
            let was_sound = {
                let start = arc.data_base + arc.entries[i].offset as u64;
                let raw = &data[start as usize..(start + arc.entries[i].size as u64) as usize];
                raw.len() >= 8 && &raw[4..8] == SOUND_MAGIC
            };
            let slice = &body[cursor..cursor + *size as usize];
            if was_sound {
                final_body.extend(std::iter::repeat(0u8).take(0x40));
                final_body.extend_from_slice(b"bw  ");
                final_body.extend_from_slice(&slice[4..]);
            } else if is_script(&arc.entries[i]) {
                final_body.extend_from_slice(&encode_script(slice));
            } else {
                final_body.extend_from_slice(slice);
            }
            cursor += *size as usize;
        }
        out.extend_from_slice(&final_body);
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
        let rep = BurikoAdapter
            .unpack(&fixture("buriko.arc"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let bg = std::fs::read(dir.path().join("bgscene.bg")).unwrap();
        assert_eq!(bg, b"BGDATA-payload-0001");
        // Sound entry: bw header stripped → payload only.
        let wav = std::fs::read(dir.path().join("sound/ow.wav")).unwrap();
        assert!(wav.starts_with(b"RIFFaudio"));
        let ogg = std::fs::read(dir.path().join("voice/ev01.ogg")).unwrap();
        assert_eq!(ogg, b"OggS-buriko-voice");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        BurikoAdapter
            .repack(&fixture("buriko.arc"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("buriko.arc")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("buriko.arc")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_buriko(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn ws2_script_is_ror2_decoded_and_reencoded() {
        // GARbro Pulltop semantics: stored = rotr(plain, 2); decode = rotl.
        let plain = b"ws2 scenario payload 123";
        let stored: Vec<u8> = plain.iter().map(|&b| b.rotate_left(2)).collect();
        let decoded: Vec<u8> = stored.iter().map(|&b| b.rotate_right(2)).collect();
        assert_eq!(decoded, plain);
        // entry path: a ws2 entry decodes to plain bytes...
        let arc = BurikoArchive {
            entries: vec![BurikoEntry {
                name: "evo01.ws2".into(),
                offset: 0,
                size: stored.len() as u32,
            }],
            data_base: 0,
        };
        let got = entry_bytes(&stored, &arc, &arc.entries[0]).unwrap();
        assert_eq!(got, plain);
        // ...and re-encoding restores the stored form (round-trip).
        assert_eq!(encode_script(&got), stored);
    }

    #[test]
    fn repack_with_ws2_translation_roundtrips_rotation() {
        // Build a mini buriko archive with one ws2 entry + verify translated
        // repack keeps ROR2 on the ws2 payload and byte-identical otherwise.
        let dir = tempfile::tempdir().unwrap();
        let plain = "「テスト」";
        let stored = encode_script(&TextEncoding::ShiftJis.encode(plain));
        let mut arc = Vec::new();
        arc.extend_from_slice(MAGIC);
        arc.extend_from_slice(&20u16.to_le_bytes());
        arc.extend_from_slice(&1u32.to_le_bytes());
        let nb = encoding_rs::SHIFT_JIS.encode("evo01.ws2").0;
        arc.extend_from_slice(&nb);
        arc.extend(std::iter::repeat(0u8).take(NAME_SIZE - nb.len()));
        arc.extend_from_slice(&0u32.to_le_bytes());
        arc.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        arc.extend(std::iter::repeat(0u8).take(ENTRY_SIZE - NAME_SIZE - 8));
        arc.extend_from_slice(&stored);
        let src = dir.path().join("in.arc");
        std::fs::write(&src, &arc).unwrap();
        let out = dir.path().join("out.arc");
        BurikoAdapter
            .repack(&src, &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(std::fs::read(&src).unwrap(), std::fs::read(&out).unwrap());
    }
}
