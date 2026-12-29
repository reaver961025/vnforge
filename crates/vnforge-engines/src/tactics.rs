//! Tactics ADV/Script engine adapter (`VisualCode` scripts).
//!
//! Port of crskycode/Tactics_Script_Tool (MIT): `Script.cs`. Layout:
//!
//! ```text
//! a stream of LE i32 virtual-code words. Opcodes 0x00..0x92 (< 512) each
//! consume a fixed operand pattern (i32s, f32s, string references = i32
//! addresses into the pool, or `ReadValue` pairs). The first word >= 512
//! ends the code region: 0xFFED is consumed as a separator, anything else
//! is rewound and doubles as the first string. The rest of the file is the
//! NUL-terminated CP932 string pool.
//! opcode 0x69 = one dialogue: four string references (display speaker
//! name · internal name · voice file · message text).
//! ```
//! The reference refuses files *named* `scene.bin` (scene-manager virtual
//! code) — so do we, typed. Rebuild mirrors the reference's `ImportText`:
//! the code region is copied verbatim, a 0xFFED separator is written, the
//! string pool is re-emitted deduplicated (string + NUL + zero padding to
//! the next 4-byte boundary), and every reference slot in the code region
//! is patched with its new address. Empty translation map ⇒ byte-identical
//! copy. Ids are the reference-slot offsets in 8 hex digits (the tool's
//! own export format).

use std::collections::HashMap;
use std::path::Path;

use vnforge_core::{
    Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const TEXT_OPCODE: i32 = 0x69;
const POOL_SEPARATOR: i32 = 0xFFED;

fn le32(b: &[u8], off: usize) -> Result<i32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "i32 word", "EOF"))?;
    Ok(i32::from_le_bytes(s.try_into().unwrap()))
}

/// Operand pattern per opcode (Script.cs' giant switch):
/// `i` i32 · `f` f32 · `s` string ref · `v` ReadValue (i32 + i32) ·
/// `w` switch table (i32 offset · i32 count · ReadValue · count × i32).
/// Opcodes absent from the table are invalid (typed error, like the
/// reference's "unknown opcode" exception).
fn operand_pattern(op: i32) -> Option<&'static str> {
    Some(match op {
        0x00 => "",
        0x01..=0x04 => "i",
        0x05 => "",
        0x06 => "sis",
        0x07 => "s",
        0x08 => "",
        0x09 | 0x0A => "wiv",
        0x0B => "s",
        0x0C | 0x0D => "",
        0x0E | 0x0F => "v",
        0x10..=0x22 => "",
        0x23 => "wiv",
        0x24 => "isii",
        0x25 => "i",
        0x26 => "",
        0x27 => "is",
        0x28 => "iii",
        0x29 => "s",
        0x2A => "",
        0x2B => "si",
        0x2C => "",
        0x2D => "s",
        0x2E => "iiiiiii",
        0x2F => "i",
        0x30 => "",
        0x31 | 0x32 => "ii",
        0x33 => "is",
        0x34 => "iiii",
        0x35 => "i",
        0x36 | 0x37 => "ii",
        0x38 => "",
        0x39..=0x3B => "ff",
        0x3C | 0x3D => "",
        0x3E..=0x40 => "i",
        0x41 | 0x42 => "",
        0x43 => "i",
        0x44 => "s",
        0x45 => "",
        0x46 => "s",
        0x47 => "",
        0x48 => "s",
        0x49 => "",
        0x4A => "i",
        0x4B | 0x4C => "",
        0x4D => "i",
        0x4E | 0x4F => "",
        0x50 | 0x51 => "si",
        0x52 | 0x53 => "",
        0x54 => "s",
        0x55 => "",
        0x56 | 0x57 => "s",
        0x58 => "isfffi",
        0x59 => "i",
        0x5A => "ifff",
        0x5B => "s",
        0x5C => "iii",
        0x5D => "is",
        0x5E => "isff",
        0x5F => "iss",
        0x60..=0x62 => "iss",
        0x63 => "s",
        0x64 | 0x65 => "si",
        0x66..=0x68 => "ii",
        0x69 => "ssss",
        0x6A => "",
        0x6B => "s",
        0x6C => "i",
        0x6D => "",
        0x6E | 0x6F => "ii",
        0x70 => "isi",
        0x71 => "i",
        0x72 => "ii",
        0x73 | 0x74 => "i",
        0x75 => "ss",
        0x76 => "",
        0x77..=0x79 => "ii",
        0x7A..=0x7C => "ifff",
        0x7D => "iffff",
        0x7E | 0x7F => "ii",
        0x80 => "",
        0x81 => "i",
        0x82 => "f",
        0x83 => "s",
        0x84 => "",
        0x85 => "is",
        0x86 => "i",
        0x87 => "s",
        // 0x88 per Script.cs: 3 f32, 2 i32, 4 f32, then the 0x38C..0x39C
        // loop reads 4 more i32s (a quirk of the reference, kept verbatim).
        0x88 => "fffiiffffiiii",
        0x89 => "",
        0x8A => "ii",
        0x8B | 0x8C => "s",
        0x8D => "ii",
        0x8E => "i",
        0x8F => "",
        0x90 => "ii",
        0x91 => "i",
        0x92 => "",
        _ => return None,
    })
}

#[derive(Debug)]
struct VcScript {
    /// Byte extent of the virtual-code region (where the first >= 512
    /// word appeared; 0xFFED itself excluded, like the reference rewind).
    code_size: usize,
    /// (reference-slot file offset, pool address) in code order.
    refs: Vec<(usize, usize)>,
    /// 0x69 messages: the four reference slots (display, name, voice, text).
    messages: Vec<[usize; 4]>,
}

fn parse_tactics(data: &[u8]) -> Result<VcScript> {
    if data.len() < 4 {
        return Err(bad(0, "VisualCode script", "short file"));
    }
    let mut refs = Vec::new();
    let mut messages = Vec::new();
    let mut pos = 0usize;
    let mut code_size = data.len();
    while pos + 4 <= data.len() {
        let op = le32(data, pos)?;
        if op >= 512 {
            if op != POOL_SEPARATOR {
                // Rewind: this word is the first pool string.
                code_size = pos;
            } else {
                code_size = pos + 4;
            }
            break;
        }
        let at = pos;
        pos += 4;
        let pattern = operand_pattern(op).ok_or_else(|| {
            bad(
                at as u64,
                format!("known opcode {op:#04x}"),
                "unknown opcode",
            )
        })?;
        let mut msg_slots: Vec<usize> = Vec::new();
        for c in pattern.chars() {
            match c {
                'i' | 'f' => pos += 4,
                's' => {
                    let slot = pos;
                    let addr = le32(data, pos)? as usize;
                    if addr >= data.len() {
                        return Err(bad(
                            slot as u64,
                            "string address within the pool",
                            format!("{addr:#x}"),
                        ));
                    }
                    pos += 4;
                    refs.push((slot, addr));
                    msg_slots.push(slot);
                }
                'v' => {
                    // ReadValue: source (0..=3) + operand
                    let source = le32(data, pos)?;
                    pos += 4;
                    if !(0..=3).contains(&source) {
                        return Err(bad(
                            (pos - 4) as u64,
                            "value source 0..=3",
                            source.to_string(),
                        ));
                    }
                    pos += 4;
                }
                'w' => {
                    let slot_table_off = pos;
                    let _table_off = le32(data, slot_table_off)?;
                    pos += 4;
                    let table_size = le32(data, pos)?;
                    pos += 4;
                    if !(0..=1_000_000).contains(&table_size) {
                        return Err(bad(
                            (pos - 4) as u64,
                            "sane switch table size",
                            table_size.to_string(),
                        ));
                    }
                    // ReadValue index
                    let source = le32(data, pos)?;
                    pos += 4;
                    if !(0..=3).contains(&source) {
                        return Err(bad(
                            (pos - 4) as u64,
                            "value source 0..=3",
                            source.to_string(),
                        ));
                    }
                    pos += 4;
                    pos += table_size as usize * 4;
                }
                _ => return Err(VnforgeError::engine("tactics", "bad operand pattern")),
            }
        }
        if op == TEXT_OPCODE {
            if msg_slots.len() != 4 {
                return Err(bad(
                    at as u64,
                    "four string refs in a text opcode",
                    "wrong count",
                ));
            }
            messages.push([msg_slots[0], msg_slots[1], msg_slots[2], msg_slots[3]]);
        }
        if pos > data.len() {
            return Err(bad(at as u64, "operands within file", "overrun"));
        }
        if code_size != data.len() {
            break;
        }
    }
    if code_size == data.len() && data.len() % 4 != 0 {
        // No pool marker and trailing bytes: the walk stopped at a partial
        // word — tolerate only a final 0xFFED-less file whose pool exists.
        return Err(bad(
            data.len() as u64,
            "dword-aligned code region",
            "odd tail",
        ));
    }
    if code_size < 4 {
        // An empty virtual-code region is not a script (this floor keeps
        // arbitrary text files out of the probe).
        return Err(bad(
            0,
            "at least one virtual-code opcode",
            "empty code region",
        ));
    }
    Ok(VcScript {
        code_size,
        refs,
        messages,
    })
}

/// CP932 NUL-terminated string at a pool address.
fn read_pool_string(data: &[u8], addr: usize) -> Result<String> {
    if addr >= data.len() {
        return Err(bad(addr as u64, "string inside the pool", "out of range"));
    }
    let mut end = addr;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }
    Ok(TextEncoding::ShiftJis.decode(&data[addr..end]))
}

// ---------------------------------------------------------------------------

pub struct TacticsAdapter;

impl EngineAdapter for TacticsAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "tactics"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // The reference refuses the scene manager's virtual code by name.
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("scene.bin"))
            .unwrap_or(false)
        {
            return None;
        }
        if let Ok(data) = std::fs::read(path) {
            if parse_tactics(&data).is_ok() {
                return Some(Detection::heuristic(
                    "tactics",
                    0.45,
                    vec!["i32 virtual-code walk with a trailing string pool".into()],
                ));
            }
        }
        match path.extension().and_then(|e| e.to_str())? {
            "bin" => Some(Detection::heuristic(
                "tactics",
                0.15,
                vec!["`.bin` script naming (validated on parse)".into()],
            )),
            _ => None,
        }
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        // A VisualCode script is a single file; the reference's own flow is
        // extract-text/import-text, so unpack re-emits the script verbatim.
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if input
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("scene.bin"))
            .unwrap_or(false)
        {
            return Err(VnforgeError::Unsupported {
                engine: "tactics",
                op: "unpack",
            });
        }
        parse_tactics(&data)?;
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("script.bin");
        vnforge_core::write_entry(output_dir, name, &data)?;
        Ok(vnforge_core::UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 1,
            total_bytes: data.len() as u64,
            entry_names: vec![name.to_string()],
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let vc = parse_tactics(&data)?;
        let mut out = Vec::new();
        for m in &vc.messages {
            // The reference's message export: display speaker name + text.
            for (idx, &slot) in m.iter().enumerate() {
                if idx != 0 && idx != 3 {
                    continue; // internal name / voice file stay internal
                }
                let Some(addr) = vc.refs.iter().find(|(s, _)| *s == slot).map(|(_, a)| *a) else {
                    return Err(VnforgeError::engine("tactics", "text ref missing"));
                };
                let text = read_pool_string(&data, addr)?;
                if text.is_empty() {
                    continue;
                }
                out.push(TextEntry {
                    id: format!("{slot:08x}"),
                    source: text,
                    context: Some(if idx == 0 {
                        "display speaker name".into()
                    } else {
                        "message text".into()
                    }),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
        Ok(out)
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
        let vc = parse_tactics(&data)?;
        // Resolve every reference (translations keyed by slot offset).
        let mut new_pool: Vec<u8> = Vec::new();
        let mut addr_of: HashMap<usize, usize> = HashMap::new();
        let mut dedup: HashMap<String, usize> = HashMap::new();
        let mut out = Vec::with_capacity(data.len());
        // Code region verbatim (reference slots patched at the end).
        out.extend_from_slice(&data[..vc.code_size]);
        out.extend_from_slice(&POOL_SEPARATOR.to_le_bytes());
        let pool_base = out.len();
        for (slot, addr) in &vc.refs {
            if addr_of.contains_key(slot) {
                continue;
            }
            let orig = read_pool_string(&data, *addr)?;
            let text = translations.get(&format!("{slot:08x}")).unwrap_or(&orig);
            let entry = dedup.get(text).copied();
            let pool_addr = match entry {
                Some(existing) => existing,
                None => {
                    let bytes = TextEncoding::ShiftJis.encode(text);
                    let at = new_pool.len();
                    new_pool.extend_from_slice(&bytes);
                    new_pool.push(0);
                    let pad = (4 - new_pool.len() % 4) % 4;
                    new_pool.extend(std::iter::repeat(0u8).take(pad));
                    dedup.insert(text.clone(), at);
                    at
                }
            };
            addr_of.insert(*slot, pool_addr);
        }
        out.extend_from_slice(&new_pool);
        // Patch every reference slot with its new address.
        for (slot, _addr) in &vc.refs {
            let new_addr = pool_base + addr_of.get(slot).copied().unwrap_or(0);
            let slot_bytes = &(new_addr as u32).to_le_bytes();
            out[*slot..*slot + 4].copy_from_slice(slot_bytes);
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
    fn parse_and_walk() {
        let data = std::fs::read(fixture("tactics.bin")).unwrap();
        let vc = parse_tactics(&data).unwrap();
        assert!(vc.code_size >= 4);
        assert_eq!(vc.messages.len(), 3);
        assert_eq!(vc.refs.len(), 3 * 4 + 1); // 3 dialogues + the 0x24 asset ref
    }

    #[test]
    fn corrupt_code_errors_typed() {
        let data = std::fs::read(fixture("tactics.bin")).unwrap();
        // An unknown opcode mid-walk is a typed error.
        let mut bad_data = data.clone();
        bad_data[0..4].copy_from_slice(&0x93i32.to_le_bytes());
        let err = parse_tactics(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // A bogus ReadValue source is typed as well.
        let mut bad_value = data.clone();
        bad_value[0..4].copy_from_slice(&0x0Ei32.to_le_bytes()); // push -> ReadValue
        bad_value[4..8].copy_from_slice(&9i32.to_le_bytes());
        let err = parse_tactics(&bad_value).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("tactics.bin")).unwrap();
        assert_eq!(det.engine, "tactics");
        assert!(det.confidence > 0.4);
    }

    #[test]
    fn scene_bin_is_refused() {
        let data = std::fs::read(fixture("tactics.bin")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let scene = dir.path().join("scene.bin");
        std::fs::write(&scene, &data).unwrap();
        let err = TacticsAdapter.unpack(&scene, dir.path()).unwrap_err();
        assert!(
            matches!(
                err,
                VnforgeError::Unsupported {
                    engine: "tactics",
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = TacticsAdapter
            .extract_text(&fixture("tactics.bin"))
            .unwrap();
        assert!(entries.iter().any(|e| e.source.contains("夏の終わり")));
        assert!(entries.iter().any(|e| e.source.contains("声が聞こえる")));
        assert!(entries.iter().any(|e| e.source == "有栖川 遥"));
        assert!(entries.iter().all(|e| e.id.len() == 8));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        TacticsAdapter
            .repack(&fixture("tactics.bin"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("tactics.bin")).unwrap(),
            std::fs::read(&out).unwrap()
        );
    }

    #[test]
    fn translated_rebuild_roundtrips() {
        let entries = TacticsAdapter
            .extract_text(&fixture("tactics.bin"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.context.as_deref() == Some("message text") {
                map.insert(e.id.clone(), format!("≪{}≫", e.source));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        TacticsAdapter
            .repack(&fixture("tactics.bin"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let vc2 = parse_tactics(&rebuilt).unwrap();
        assert_eq!(vc2.messages.len(), 3);
        // Every translated message is present, speaker names unchanged.
        let texts: Vec<String> = vc2
            .messages
            .iter()
            .map(|m| {
                let slot = m[3];
                let addr = vc2
                    .refs
                    .iter()
                    .find(|(s, _)| *s == slot)
                    .map(|(_, a)| *a)
                    .unwrap_or(0);
                read_pool_string(&rebuilt, addr).unwrap_or_default()
            })
            .collect();
        assert!(texts.iter().all(|t| t.starts_with("≪") && t.ends_with("≫")));
        let names: Vec<String> = vc2
            .messages
            .iter()
            .map(|m| {
                let slot = m[0];
                let addr = vc2
                    .refs
                    .iter()
                    .find(|(s, _)| *s == slot)
                    .map(|(_, a)| *a)
                    .unwrap_or(0);
                read_pool_string(&rebuilt, addr).unwrap_or_default()
            })
            .collect();
        assert!(names.iter().any(|n| n == "有栖川 遥"));
    }
}
