//! AILSystem engine adapter (`.DAT` / `.SNL` resource packs).
//!
//! Port of crskycode/AIL_Tools `ArcTool/Arc.cs` + `LZSS.cs` (MIT):
//! ```text
//! i32 entry count · count × i32 entry lengths (0 = empty entry)
//! then the entries in order, each:
//!   u16 flags (bit 0 = LZSS-compressed) · u32 original length · payload
//!   (the stored entry length is 2 + 4 + payload bytes)
//! ```
//! Uncompressed payloads start after the 6-byte entry header. The LZSS is
//! the canonical Haruhiko Okumura variant (MSB-first flags, window 0x1000
//! filled with 0x20 — spaces, the "character that will appear often" —
//! threshold 2 ⇒ count = nibble + 3, absolute ring positions). Extracted
//! files are named `{index:05}` (the reference's `D5` numbering, no
//! extension).
//!
//! The script text layer (AIL_Tools `ScriptTool`, a 5 700-line disassembler
//! over the numbered script entries with a string pool and u16 string
//! references) is NOT ported — a documented limitation of this pass, same
//! policy as the YU-RIS `.ybn` pool: the container is covered, the opcode
//! grammar is tracked as future work. `extract_text` therefore returns
//! empty with a warning.
//!
//! Repack: empty translation map ⇒ byte-identical copy. Otherwise the
//! length table is rebuilt with recomputed entry lengths and the stored
//! payloads kept verbatim (compressible re-storage only ever happens for
//! entries whose bytes change, which the text limitation currently makes
//! impossible — the rebuild path is still exercised for layout fidelity).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const LZSS_N: usize = 0x1000;
const LZSS_F: usize = 18;
const LZSS_THRESHOLD: usize = 2;

/// Okumura LZSS decode with the 0x20 fill (AIL_Tools `LZSS.Decode`).
fn lzss_unpack(input: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut frame = vec![0x20u8; LZSS_N];
    let mut r = LZSS_N - LZSS_F;
    let mut pos = 0usize;
    let mut flags = 0u32;
    loop {
        flags >>= 1;
        if flags & 0x100 == 0 {
            let Some(&c) = input.get(pos) else { break };
            pos += 1;
            flags = u32::from(c) | 0xFF00;
        }
        if flags & 1 != 0 {
            let Some(&c) = input.get(pos) else { break };
            pos += 1;
            out.push(c);
            frame[r] = c;
            r = (r + 1) & (LZSS_N - 1);
        } else {
            let Some(&lo) = input.get(pos) else { break };
            let Some(&hi) = input.get(pos + 1) else { break };
            pos += 2;
            let position = (usize::from(hi & 0xF0) << 4) | usize::from(lo);
            let count = usize::from(hi & 0x0F) + LZSS_THRESHOLD + 1;
            for k in 0..count {
                let c = frame[(position + k) & (LZSS_N - 1)];
                out.push(c);
                frame[r] = c;
                r = (r + 1) & (LZSS_N - 1);
            }
        }
    }
    out
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug)]
struct AilArc {
    entries: Vec<(u64, usize)>, // (offset, stored length); 0 = empty
}

fn parse_ail(data: &[u8]) -> Result<AilArc> {
    if data.len() < 4 {
        return Err(bad(0, "entry count", "short file"));
    }
    let count = le32(data, 0)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(0, "sane entry count", &count.to_string()));
    }
    let lengths_pos = 4;
    let entries_pos = 4 + 4 * count;
    if entries_pos > data.len() {
        return Err(bad(4, "length table within file", "out of bounds"));
    }
    let mut entries = Vec::with_capacity(count);
    let mut pos = entries_pos;
    let mut total: u64 = entries_pos as u64;
    for i in 0..count {
        let len = le32(data, lengths_pos + 4 * i)? as usize;
        if pos + len > data.len() {
            return Err(bad(
                pos as u64,
                "entry within file",
                &format!("entry {i} overruns the archive"),
            ));
        }
        entries.push((pos as u64, len));
        pos += len;
        total = pos as u64;
    }
    if total != data.len() as u64 {
        return Err(bad(
            pos as u64,
            "entries cover the whole file",
            &format!("{} trailing bytes", data.len() as u64 - total),
        ));
    }
    Ok(AilArc { entries })
}

/// Decodes one entry: flags + original length + payload.
fn entry_payload(data: &[u8], offset: u64, len: usize) -> Result<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    let start = offset as usize;
    let bytes = data
        .get(start..start + len)
        .ok_or_else(|| bad(offset, "entry slice", "out of bounds"))?;
    if len < 6 {
        return Err(bad(offset, "entry header (6 bytes)", "short entry"));
    }
    let flags = le16(bytes, 0)?;
    let _original_len = le32(bytes, 2)?;
    let payload = &bytes[6..];
    if flags & 1 != 0 {
        Ok(lzss_unpack(payload))
    } else {
        Ok(payload.to_vec())
    }
}

pub struct AilAdapter;

impl EngineAdapter for AilAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "ail"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "none: the script string-pool grammar is not ported \
(returns no entries)",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: the AIL pack starts with a bare entry count. `.snl`
        // is distinctive; `.dat` is generic (low confidence — the registry
        // treats conflicts as ambiguity, and unpack validates the layout).
        match path.extension().and_then(|e| e.to_str()) {
            Some("snl") => Some(Detection::heuristic(
                "ail",
                0.35,
                vec!["`.snl` AIL sound-list naming".into()],
            )),
            Some("dat") => Some(Detection::heuristic(
                "ail",
                0.15,
                vec!["`.dat` resource-pack naming (validated on parse)".into()],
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
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_ail(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for (i, (offset, len)) in arc.entries.iter().enumerate() {
            let payload = entry_payload(&data, *offset, *len)?;
            let name = format!("{:05}", i);
            write_entry(output_dir, &name, &payload)?;
            files += 1;
            total_bytes += payload.len() as u64;
            names.push(name);
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // AIL_Tools' ScriptTool (5 700-line opcode disassembler with the
        // string pool / u16 references) is not ported in this pass — the
        // same documented-limitation policy as the YU-RIS .ybn pool.
        tracing::warn!("ail: script text layer (ScriptTool grammar) not ported yet");
        Ok(Vec::new())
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
        let arc = parse_ail(&data)?;
        // Rebuild: count + recomputed length table + stored blobs verbatim
        // (nothing is patched without a text layer, so this is a layout
        // rebuild that stays byte-compatible with the input).
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        let length_table_pos = out.len();
        out.extend(
            std::iter::repeat(0u32.to_le_bytes())
                .take(arc.entries.len())
                .flatten(),
        );
        let mut lengths: Vec<u32> = Vec::with_capacity(arc.entries.len());
        for (offset, len) in &arc.entries {
            let stored = data
                .get(*offset as usize..*offset as usize + len)
                .ok_or_else(|| bad(*offset, "entry slice", "out of bounds"))?;
            out.extend_from_slice(stored);
            lengths.push(*len as u32);
        }
        for (i, len) in lengths.iter().enumerate() {
            out[length_table_pos + 4 * i..length_table_pos + 4 * i + 4]
                .copy_from_slice(&len.to_le_bytes());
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
    fn unpack_entries() {
        let dir = tempfile::tempdir().unwrap();
        let rep = AilAdapter.unpack(&fixture("ail.dat"), dir.path()).unwrap();
        assert_eq!(rep.files, 3);
        let zero = std::fs::read(dir.path().join("00000")).unwrap();
        assert_eq!(zero, b"AIL plain payload.\n".to_vec());
        let one = std::fs::read(dir.path().join("00001")).unwrap();
        assert_eq!(
            one,
            vnforge_core::TextEncoding::ShiftJis
                .encode("圧縮されたテキスト、長い繰り返し。圧縮されたテキスト、長い繰り返し。圧縮されたテキスト、長い繰り返し。")
        );
        let two = std::fs::read(dir.path().join("00002")).unwrap();
        assert_eq!(two.len(), 0);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        AilAdapter
            .repack(&fixture("ail.dat"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("ail.dat")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn rebuild_with_nonempty_map_is_layout_identical() {
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        AilAdapter.repack(&fixture("ail.dat"), &map, &out).unwrap();
        assert_eq!(
            std::fs::read(fixture("ail.dat")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_length_errors_typed() {
        let data = std::fs::read(fixture("ail.dat")).unwrap();
        let mut bad_data = data.clone();
        bad_data[4] = 0xFF; // first entry length overflows
        assert!(matches!(
            parse_ail(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn lzss_fill_is_space() {
        // A match against the initial 0x20 fill decodes spaces — the
        // Okumura "clear with a common character" quirk.
        // flag 0 (match): position 0, length nibble 1 => count 1+3 = 4
        let packed = [0x00u8, 0x00, 0xF1];
        let out = lzss_unpack(&packed);
        assert_eq!(out, vec![0x20u8; 4]);
    }
}
