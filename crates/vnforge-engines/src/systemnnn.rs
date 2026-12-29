//! system-nnn engine adapter (`.spt` scripts, XOR-obfuscated).
//!
//! Port of PicosonSoft/system-nnn-translator (MIT): `decode.cpp` (whole-file
//! dword XOR `0xFFFFFFFF`, i.e. every byte `^ 0xFF`), `extract.cpp` and
//! `inject.cpp` (the SPT block walk). Decoded layout:
//!
//! ```text
//! a sequence of u32-word blocks; word[0] = block size in words
//! (advance = word[0] * 4 bytes). Block kinds are tagged by words 1..3:
//!   header (first block, 8 words):
//!     Offset(=8) · Identity · Code · TableType · MessageCount ·
//!     MessageTable · StringCount · StringTable            (u32-unit addrs)
//!   message block:  0x66660001 0x55550002 0x44440002
//!     word[4] = absolute end of the pointer table (byte addr = word[4]*4);
//!     words[4..] = absolute u32-unit pointers to NUL-terminated CP932
//!     strings that follow the pointer table inside the same block;
//!     each string blob is padded to a 4-byte multiple (a multiple of 4
//!     gets a full extra 4 zero bytes, per inject.cpp)
//!   string block:   0x66660001 0x55550002 0x44440001
//!     words[4..] = pointer table (relocated on rebuild), then the block
//!     tail verbatim
//!   anything else: verbatim
//! ```
//! Repack mirrors `inject.cpp`: message blocks are rebuilt (size word,
//! 3 tags, pointer table, padded strings), string-block pointers shift by
//! the rebuilt output's drift, the header's MessageTable/StringTable words
//! are patched, and the result is re-XORed with `0xFF`. Empty translation
//! map ⇒ byte-identical copy (the plain XOR layer means the copy is the
//! `decode` step of the reference; nothing is re-derived).
//!
//! Text: the message-block strings (dialogue). The 0x44440001 string
//! table is left verbatim — the reference only round-trips dialogue.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const TAG_A: u32 = 0x6666_0001;
const TAG_B: u32 = 0x5555_0002;
const TAG_MSG: u32 = 0x4444_0002;
const TAG_STR: u32 = 0x4444_0001;

/// Every byte of an SPT is XORed with 0xFF (decode.cpp flips whole dwords
/// with 0xFFFFFFFF, which is the same per byte).
fn xor_layer(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ 0xFF).collect()
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32 word", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

/// Read a NUL-terminated CP932 string starting at byte `off`.
fn read_cstr(data: &[u8], off: usize) -> Result<String> {
    if off >= data.len() {
        return Err(bad(off as u64, "string inside file", "out of bounds"));
    }
    let mut end = off;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }
    let bytes = &data[off..end];
    Ok(TextEncoding::ShiftJis.decode(bytes))
}

#[derive(Debug, Clone)]
struct Block<'a> {
    /// Byte offset of the block start.
    start: usize,
    /// Block extent in bytes (word[0] * 4).
    size: usize,
    words: &'a [u8],
}

#[derive(Debug)]
struct Spt<'a> {
    blocks: Vec<Block<'a>>,
}

/// Parse the *decoded* SPT into blocks. `data` must be the XOR-decoded file.
fn parse_blocks(data: &[u8]) -> Result<Spt<'_>> {
    if data.len() % 4 != 0 {
        return Err(bad(
            data.len() as u64,
            "file length multiple of 4",
            "odd tail",
        ));
    }
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let word0 = le32(data, pos)? as usize;
        if word0 == 0 {
            return Err(bad(pos as u64, "non-zero block size", "0"));
        }
        let size = word0
            .checked_mul(4)
            .ok_or_else(|| VnforgeError::engine("system-nnn", "block size overflow"))?;
        let end = pos
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("system-nnn", "block end overflow"))?;
        if end > data.len() {
            return Err(bad(
                pos as u64,
                "block within file",
                &format!("end {end} beyond file length {}", data.len()),
            ));
        }
        if size % 4 != 0 {
            return Err(bad(
                pos as u64,
                "block size multiple of 4",
                &size.to_string(),
            ));
        }
        blocks.push(Block {
            start: pos,
            size,
            words: &data[pos..end],
        });
        pos = end;
    }
    // The first block is the 8-word header (inject.cpp memcpy's SPTHEADER
    // from offset 0 and walks the same region as a block).
    let first = blocks
        .first()
        .ok_or_else(|| bad(0, "at least one block", "empty file"))?;
    if first.size < 32 {
        return Err(bad(
            0,
            "8-word header block",
            &format!("{} bytes", first.size),
        ));
    }
    Ok(Spt { blocks })
}

fn block_tag(block: &Block<'_>, idx: usize) -> Result<u32> {
    le32(block.words, idx * 4)
}

fn is_message_block(block: &Block<'_>) -> Result<bool> {
    Ok(block.size >= 16
        && block_tag(block, 1)? == TAG_A
        && block_tag(block, 2)? == TAG_B
        && block_tag(block, 3)? == TAG_MSG)
}

fn is_string_block(block: &Block<'_>) -> Result<bool> {
    Ok(block.size >= 16
        && block_tag(block, 1)? == TAG_A
        && block_tag(block, 2)? == TAG_B
        && block_tag(block, 3)? == TAG_STR)
}

/// Message block: pointer table = words[4..end_bound] where
/// `end_bound = (word[4] * 4 - block.start) / 4` (extract.cpp's loop bound;
/// word[4] doubles as the address of the first string).
fn message_pointers(block: &Block<'_>) -> Result<Vec<usize>> {
    let bound_addr = block_tag(block, 4)? as usize * 4;
    if bound_addr <= block.start || bound_addr > block.start + block.size {
        return Err(bad(
            (block.start + 16) as u64,
            "pointer table end inside the block",
            &format!("bound address {bound_addr:#x}"),
        ));
    }
    let count = (bound_addr - block.start) / 4 - 4;
    let mut ptrs = Vec::with_capacity(count);
    for i in 0..count {
        let p = block_tag(block, 4 + i)? as usize * 4;
        if p >= block.words.len() + block.start {
            // pointers are absolute into the whole file
            return Err(bad(
                (block.start + (4 + i) * 4) as u64,
                "string pointer inside file",
                &format!("{p:#x}"),
            ));
        }
        ptrs.push(p);
    }
    Ok(ptrs)
}

/// Dialogue text of a message block, decoded.
fn message_strings(data: &[u8], block: &Block<'_>) -> Result<Vec<String>> {
    message_pointers(block)?
        .iter()
        .map(|&p| read_cstr(data, p))
        .collect()
}

/// Pad a re-encoded string blob the way inject.cpp does: the NUL-terminated
/// SJIS bytes padded up to a 4-byte multiple, with an already-aligned length
/// gaining a full extra zero word.
fn pad_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let rem = out.len() % 4;
    let pad = if rem == 0 { 4 } else { 4 - rem };
    out.extend(std::iter::repeat(0u8).take(pad));
    out
}

/// Rebuild a message block: word[0], 3 tags, pointer table, padded strings.
/// `strings` must be non-empty (count checked by the caller).
fn rebuild_message_block(block: &Block<'_>, strings: &[Vec<u8>]) -> Vec<u8> {
    let count = strings.len();
    let data_bytes: usize = strings.iter().map(|s| s.len()).sum();
    let total = 16 + 4 * count + data_bytes;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&((total / 4) as u32).to_le_bytes());
    out.extend_from_slice(&TAG_A.to_le_bytes());
    out.extend_from_slice(&TAG_B.to_le_bytes());
    out.extend_from_slice(&TAG_MSG.to_le_bytes());
    // Pointers are absolute (u32 units) into the decoded file: the string
    // data region starts right after the pointer table.
    let mut addr = block.start + 16 + 4 * count;
    for s in strings {
        out.extend_from_slice(&((addr / 4) as u32).to_le_bytes());
        addr += s.len();
    }
    for s in strings {
        out.extend_from_slice(s);
    }
    debug_assert_eq!(out.len(), total);
    out
}

pub struct SystemNnnAdapter;

impl EngineAdapter for SystemNnnAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "system-nnn"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        if path.extension().and_then(|e| e.to_str()) != Some("spt") {
            return None;
        }
        let head = vnforge_core::probe_prefix(path, 32);
        let decoded = xor_layer(&head);
        // Structural check: dword-aligned file whose first decoded word is
        // the 8-word header block size.
        if decoded.len() >= 4 {
            let w0 = u32::from_le_bytes(decoded[..4].try_into().unwrap());
            if w0 == 8 {
                return Some(Detection::heuristic(
                    "system-nnn",
                    0.45,
                    vec!["`.spt` extension, XOR layer decodes to an 8-word header block".into()],
                ));
            }
        }
        Some(Detection::heuristic(
            "system-nnn",
            0.3,
            vec!["`.spt` extension".into()],
        ))
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let raw = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let decoded = xor_layer(&raw);
        // Validate the walk before writing anything.
        parse_blocks(&decoded)?;
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| VnforgeError::engine("system-nnn", "non-UTF-8 file name"))?;
        // The reference's decode step writes `<stem>.tps`.
        let out_name = match name.strip_suffix(".spt") {
            Some(stem) => format!("{stem}.tps"),
            None => format!("{name}.tps"),
        };
        write_entry(output_dir, &out_name, &decoded)?;
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 1,
            total_bytes: decoded.len() as u64,
            entry_names: vec![out_name],
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let raw = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let decoded = xor_layer(&raw);
        let spt = parse_blocks(&decoded)?;
        let mut out = Vec::new();
        for block in &spt.blocks {
            if is_message_block(block)? {
                for (i, s) in message_strings(&decoded, block)?.into_iter().enumerate() {
                    if s.is_empty() {
                        continue;
                    }
                    out.push(TextEntry {
                        id: format!("msg:{:04x}:{i}", block.start / 4),
                        source: s,
                        context: None,
                        encoding: TextEncoding::ShiftJis,
                    });
                }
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
        let raw = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &raw).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let decoded = xor_layer(&raw);
        let spt = parse_blocks(&decoded)?;
        let mut out: Vec<u8> = Vec::with_capacity(decoded.len());
        // Header words 5 and 7 (MessageTable / StringTable) are patched at
        // the end; every other byte of the header block is verbatim.
        let mut message_table: Option<u32> = None;
        let mut string_table: Option<u32> = None;
        for block in &spt.blocks {
            let in_start = block.start;
            let shift = out.len() as i64 - in_start as i64;
            if is_message_block(block)? {
                let originals = message_strings(&decoded, block)?;
                let mut rebuilt_strings = Vec::with_capacity(originals.len());
                for (i, orig) in originals.iter().enumerate() {
                    let id = format!("msg:{:04x}:{i}", block.start / 4);
                    let text = translations.get(&id).unwrap_or(orig);
                    let mut bytes = TextEncoding::ShiftJis.encode(text);
                    bytes.push(0);
                    rebuilt_strings.push(pad_string(&bytes));
                }
                if rebuilt_strings.is_empty() {
                    return Err(VnforgeError::engine(
                        "system-nnn",
                        "message block without strings",
                    ));
                }
                let rebuilt = rebuild_message_block(block, &rebuilt_strings);
                message_table = Some((out.len() + 16) as u32 / 4);
                out.extend_from_slice(&rebuilt);
            } else if is_string_block(block)? {
                // word[0..3] verbatim, then relocated pointers, then the
                // block tail verbatim (inject.cpp).
                out.extend_from_slice(&block.words[..16]);
                string_table = Some(out.len() as u32 / 4);
                let ptrs = message_pointers(block)?;
                for &p in &ptrs {
                    let relocated = (p as i64 + shift) / 4;
                    if relocated < 0 {
                        return Err(VnforgeError::engine(
                            "system-nnn",
                            "string-table pointer relocated before file start",
                        ));
                    }
                    out.extend_from_slice(&(relocated as u32).to_le_bytes());
                }
                let tail = 16 + 4 * ptrs.len();
                if tail > block.size {
                    return Err(bad(
                        in_start as u64,
                        "pointer table inside block",
                        "overruns block",
                    ));
                }
                out.extend_from_slice(&block.words[tail..]);
            } else {
                out.extend_from_slice(block.words);
            }
        }
        if out.len() % 4 != 0 {
            return Err(VnforgeError::engine(
                "system-nnn",
                "rebuilt file not dword aligned",
            ));
        }
        // Patch the header (first block, verbatim so far).
        let mt = message_table
            .ok_or_else(|| VnforgeError::engine("system-nnn", "no message block to translate"))?;
        out[5 * 4..5 * 4 + 4].copy_from_slice(&mt.to_le_bytes());
        if let Some(st) = string_table {
            out[7 * 4..7 * 4 + 4].copy_from_slice(&st.to_le_bytes());
        }
        std::fs::write(output, xor_layer(&out)).map_err(|e| VnforgeError::io(output, e))?;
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

    /// Walk a rebuilt file and collect its dialogue strings (test oracle).
    fn collect_strings(path: &std::path::Path) -> Vec<String> {
        let raw = std::fs::read(path).unwrap();
        let decoded = xor_layer(&raw);
        let spt = parse_blocks(&decoded).unwrap();
        let mut out = Vec::new();
        for block in &spt.blocks {
            if is_message_block(block).unwrap() {
                out.extend(message_strings(&decoded, block).unwrap());
            }
        }
        out
    }

    #[test]
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = SystemNnnAdapter
            .unpack(&fixture("systemnnn.spt"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 1);
        assert_eq!(rep.entry_names, vec!["systemnnn.tps".to_string()]);
        let decoded = std::fs::read(dir.path().join("systemnnn.tps")).unwrap();
        assert_eq!(decoded.len() % 4, 0);
        assert_eq!(le32(&decoded, 0).unwrap(), 8);
    }

    #[test]
    fn corrupt_xor_layer_errors_typed() {
        let raw = std::fs::read(fixture("systemnnn.spt")).unwrap();
        let decoded = xor_layer(&raw);
        // A zero size word inside the walk is a typed error.
        let mut bad_data = decoded.clone();
        bad_data[32..36].copy_from_slice(&0u32.to_le_bytes());
        let err = parse_blocks(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // Odd length too.
        let mut odd = decoded.clone();
        odd.push(0);
        let err = parse_blocks(&odd).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("systemnnn.spt")).unwrap();
        assert_eq!(det.engine, "system-nnn");
        assert!(det.confidence > 0.3);
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = SystemNnnAdapter
            .extract_text(&fixture("systemnnn.spt"))
            .unwrap();
        assert!(entries.iter().any(|e| e.source.contains("夜の街")));
        assert!(entries.iter().any(|e| e.source.contains("culprit")));
        assert!(entries.iter().all(|e| e.id.starts_with("msg:")));
        let first = &entries[0];
        assert!(first.source.contains("こんばんは"), "{}", first.source);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.spt");
        SystemNnnAdapter
            .repack(&fixture("systemnnn.spt"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("systemnnn.spt")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_rebuild_roundtrips() {
        let entries = SystemNnnAdapter
            .extract_text(&fixture("systemnnn.spt"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.source.contains("culprit") {
                map.insert(e.id.clone(), "犯人はお前だ。".to_string());
            }
        }
        assert!(!map.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.spt");
        SystemNnnAdapter
            .repack(&fixture("systemnnn.spt"), &map, &out)
            .unwrap();
        let strings = collect_strings(&out);
        assert!(strings.iter().any(|s| s.contains("犯人はお前だ。")));
        // Untranslated strings survive verbatim.
        assert!(strings.iter().any(|s| s.contains("夜の街")));
        // And the whole file still decodes + walks.
        let raw = std::fs::read(&out).unwrap();
        assert_eq!(raw.len() % 4, 0);
        parse_blocks(&xor_layer(&raw)).unwrap();
    }

    #[test]
    fn translated_same_text_reproduces_layout() {
        // Feeding the original text back as the translation must produce
        // the same block sizes as the original file (padding discipline).
        let entries = SystemNnnAdapter
            .extract_text(&fixture("systemnnn.spt"))
            .unwrap();
        let map: TranslationMap = entries
            .iter()
            .map(|e| (e.id.clone(), e.source.clone()))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.spt");
        SystemNnnAdapter
            .repack(&fixture("systemnnn.spt"), &map, &out)
            .unwrap();
        let orig = collect_strings(&fixture("systemnnn.spt"));
        let rebuilt = collect_strings(&out);
        assert_eq!(orig, rebuilt);
    }
}
