//! Famous Writer engine adapter: `arc.fwd` archives + `src.fwd` scripts.
//!
//! Reference: lennylxx/gakuen_handsome — `code/breakarc.cpp` +
//! `code/buildarc.cpp` (container) and `code/parse.cpp` +
//! `src_fwd_file_analysis.txt` (script strings). Free engine
//! (Famous Writer by Keiichi Sugimoto); the reference is a working
//! translation toolchain, so the formats are verified against real code.
//!
//! ```text
//! arc.fwd: "FmWrARCD" + ver[4] + code u32 + 4 u32 (24-byte header) +
//!          entry blobs (first 16 bytes XOR a 16-byte key), then the offset
//!          table in REVERSE order (entry i lives at
//!          filesize-9-4*count + 4*(count-1-i)), count u32, totalsize u32
//!          (= filesize - count*4 - 9), NUL. Entries are unnamed — names
//!          come from an external filelist in the reference — so they are
//!          emitted as `{stem}#NNNN`; zero-size entries (folder markers)
//!          are skipped.
//! src.fwd: "FmWrSRCD" + ver[4] + marker + ... + (0, offset) table.
//!          Instruction stream: u16 opcodes; string-bearing opcodes carry
//!          INFO {option u32, key u8} + tag + payload, all XOR getkey():
//!            option>>24: 0 -> key; 1 -> (key^0x40)+0x24; 2 -> +0x08;
//!                        3 -> -0x14; 4 -> -0x30 (all % 0x80)
//!          tag 0x88 = u8 length, 0x89 = u16 length. Dialogue opcodes
//!          (0x3980/0xA180/0xA280) hold sub-string arrays (0x88/0x89 runs,
//!          0x98 = name placeholder). Strings are UTF-8. Unknown opcodes
//!          consume nothing, so the walker resyncs like parse.cpp.
//! ```
//! The arc XOR key defaults to the gakuen_handsome key; other games can
//! override it with `VNFORGE_FAMOUSWRITER_KEY` (32 hex chars) — the
//! reference's rebuilt archives show the engine ignores those 16 bytes,
//! which is why a different key still loaded.
//!
//! Repack: arc.fwd is rebuilt per buildarc (offsets recomputed, reversed
//! table). src.fwd text splicing is same-size only: length changes require
//! regenerating the instruction-offset table, and the reference ships that
//! step only as a prebuilt exe (`generate_ins_offset_table.exe`).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEntry, TranslationMap, UnpackReport, VnforgeError,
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
fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

const DEFAULT_KEY: [u8; 16] = [
    0xC9, 0x5D, 0x55, 0x36, 0x9C, 0x6D, 0x5E, 0x55, 0x23, 0x9C, 0x6E, 0xA0, 0xA1, 0x24, 0x12, 0xA6,
];

fn arc_key(value: Option<&str>) -> [u8; 16] {
    if let Some(hex) = value {
        if hex.len() == 32 {
            if let Some(bytes) = (0..16)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok())
                .collect::<Option<Vec<u8>>>()
            {
                let mut key = [0u8; 16];
                key.copy_from_slice(&bytes);
                return key;
            }
        }
    }
    DEFAULT_KEY
}

// ------------------------------------------------------------------ arc.fwd

#[derive(Debug, Clone)]
struct FwdEntry {
    offset: u64,
    size: u64,
}

fn parse_arc(data: &[u8]) -> Result<Vec<FwdEntry>> {
    if data.len() < 25 + 9 {
        return Err(bad(0, "FmWrARCD header", "short file"));
    }
    if &data[..8] != b"FmWrARCD" {
        return Err(bad(0, "FmWrARCD", "other bytes"));
    }
    let count = le32(data, data.len() - 9)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(
            (data.len() - 9) as u64,
            "sane entry count",
            &count.to_string(),
        ));
    }
    let totalsize = le32(data, data.len() - 5)? as usize;
    if totalsize != data.len().checked_sub(count * 4 + 9).unwrap_or(usize::MAX) {
        return Err(bad(
            (data.len() - 5) as u64,
            &format!("totalsize == filesize - {}", count * 4 + 9),
            &totalsize.to_string(),
        ));
    }
    let table_base = data.len() - 9 - 4 * count;
    if table_base < 24 {
        return Err(bad(
            table_base as u64,
            "offset table after the header",
            "overlap",
        ));
    }
    // The table is stored in reverse: entry i is at table_base + 4*(count-1-i).
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let offset = le32(data, table_base + 4 * (count - 1 - i))? as u64;
        if offset < 24 || offset > totalsize as u64 {
            return Err(bad(
                (table_base + 4 * (count - 1 - i)) as u64,
                "offset within the data region",
                &offset.to_string(),
            ));
        }
        entries.push(FwdEntry { offset, size: 0 });
    }
    for i in 0..count {
        let end = if i + 1 < count {
            entries[i + 1].offset
        } else {
            totalsize as u64
        };
        if end < entries[i].offset {
            return Err(bad(entries[i].offset, "non-decreasing offsets", "overlap"));
        }
        entries[i].size = end - entries[i].offset;
    }
    Ok(entries)
}

fn arc_entry_name(stem: &str, index: usize) -> String {
    format!("{stem}#{index:04}")
}

// ------------------------------------------------------------------ src.fwd

/// parse.cpp's "unknown" opcode group: INFO (option u32 + key u8) followed
/// by max(key, 1) bytes XOR key.
const UNKNOWN_INFO_OPS: [u16; 125] = [
    0x1018, 0x1019, 0x1100, 0x1110, 0x1140, 0x1160, 0x1880, 0x1881, 0x188E, 0x188F, 0x1890, 0x18A0,
    0x2001, 0x2100, 0x2112, 0x2113, 0x2800, 0x390F, 0x3918, 0x3919, 0x3998, 0x3999, 0x39C0, 0x39C1,
    0x39C2, 0x39C3, 0x39C5, 0x39C6, 0x39C7, 0x39C8, 0x39D0, 0x39D1, 0x39D2, 0x39D3, 0x4000, 0x4080,
    0x4100, 0x4800, 0x7020, 0x7021, 0x7022, 0x7120, 0x7121, 0x7122, 0x7700, 0x7701, 0x7702, 0x7710,
    0x7711, 0x7720, 0x7721, 0x8000, 0x8010, 0x8011, 0x8012, 0x8018, 0x8019, 0x811B, 0x818F, 0x81C0,
    0x81C1, 0x81C2, 0x81C5, 0x81C6, 0x81C7, 0x81C8, 0x81D0, 0x81D1, 0x81D2, 0x81D3, 0x8210, 0x8310,
    0x8312, 0x8313, 0x8314, 0x831F, 0x8320, 0x8321, 0x8322, 0x8328, 0x8329, 0x832F, 0x9000, 0x9101,
    0x9102, 0x9800, 0x9810, 0xA102, 0xA103, 0xA108, 0xA10A, 0xA118, 0xA119, 0xA18F, 0xA1C0, 0xA1C1,
    0xA1C2, 0xA1C3, 0xA1C4, 0xA1C5, 0xA1C6, 0xA1C7, 0xA1C8, 0xA1D0, 0xA1D1, 0xA1D2, 0xA1D3, 0xA218,
    0xA219, 0xA2C0, 0xA2C6, 0xA2D0, 0xA2D1, 0xA2D2, 0xA2D3, 0xA600, 0xA680, 0xA681, 0xA682, 0xA683,
    0xAF11, 0xAF12, 0xAF20, 0xA7C1, 0xA7C8,
];

/// The src.fwd offset table: from byte 32, (0, offset) u32 pairs ending
/// with a (0, 0) terminator pair.
fn parse_src_table(data: &[u8]) -> Result<Vec<u64>> {
    let mut offsets = Vec::new();
    let mut pos = 32usize;
    loop {
        if pos + 8 > data.len() {
            return Err(bad(pos as u64, "offset table terminator", "EOF"));
        }
        let a = le32(data, pos)?;
        let b = le32(data, pos + 4)?;
        pos += 8;
        if a == 0 && b == 0 {
            break;
        }
        if a != 0 {
            return Err(bad(
                pos as u64,
                "offset table pair (0, offset)",
                &a.to_string(),
            ));
        }
        if b < pos as u32 || b as usize >= data.len() {
            return Err(bad(pos as u64, "offset within file", &b.to_string()));
        }
        offsets.push(b as u64);
    }
    Ok(offsets)
}

/// parse.cpp getkey.
fn get_key(option: u32, key: u8) -> u8 {
    match option >> 24 {
        0x00 => key,
        0x01 => ((key ^ 0x40).wrapping_add(0x24)) % 0x80,
        0x02 => ((key ^ 0x40).wrapping_add(0x08)) % 0x80,
        0x03 => ((key ^ 0x40).wrapping_sub(0x14)) % 0x80,
        0x04 => ((key ^ 0x40).wrapping_sub(0x30)) % 0x80,
        _ => 0,
    }
}

#[derive(Debug, Clone)]
struct FwdString {
    /// File offset of the ciphered payload bytes.
    offset: u64,
    /// XOR key the payload is stored with.
    key: u8,
    bytes: Vec<u8>,
}

/// parse.cpp walk. Collects the editable setting strings (group A) and the
/// dialogue sub-strings (group D); the walk resyncs on unknown opcodes
/// exactly like the reference (they consume nothing).
fn walk_src(data: &[u8], from: usize, base: u64, strings: &mut Vec<FwdString>) -> Result<()> {
    let mut pos = from;
    while pos + 2 <= data.len() {
        let opcode = le16(data, pos)?;
        pos += 2;
        match opcode {
            0x1028 | 0x1888 | 0xC000..=0xC005 => {
                // setting strings (editable): INFO + tag + len + bytes
                let (s, start, next) = read_ciphered(data, pos)?;
                if let Some((key, bytes)) = s {
                    strings.push(FwdString {
                        offset: base + start as u64,
                        key,
                        bytes,
                    });
                }
                pos = next;
            }
            0x4010 => {
                // @str: INFO + tag; 0x88 -> len + bytes, else info.key-1 raw
                let info = data
                    .get(pos..pos + 5)
                    .ok_or_else(|| bad(pos as u64, "INFO", "EOF"))?;
                let option = le32(data, pos)?;
                let key = get_key(option, info[4]);
                let tag = (*data
                    .get(pos + 5)
                    .ok_or_else(|| bad(pos as u64, "tag byte", "EOF"))?)
                    ^ key;
                pos += 6;
                if tag == 0x88 {
                    let &len = data
                        .get(pos)
                        .ok_or_else(|| bad(pos as u64, "length byte", "EOF"))?;
                    pos += 1 + len as usize;
                } else {
                    let len = info[4].wrapping_sub(1);
                    pos += len as usize;
                }
            }
            0x2F00 | 0x3000 | 0x300F | 0x8180 | 0x1003 | 0x1102 | 0x1112 | 0x1142 | 0x11F0
            | 0x4110 => {
                // consumed but not exported (parse.cpp group C)
                let (_s, _start, next) = read_ciphered(data, pos)?;
                pos = next;
            }
            0x3980 | 0xA180 | 0xA280 => {
                // dialogue: INFO + tag(0x88/0x89) + len + payload with
                // sub-string arrays (0x88/0x89 runs, 0x98 placeholders)
                let info = data
                    .get(pos..pos + 5)
                    .ok_or_else(|| bad(pos as u64, "INFO", "EOF"))?;
                let option = le32(data, pos)?;
                let key = get_key(option, info[4]);
                let mut tag = *data
                    .get(pos + 5)
                    .ok_or_else(|| bad(pos as u64, "tag byte", "EOF"))?;
                tag ^= key;
                pos += 6;
                let len = if tag == 0x88 {
                    let l = (*data
                        .get(pos)
                        .ok_or_else(|| bad(pos as u64, "length byte", "EOF"))?)
                        ^ key;
                    pos += 1;
                    l as usize
                } else if tag == 0x89 {
                    // parse.cpp ciphers the u16 with the same key
                    let lo = (*data
                        .get(pos)
                        .ok_or_else(|| bad(pos as u64, "length u16", "EOF"))?)
                        ^ key;
                    let hi = (*data
                        .get(pos + 1)
                        .ok_or_else(|| bad(pos as u64, "length u16", "EOF"))?)
                        ^ key;
                    pos += 2;
                    ((hi as usize) << 8) | lo as usize
                } else {
                    0
                };
                let payload = data
                    .get(pos..pos + len)
                    .ok_or_else(|| bad(pos as u64, "dialogue payload", "EOF"))?
                    .to_vec();
                pos += len;
                let mut i = 0usize;
                while i < payload.len() {
                    let t = payload[i] ^ key;
                    if t == 0x88 {
                        let sublen = (payload[i + 1] ^ key) as usize;
                        let start = i + 2;
                        if start + sublen > payload.len() {
                            break;
                        }
                        let bytes: Vec<u8> = payload[start..start + sublen]
                            .iter()
                            .map(|b| b ^ key)
                            .collect();
                        strings.push(FwdString {
                            offset: base + (pos - len + start) as u64,
                            key,
                            bytes,
                        });
                        i = start + sublen;
                    } else if t == 0x89 {
                        let sublen = (((payload[i + 2] ^ key) as usize) << 8)
                            | (payload[i + 1] ^ key) as usize;
                        let start = i + 3;
                        if start + sublen > payload.len() {
                            break;
                        }
                        let bytes: Vec<u8> = payload[start..start + sublen]
                            .iter()
                            .map(|b| b ^ key)
                            .collect();
                        strings.push(FwdString {
                            offset: base + (pos - len + start) as u64,
                            key,
                            bytes,
                        });
                        i = start + sublen;
                    } else if t == 0x98 {
                        i += 2; // name placeholder
                    } else {
                        break;
                    }
                }
            }
            0x1010 | 0x1011 | 0x3802 | 0x38FF | 0x3900 | 0x39A0 | 0x39A1 | 0x7100 | 0x7101
            | 0x7102 | 0x7800 | 0x8200 | 0x8201 | 0xA101 | 0xA201 => {
                let &b = data
                    .get(pos)
                    .ok_or_else(|| bad(pos as u64, "operand byte", "EOF"))?;
                pos += 1;
                if b == 0x81 {
                    pos += 2;
                } else if b == 0x80 {
                    pos += 1;
                }
            }
            0xC010..=0xC013 => {
                pos += 2;
            }
            _ => {
                if UNKNOWN_INFO_OPS.contains(&opcode) {
                    // parse.cpp's "unknown" group: INFO + max(info.key, 1)
                    // bytes XOR info.key
                    let info = data
                        .get(pos..pos + 5)
                        .ok_or_else(|| bad(pos as u64, "INFO", "EOF"))?;
                    let len = if info[4] == 0 { 1 } else { info[4] } as usize;
                    pos += 5 + len;
                }
                // Everything else consumes nothing and the walk resyncs
                // (parse.cpp default case).
            }
        }
    }
    Ok(())
}

/// INFO + tag + u8-length ciphered string (groups A and C). Returns the
/// (key, plain bytes), the ciphered payload start and the next position.
type CipheredStr = (Option<(u8, Vec<u8>)>, usize, usize);

fn read_ciphered(data: &[u8], pos: usize) -> Result<CipheredStr> {
    let info = data
        .get(pos..pos + 5)
        .ok_or_else(|| bad(pos as u64, "INFO", "EOF"))?;
    let option = le32(data, pos)?;
    let key = get_key(option, info[4]);
    // The reference asserts tag == 0x88 here (0x89 "rarely appears");
    // the length byte is ciphered with the same key either way.
    let len = (*data
        .get(pos + 6)
        .ok_or_else(|| bad(pos as u64, "length byte", "EOF"))?)
        ^ key;
    let start = pos + 7;
    let bytes = data
        .get(start..start + len as usize)
        .ok_or_else(|| bad(start as u64, "string bytes", "EOF"))?;
    let plain: Vec<u8> = bytes.iter().map(|b| b ^ key).collect();
    Ok((Some((key, plain)), start, start + len as usize))
}

pub struct FamousWriterAdapter;

impl EngineAdapter for FamousWriterAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "famouswriter"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial(
                "arc rebuild (byte-identical empty); src same-size splices only",
            ),
            extract_text: Support::Full,
            required_keys: vec![KeySpec {
                name: "VNFORGE_FAMOUSWRITER_KEY",
                description: "32-hex-char (16-byte) XOR key override for \
arc.fwd; the embedded default key covers the reference game",
                format: KeyFormat::HexBytes,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == b"FmWrARCD" {
            return Some(Detection::certain(
                "famouswriter",
                vec!["magic `FmWrARCD` (arc.fwd) at offset 0".into()],
            ));
        } else if head.as_slice() == b"FmWrSRCD" {
            return Some(Detection::certain(
                "famouswriter",
                vec!["magic `FmWrSRCD` (src.fwd script) at offset 0".into()],
            ));
        }
        None
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if data.starts_with(b"FmWrARCD") {
            let entries = parse_arc(&data)?;
            let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("arc");
            let key = arc_key(ctx.options.get("VNFORGE_FAMOUSWRITER_KEY"));
            let mut files = 0usize;
            let mut total_bytes = 0u64;
            let mut names = Vec::new();
            for (i, e) in entries.iter().enumerate() {
                if e.size == 0 {
                    continue; // folder marker
                }
                let stored = data
                    .get(e.offset as usize..(e.offset + e.size) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
                let mut plain = stored.to_vec();
                for (j, b) in plain.iter_mut().enumerate().take(16) {
                    *b ^= key[j];
                }
                let name = arc_entry_name(stem, i);
                write_entry(output_dir, &name, &plain)?;
                files += 1;
                total_bytes += plain.len() as u64;
                names.push(name);
            }
            Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files,
                total_bytes,
                entry_names: names,
            })
        } else if data.starts_with(b"FmWrSRCD") {
            write_entry(output_dir, "src.fwd", &data)?;
            Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: data.len() as u64,
                entry_names: vec!["src.fwd".into()],
            })
        } else {
            Err(bad(0, "FmWrARCD or FmWrSRCD", "other bytes"))
        }
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if !data.starts_with(b"FmWrSRCD") {
            // arc.fwd entries are opaque blobs (the script layer is src.fwd)
            return Err(VnforgeError::Unsupported {
                engine: "famouswriter",
                op: "extract_text on arc.fwd (the script layer is src.fwd)",
            });
        }
        // The offset table (from byte 32) lists the per-file blocks; the
        // reference tool walks one extracted block at a time, so we do the
        // same (block boundaries can be odd-sized and would desync a single
        // whole-file walk).
        let offsets = parse_src_table(&data)?;
        let mut strings = Vec::new();
        for (i, &start) in offsets.iter().enumerate() {
            let end = offsets.get(i + 1).copied().unwrap_or(data.len() as u64);
            if start >= end || start as usize >= data.len() {
                continue;
            }
            let block = &data[start as usize..end.min(data.len() as u64) as usize];
            let mut block_strings = Vec::new();
            walk_src(block, 0, start, &mut block_strings)?;
            strings.extend(block_strings);
        }
        Ok(strings
            .into_iter()
            .filter(|s| !s.bytes.is_empty())
            .map(|s| TextEntry {
                id: format!("src.fwd@{:#x}", s.offset),
                source: String::from_utf8_lossy(&s.bytes).into_owned(),
                context: Some(format!("string at file offset {:#x}", s.offset)),
                encoding: vnforge_core::TextEncoding::Utf8,
            })
            .collect())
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
        if data.starts_with(b"FmWrARCD") {
            let entries = parse_arc(&data)?;
            // Stored bytes are already XORed with the arc key and are kept
            // verbatim; the key only matters on unpack. The header spans
            // up to the first entry offset (32 bytes in buildarc's FWDHDR).
            let header_end = entries[0].offset as usize;
            let mut out = data[..header_end].to_vec();
            let mut offsets = Vec::with_capacity(entries.len());
            for e in &entries {
                offsets.push(out.len() as u32);
                if e.size > 0 {
                    let stored = data
                        .get(e.offset as usize..(e.offset + e.size) as usize)
                        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
                    out.extend_from_slice(stored);
                }
            }
            let total = out.len() as u32;
            for off in offsets.iter().rev() {
                out.extend_from_slice(&off.to_le_bytes());
            }
            out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
            out.extend_from_slice(&total.to_le_bytes());
            out.push(0);
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
            Ok(())
        } else if data.starts_with(b"FmWrSRCD") {
            // Same-size splices only: length changes would shift the
            // instruction-offset table, whose regenerator the reference
            // ships only as a prebuilt exe.
            let mut out = data.clone();
            let offsets = parse_src_table(&data)?;
            let mut strings = Vec::new();
            for (i, &start) in offsets.iter().enumerate() {
                let end = offsets.get(i + 1).copied().unwrap_or(data.len() as u64);
                if start >= end || start as usize >= data.len() {
                    continue;
                }
                let block = &data[start as usize..end.min(data.len() as u64) as usize];
                let mut block_strings = Vec::new();
                walk_src(block, 0, start, &mut block_strings)?;
                strings.extend(block_strings);
            }
            let mut spliced = 0usize;
            for s in &strings {
                if s.bytes.is_empty() {
                    continue;
                }
                let id = format!("src.fwd@{:#x}", s.offset);
                let Some(new_text) = translations.get(&id) else {
                    continue;
                };
                let new_bytes = new_text.as_bytes();
                if new_bytes.len() != s.bytes.len() {
                    return Err(VnforgeError::Unsupported {
                        engine: "famouswriter",
                        op: "src.fwd repack with length-changing text (offset table rebuild not ported)",
                    });
                }
                let at = s.offset as usize;
                if at + new_bytes.len() > out.len() {
                    return Err(VnforgeError::engine(
                        "famouswriter",
                        "string offset out of range",
                    ));
                }
                for (i, b) in new_bytes.iter().enumerate() {
                    out[at + i] = b ^ s.key;
                }
                spliced += 1;
            }
            if spliced == 0 {
                // Nothing matched: rebuild not required, byte-identical copy.
                std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
                return Ok(());
            }
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
            Ok(())
        } else {
            Err(bad(0, "FmWrARCD or FmWrSRCD", "other bytes"))
        }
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
    fn parse_and_unpack_arc() {
        std::env::remove_var("VNFORGE_FAMOUSWRITER_KEY");
        let dir = tempfile::tempdir().unwrap();
        let rep = FamousWriterAdapter
            .unpack(&fixture("famouswriter.fwd"), dir.path())
            .unwrap();
        // 3 non-empty entries (the folder marker is skipped)
        assert_eq!(rep.files, 3);
        assert_eq!(rep.entry_names[0], "famouswriter#0000");
        let e0 = std::fs::read(dir.path().join("famouswriter#0000")).unwrap();
        assert_eq!(
            e0,
            b"scripts/scenario blob - free content padding padding".repeat(2)
        );
        let e3 = std::fs::read(dir.path().join("famouswriter#0003")).unwrap();
        assert_eq!(e3, b"tiny sound entry");
    }

    #[test]
    fn corrupt_arc_errors_typed() {
        let data = std::fs::read(fixture("famouswriter.fwd")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_arc(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        // totalsize mismatch
        let mut bad_total = data.clone();
        bad_total[data.len() - 5..data.len() - 1].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            parse_arc(&bad_total),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("famouswriter.fwd")).unwrap();
        assert_eq!(det.engine, "famouswriter");
        assert_eq!(det.confidence, 1.0);
        let det2 = reg.detect(&fixture("src.fwd")).unwrap();
        assert_eq!(det2.engine, "famouswriter");
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = FamousWriterAdapter
            .extract_text(&fixture("src.fwd"))
            .unwrap();
        let texts: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(texts.contains(&"学園ハンサムもどき"), "{texts:?}");
        assert!(texts.contains(&"テスト作者"));
        assert!(texts.contains(&"これは"));
        assert!(texts.contains(&"テストダイアログです。"));
        assert!(texts.contains(&"長い文は 0x89 プレフィックス。"));
        // group C (chapter) is consumed but not exported (parse.cpp behavior)
        assert!(!texts.contains(&"第一章"));
        assert_eq!(entries[0].encoding, vnforge_core::TextEncoding::Utf8);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["famouswriter.fwd", "src.fwd"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.fwd");
            FamousWriterAdapter
                .repack(&fixture(name), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(name)).unwrap(),
                std::fs::read(out).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn arc_rebuild_reparses() {
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.fwd");
        FamousWriterAdapter
            .repack(&fixture("famouswriter.fwd"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let entries = parse_arc(&rebuilt).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[2].size, 0); // folder marker preserved
                                        // byte-identical when nothing changed (rebuild is deterministic)
        assert_eq!(rebuilt, std::fs::read(fixture("famouswriter.fwd")).unwrap());
    }

    #[test]
    fn src_same_size_splice_works() {
        let entries = FamousWriterAdapter
            .extract_text(&fixture("src.fwd"))
            .unwrap();
        let target = entries
            .iter()
            .find(|e| e.source == "これは")
            .unwrap()
            .id
            .clone();
        let mut map = TranslationMap::new();
        map.insert(target.clone(), "コレは".to_string()); // 3 bytes, same len
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.fwd");
        FamousWriterAdapter
            .repack(&fixture("src.fwd"), &map, &out)
            .unwrap();
        let reloaded = FamousWriterAdapter.extract_text(&out).unwrap();
        assert!(reloaded.iter().any(|e| e.source == "コレは"));
        // length-changing splice is typed-Unsupported
        let mut map2 = TranslationMap::new();
        map2.insert(target, "むりむり長い文字列".to_string());
        let err = FamousWriterAdapter
            .repack(&fixture("src.fwd"), &map2, &dir.path().join("x.fwd"))
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
    }
}
