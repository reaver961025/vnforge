//! Key/PAK archive adapter (GARbro `ArcFormats/Key/ArcPAK.cs`) — the
//! container behind Siglus `Scene.pck` and RealLive `gameexe.dat`-family
//! files.
//!
//! Layout:
//! ```text
//! 0x00  data_offset: u32   (block-aligned)
//! 0x04  count: i32
//! 0x0C  block_size: u32
//! 0x21  flags: u8         (bit 1: index carries names)
//! 0x24  index region until data_offset:
//!         [names_offset: u32]  (only when flags & 2, precedes the table)
//!         count entries: offset_in_blocks u32 + size u32
//! names region at names_offset: NUL-terminated UTF-8 strings
//! ```
//! GARbro locates the entry table by scanning the index region for the
//! first u32 equal to `data_offset / block_size`; this adapter mirrors
//! that scan. Names default to `NNNNN` when the flag is clear.

use std::path::Path;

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

#[derive(Debug)]
struct PakEntry {
    name: String,
    offset: u32,
    size: u32,
}

#[derive(Debug)]
struct PakArc {
    entries: Vec<PakEntry>,
}

fn parse_pak(data: &[u8]) -> Result<PakArc> {
    if data.len() < 0x24 {
        return Err(bad(0, "PAK header (0x24 bytes)", "short file"));
    }
    let data_offset = le32(data, 0)?;
    let count = le32(data, 4)? as i64;
    let block_size = le32(data, 0xC)?;
    if data_offset <= 0x24 || data_offset as usize >= data.len() {
        return Err(bad(0, "data offset within file", "out of bounds"));
    }
    if count <= 0 || count > 0x100000 {
        return Err(bad(4, "sane entry count", &count.to_string()));
    }
    if block_size == 0 {
        return Err(bad(0xC, "non-zero block size", "0"));
    }
    if data_offset % block_size != 0 {
        return Err(bad(0, "data offset block-aligned", "unaligned"));
    }
    let first_offset = data_offset / block_size;
    // Scan the index region for the table start (GARbro loop).
    let mut index_offset = 0x24usize;
    let mut found = false;
    while index_offset < data_offset as usize {
        if le32(data, index_offset)? == first_offset {
            found = true;
            break;
        }
        index_offset += 4;
    }
    if !found {
        return Err(bad(0x24, "index table in index region", "not found"));
    }
    let flags = data[0x21];
    let names: Vec<String> = if flags & 2 != 0 {
        let names_offset = le32(data, index_offset - 4)? as usize;
        let mut out = Vec::with_capacity(count as usize);
        let mut p = names_offset;
        for _ in 0..count {
            let seg = data
                .get(p..)
                .ok_or_else(|| bad(p as u64, "name region", "EOF"))?;
            let nul = seg
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(|| bad(p as u64, "NUL-terminated name", "unterminated"))?;
            out.push(String::from_utf8_lossy(&seg[..nul]).into_owned());
            p += nul + 1;
        }
        out
    } else {
        (0..count).map(|i| format!("{:05}", i)).collect()
    };
    let mut entries = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let p = index_offset + i * 8;
        let offset_blocks = le32(data, p)?;
        let size = le32(data, p + 4)?;
        let offset = offset_blocks.wrapping_mul(block_size);
        if offset as u64 + size as u64 > data.len() as u64 {
            return Err(bad(p as u64, "entry within file", "out of bounds"));
        }
        entries.push(PakEntry {
            name: names[i].clone(),
            offset,
            size,
        });
    }
    if entries.is_empty() {
        return Err(bad(4, "at least one entry", "empty"));
    }
    Ok(PakArc { entries })
}

fn entry_bytes(data: &[u8], e: &PakEntry) -> Result<Vec<u8>> {
    data.get(e.offset as usize..(e.offset + e.size) as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(e.offset as u64, "entry slice", "out of bounds"))
}

fn text_entries(data: &[u8], arc: &PakArc) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = entry_bytes(data, e)?;
        // Siglus text blobs are UTF-16LE in practice; fall back to cp932.
        let (text, enc) = if bytes.len() % 2 == 0 && bytes.len() > 1 && bytes[0] == 0 {
            let (t, _, _) = encoding_rs::UTF_16LE.decode(&bytes);
            (t.into_owned(), TextEncoding::Utf16Le)
        } else {
            let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
            (t.into_owned(), TextEncoding::ShiftJis)
        };
        for (i, line) in text.lines().enumerate() {
            if line.contains('「') || line.contains('。') || line.contains('、') {
                out.push(TextEntry {
                    id: format!("{}:{}", e.name, i + 1),
                    source: line.to_string(),
                    context: Some(format!("line {} in {}", i + 1, e.name)),
                    encoding: enc,
                });
            }
        }
    }
    Ok(out)
}

pub struct KeyPakAdapter;

impl EngineAdapter for KeyPakAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "keypak"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial("plain .txt only (UTF-16LE/SJIS sniff)"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No file magic; validate the header structurally (GARbro
        // Signature=0 with ReadInt32-based validation in TryOpen).
        let head = vnforge_core::probe_prefix(path, 0x24);
        if head.len() < 0x24 {
            return None;
        }
        let data_offset = u32::from_le_bytes(head[0..4].try_into().unwrap());
        let count = u32::from_le_bytes(head[4..8].try_into().unwrap());
        let block_size = u32::from_le_bytes(head[0xC..0x10].try_into().unwrap());
        if count == 0 || count > 0x100000 || block_size == 0 {
            return None;
        }
        if data_offset <= 0x24 || data_offset % block_size != 0 {
            return None;
        }
        Some(Detection::heuristic(
            "keypak",
            0.4,
            vec![format!(
                "block-aligned PAK header: {} entries, block_size {}, data at {}",
                count, block_size, data_offset
            )],
        ))
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_pak(&data)?;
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
        let arc = parse_pak(&data)?;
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
        let arc = parse_pak(&data)?;
        // Rebuild: header fields preserved; entries re-emitted
        // block-aligned with patched index; .txt translations applied.
        let block_size = le32(&data, 0xC)?;
        let flags = data[0x21];
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, e)?;
            if e.name.ends_with(".txt") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let utf16 = bytes.len() % 2 == 0 && bytes.len() > 1 && bytes[0] == 0;
                    let (text, enc) = if utf16 {
                        let (t, _, _) = encoding_rs::UTF_16LE.decode(&bytes);
                        (t.into_owned(), TextEncoding::Utf16Le)
                    } else {
                        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
                        (t.into_owned(), TextEncoding::ShiftJis)
                    };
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
                        bytes = enc.encode(&lines.join("\n"));
                    }
                }
            }
            blobs.push(bytes);
        }
        // Build with names region when the original had names.
        let names_region: Vec<u8> = if flags & 2 != 0 {
            let mut n = Vec::new();
            for e in &arc.entries {
                n.extend_from_slice(e.name.as_bytes());
                n.push(0);
            }
            n
        } else {
            Vec::new()
        };
        let mut index_len = 8 * arc.entries.len();
        if flags & 2 != 0 {
            index_len += 4 + names_region.len();
        }
        let block_size = block_size as usize;
        let mut data_offset: usize = 0x24 + index_len;
        if data_offset % block_size != 0 {
            data_offset += block_size - (data_offset % block_size);
        }
        let mut out = data[..0x21].to_vec();
        // flags byte at 0x21 then 2 bytes padding to 0x24 (GARbro reads
        // only the flag; preserve remaining 0x22..0x24 from source).
        out.extend_from_slice(&data[0x21..0x24]);
        out[0..4].copy_from_slice(&(data_offset as u32).to_le_bytes());
        if flags & 2 != 0 {
            out.extend_from_slice(&((0x24 + 4) as u32).to_le_bytes()); // names offset (patched below)
        }
        // NOTE: rebuild replaces the count at 0x24..+4 (already there);
        // write the table (offset_in_blocks, size) after the names block.
        let mut body = Vec::new();
        let mut rel = data_offset;
        let mut table = Vec::new();
        for blob in &blobs {
            table.extend_from_slice(&((rel / block_size) as u32).to_le_bytes());
            table.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            rel += blob.len();
            if rel % block_size != 0 {
                rel += block_size - (rel % block_size);
            }
            body.extend_from_slice(blob);
            // pad to block
            let pad = (block_size - body.len() % block_size) % block_size;
            body.extend(std::iter::repeat(0u8).take(pad));
        }
        out.extend_from_slice(&names_region);
        out.extend_from_slice(&table);
        // pad to data_offset
        while out.len() < data_offset as usize {
            out.push(0);
        }
        out.extend_from_slice(&body);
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
        let rep = KeyPakAdapter
            .unpack(&fixture("key.pak"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let scene = std::fs::read(dir.path().join("scene.dat")).unwrap();
        assert_eq!(scene, b"SIGLUS-scene-payload");
        let bg = std::fs::read(dir.path().join("bg01.dat")).unwrap();
        assert_eq!(bg, b"\x89PAK-bg");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pak");
        KeyPakAdapter
            .repack(&fixture("key.pak"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("key.pak")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_header_errors_typed() {
        let data = std::fs::read(fixture("key.pak")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = 0xFF; // data_offset insane
        let err = parse_pak(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
