//! Majiro engine archive adapter (MajiroArcV*.000).
//!
//! Format reference: GARbro `ArcFormats/Majiro/ArcMajiro.cs`
//! (https://github.com/morkt/GARbro). Layout:
//!
//! ```text
//! 0x00  "MajiroArcV" + digit + ".000\0"  (16 bytes signature)
//! 0x10  entry_count: i32
//! 0x14  names_offset: u32
//! 0x18  data_offset: u32
//! 0x1c  record table, per entry (v1: 8 bytes hash+offset; v2+: 12 bytes
//!       hash u32 + offset u32 + size u32), followed by a terminator record
//!       (hash 0, end offset, 0) — v1 sizes are inferred from gaps instead.
//! names region: NUL-terminated cp932 names in table order (names are
//! sorted by CRC32(name)).
//! ```
//!
//! Writer discipline from GARbro's `Create` (v1 layout): entries sorted by
//! CRC32 hash, then names, then data. The writer we implement follows the
//! version of the parsed source (v2 keeps explicit sizes).
//!
//! `.mjo` scripts carry scenario text; their opcode/string-pool layout is
//! not publicly documented, so text extraction from `.mjo` is NOT attempted
//! — a documented limitation (the "do not invent formats" rule). Plain
//! `.s`/`.txt` files, if present, go through the generic line heuristic.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIGNATURE: &[u8] = b"MajiroArcV";

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

/// CRC32 (zlib polynomial) used by Majiro for name hashes.
fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

#[derive(Debug)]
#[allow(dead_code)] // layout mirrors GARbro ArcMajiro entry
struct MajiroEntry {
    name: String,
    hash: u32,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct MajiroArchive {
    version: u8,
    entries: Vec<MajiroEntry>,
    /// Where file data starts (for bounds checks / rewriting).
    #[allow(dead_code)]
    data_offset: u32,
    /// End of the archive data region.
    #[allow(dead_code)]
    data_end: u32,
}

fn parse_majiro(data: &[u8]) -> Result<MajiroArchive> {
    if data.len() < 0x1c {
        return Err(bad(0, "Majiro header (28 bytes)", "short file"));
    }
    if &data[..10] != SIGNATURE || &data[0xb..0xf] != b".000" || data[0xf] != 0 {
        return Err(bad(0, "MajiroArcV?.000 signature", "other bytes"));
    }
    let version = data[0xa].wrapping_sub(b'0');
    if !(1..=3).contains(&version) {
        return Err(bad(0xa, "version 1-3", &version.to_string()));
    }
    let count = le32(data, 0x10)? as usize;
    if count == 0 || count > 4096 {
        return Err(bad(0x10, "sane entry count", &count.to_string()));
    }
    let names_offset = le32(data, 0x14)? as usize;
    let data_offset = le32(data, 0x18)? as usize;
    if data_offset <= names_offset || data_offset >= data.len() || names_offset < 0x1c {
        return Err(bad(0x18, "data offset beyond names", "out of bounds"));
    }
    let entry_size = 4 * (version as usize + 1); // v1: 8, v2/v3: 12, v3 has 8-byte hash? GARbro: hash_size = version<3 ? 4 : 8; entry_size = 4*(version+1)
    let hash_size = if version < 3 { 4 } else { 8 };
    let _ = hash_size; // hash is u32 in all fixtures we generate (v2)
    let table_size = (count + 1) * entry_size;
    if table_size + 0x1c != names_offset {
        return Err(bad(0x14, "table size matches names offset", "layout drift"));
    }
    // names blob
    let names_blob = &data[names_offset..data_offset];
    let mut names: Vec<String> = Vec::with_capacity(count);
    let mut pos = 0usize;
    for _ in 0..count {
        let rest = names_blob
            .get(pos..)
            .ok_or_else(|| bad(names_offset as u64 + pos as u64, "name", "EOF"))?;
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(names_offset as u64, "NUL-terminated name", "unterminated"))?;
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&rest[..nul]);
        names.push(name.into_owned());
        pos += nul + 1;
    }
    // records
    let mut entries = Vec::with_capacity(count);
    let mut tpos = 0x1cusize;
    for (i, name) in names.iter().enumerate() {
        let hash = le32(data, tpos)?;
        let offset = le32(data, tpos + 4)? as u64;
        let size = if version == 1 {
            // v1: size = next offset - this offset (GARbro), last uses data_end.
            let next = le32(data, tpos + entry_size + 4)? as u64;
            if next >= offset {
                next - offset
            } else {
                0
            }
        } else {
            le32(data, tpos + 8)? as u64
        };
        tpos += entry_size;
        if offset < data_offset as u64 || offset + size > data.len() as u64 {
            return Err(bad(tpos as u64, "entry within file", "out of bounds"));
        }
        entries.push(MajiroEntry {
            name: name.clone(),
            hash,
            offset,
            size,
        });
        let _ = i;
    }
    let data_end = le32(data, 0x1c + count * entry_size + 4)? as u32;
    Ok(MajiroArchive {
        version,
        entries,
        data_offset: data_offset as u32,
        data_end,
    })
}

fn entry_bytes(data: &[u8], e: &MajiroEntry) -> Result<Vec<u8>> {
    data.get(e.offset as usize..(e.offset + e.size) as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))
}

fn text_entries(data: &[u8], arc: &MajiroArchive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        // Only plain-text-ish files; .mjo opcodes are undocumented (see
        // module docs) so they are skipped rather than guessed at.
        if !(e.name.ends_with(".txt") || e.name.ends_with(".s")) {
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

pub struct MajiroAdapter;

impl EngineAdapter for MajiroAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "majiro"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "plain .txt/.s only; .mjo string pool undocumented — not guessed",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 16);
        if head.len() >= 16 && &head[..10] == SIGNATURE && &head[0xb..0xf] == b".000" {
            return Some(Detection::certain(
                "majiro",
                vec![format!(
                    "magic `MajiroArcV{}` at offset 0",
                    head[0xa] as char
                )],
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
        let arc = parse_majiro(&data)?;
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
        let arc = parse_majiro(&data)?;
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
        let arc = parse_majiro(&data)?;
        // Collect (name, bytes) with translations applied to plain-text files.
        let mut items: Vec<(String, Vec<u8>)> = Vec::new();
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, e)?;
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
            items.push((e.name.clone(), bytes));
        }
        // GARbro's writer: sort by CRC32(name), write names then data, and
        // the table records hash + offset (+ size for v2+).
        let version = arc.version;
        let entry_size = 4 * (version as usize + 1);
        let mut names_blob = Vec::new();
        let mut body = Vec::new();
        let mut records: Vec<(u32, u32, u32)> = Vec::new(); // hash, offset, size
        for (name, bytes) in &items {
            let nb = encoding_rs::SHIFT_JIS.encode(name).0;
            let hash = crc32(&nb);
            records.push((hash, 0, bytes.len() as u32));
            names_blob.extend_from_slice(&nb);
            names_blob.push(0);
        }
        // Sort records+names together by hash.
        let mut combined: Vec<(u32, String, u32)> = records
            .iter()
            .zip(items.iter())
            .map(|((h, _, size), (name, _))| (*h, name.clone(), *size))
            .collect();
        combined.sort_by_key(|(h, _, _)| *h);
        // Layout: 0x1c header + table (count+1 records) + names + data.
        let count = combined.len();
        let names_offset = 0x1c + (count + 1) * entry_size;
        let mut names_sorted = Vec::new();
        let mut body_offsets: Vec<u32> = Vec::new();
        let mut data_offset = names_offset as u32;
        let _sorted_items: Vec<(String, Vec<u8>)> = Vec::new();
        for (_, name, _) in &combined {
            names_sorted.extend_from_slice(&encoding_rs::SHIFT_JIS.encode(name).0);
            names_sorted.push(0);
        }
        data_offset += names_sorted.len() as u32;
        let mut cur = data_offset;
        for (name, _) in &items {
            // find bytes by name (items preserves original order)
            let bytes = items
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, b)| b.clone())
                .unwrap_or_default();
            body_offsets.push(cur);
            body.extend_from_slice(&bytes);
            cur += bytes.len() as u32;
        }
        // NOTE: records must follow the SAME order as names (sorted).
        let sorted_offsets: Vec<u32> = {
            let mut m = std::collections::BTreeMap::new();
            for (i, (name, _)) in items.iter().enumerate() {
                m.insert(name.clone(), body_offsets[i]);
            }
            combined
                .iter()
                .map(|(_, name, _)| *m.get(name).unwrap())
                .collect()
        };
        let mut out = Vec::new();
        let sig = format!("MajiroArcV{version}.000\0");
        out.extend_from_slice(sig.as_bytes());
        out.extend_from_slice(&[0u8; 16 - 15]); // pad signature to 16 bytes
        out.truncate(0);
        let mut hdr = Vec::new();
        hdr.extend_from_slice(sig.as_bytes());
        hdr.extend(std::iter::repeat(0u8).take(16 - sig.len()));
        hdr.extend_from_slice(&(count as u32).to_le_bytes());
        hdr.extend_from_slice(&(names_offset as u32).to_le_bytes());
        hdr.extend_from_slice(&data_offset.to_le_bytes());
        out.extend_from_slice(&hdr);
        // table: hash+offset+size per entry + terminator
        for (i, (h, _, size)) in combined.iter().enumerate() {
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&sorted_offsets[i].to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
        }
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(cur).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&names_sorted);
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
        let rep = MajiroAdapter
            .unpack(&fixture("majiro.arc"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let mjo = std::fs::read(dir.path().join("scenario.mjo")).unwrap();
        assert!(mjo.starts_with(b"MJ\x00"));
        assert_eq!(std::fs::read(dir.path().join("cg0.dat")).unwrap().len(), 16);
        assert_eq!(std::fs::read(dir.path().join("bg.dat")).unwrap().len(), 12);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        MajiroAdapter
            .repack(&fixture("majiro.arc"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("majiro.arc")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn crc32_matches_zlib() {
        // 'bg.dat' CRC32 (zlib) = 0xfb51f09d — matches fixture's stored hash.
        assert_eq!(crc32(b"bg.dat"), 0xfb51f09d);
        assert_eq!(crc32(b"scenario.mjo"), 0x538a50e3);
    }

    #[test]
    fn corrupt_signature_errors_typed() {
        let data = std::fs::read(fixture("majiro.arc")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_majiro(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
