//! Escude engine adapter (`ESC-ARC2` `.BIN` archives).
//!
//! Port of TheVNConnoisseur/Bincude (MIT): `Bin.cs` + `Helper.cs`. Layout:
//!
//! ```text
//! 0x00  "ESC-ARC2" (8 bytes; "ESC-ARC1" exists in old titles but the
//!       reference explicitly refuses it — so do we, typed)
//! 0x08  u32 XOR seed
//! 0x0C  u32 file_count (obfuscated) · u32 names_len (obfuscated)
//! 0x14  count × 12-byte metadata records (obfuscated):
//!         name offset (relative to the names region) · contents offset
//!         (absolute) · file size (contents are NUL-terminated; the size
//!         includes the terminator)
//!       names region (CP932, NUL-separated, folder paths included) ·
//!       contents (each NUL-terminated)
//! ```
//! Obfuscation (aluigi-style keystream, `Bin.NextKey`): every consumed u32
//! key = seed ^= 0x65AC9365, then seed ^= (((seed>>1)^seed)>>3) ^
//! (((seed<<1)^seed)<<3) (wrapping u32). `Decrypt` XORs whole dwords and
//! falls back to the low key byte for a trailing partial word.
//!
//! Some entries are "ACP" compressed: `acp\0` magic, u32 BIG-endIAN
//! uncompressed size, then an MSB-first LZW stream (9-bit codes growing to
//! 24, 0x100 = EOF, 0x101 = widen, 0x102 = reset, a 0x8900-entry offset
//! dictionary, overlapped copies) — ported from `Helper.LZW_Uncompresss`.
//!
//! No script-text layer: Bincude stops at the container (EscudeEditor, a
//! different tool, owns the script layer) — documented limitation. Repack:
//! empty map ⇒ byte-identical copy; rebuild re-derives the keystream from
//! the original seed and keeps names + contents verbatim.

use std::path::Path;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEntry, TranslationMap, UnpackReport,
    VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIGNATURE_V2: &[u8; 8] = b"ESC-ARC2";
const SIGNATURE_V1: &[u8; 8] = b"ESC-ARC1";
const HEADER_LEN: usize = 0x14;
const ACP_MAGIC: &[u8; 4] = b"acp\x00";

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

/// `Bin.NextKey`: mutate the seed and return it.
fn next_key(seed: &mut u32) -> u32 {
    *seed ^= 0x65AC_9365;
    *seed ^= (((*seed >> 1) ^ *seed) >> 3) ^ (((*seed << 1) ^ *seed) << 3);
    *seed
}

/// `Bin.Decrypt` XOR layer (self-inverse per word position).
fn decrypt_xor(data: &mut [u8], seed: &mut u32) {
    for chunk in data.chunks_exact_mut(4) {
        let key = next_key(seed);
        let dw = u32::from_le_bytes(chunk.try_into().unwrap()) ^ key;
        chunk.copy_from_slice(&dw.to_le_bytes());
    }
    let full_words = data.len() / 4 * 4;
    for b in &mut data[full_words..] {
        let key = next_key(seed) & 0xFF;
        *b ^= key as u8;
    }
}

// ---------------------------------------------------------------------------
// ACP / LZW (Helper.cs LZW_Uncompresss)

struct MsbBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    avail: u32,
}

impl<'a> MsbBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            avail: 0,
        }
    }

    /// `ReadBits` returns -1 at end of stream; we mirror that with None.
    fn read(&mut self, count: u32) -> Option<u32> {
        while self.avail < count {
            if self.pos >= self.data.len() {
                return None;
            }
            let b = self.data[self.pos];
            self.pos += 1;
            self.buf = (self.buf << 8) | b as u32;
            self.avail += 8;
        }
        self.avail -= count;
        Some((self.buf >> self.avail) & ((1u32 << count) - 1))
    }
}

/// Overlapped copy exactly like `Helper.CopyOverlapped` (the destination
/// may overlap the source region).
fn copy_overlapped(data: &mut [u8], mut src: usize, mut dst: usize, mut count: usize) -> Result<()> {
    if dst > src {
        while count > 0 {
            let step = std::cmp::min(dst - src, count);
            if src + step > data.len() || dst + step > data.len() {
                return Err(VnforgeError::engine("escude", "lzss copy out of bounds"));
            }
            data.copy_within(src..src + step, dst);
            src += step;
            dst += step;
            count -= step;
        }
    } else if dst + count > data.len() || src + count > data.len() {
        return Err(VnforgeError::engine("escude", "lzss copy out of bounds"));
    } else {
        data.copy_within(src..src + count, dst);
    }
    Ok(())
}

fn lzw_uncompress(compressed: &[u8], final_size: usize) -> Result<Vec<u8>> {
    let mut reader = MsbBitReader::new(compressed);
    let mut out = vec![0u8; final_size];
    let mut dict = [0usize; 0x8900];
    let mut token_width = 9u32;
    let mut dict_offset = 0usize;
    let mut destination = 0usize;
    while destination < final_size {
        let token = reader
            .read(token_width)
            .ok_or_else(|| bad(0, "lzw token", "end of stream"))?;
        match token {
            0x100 => break,                        // end of input
            0x101 => {                             // widen
                token_width += 1;
                if token_width > 24 {
                    return Err(bad(0, "lzw width <= 24 bits", token_width.to_string()));
                }
            }
            0x102 => {                             // reset dictionary
                token_width = 9;
                dict_offset = 0;
            }
            _ => {
                if dict_offset >= dict.len() {
                    return Err(bad(0, "lzw dictionary", "overflow"));
                }
                dict[dict_offset] = destination;
                dict_offset += 1;
                if token < 0x100 {
                    out[destination] = token as u8;
                    destination += 1;
                } else {
                    let index = (token - 0x103) as usize;
                    if index + 1 >= dict_offset {
                        // Referencing the entry created by the very token
                        // being resolved: the reference throws in the C#
                        // (Count goes negative); we make it a typed error.
                        return Err(bad(0, "lzw back-reference with an end marker", "self-reference"));
                    }
                    let src = dict[index];
                    let end = dict[index + 1];
                    let count = std::cmp::min(final_size - destination, end - src + 1);
                    if count == 0 || src >= final_size {
                        return Err(bad(0, "lzw reference", "invalid range"));
                    }
                    copy_overlapped(&mut out, src, destination, count)?;
                    destination += count;
                }
            }
        }
    }
    if destination != final_size {
        return Err(bad(
            0,
            format!("lzw output of {final_size} bytes"),
            format!("{destination} bytes"),
        ));
    }
    Ok(out)
}

/// `Bin.UnpackACP`: pass through non-ACP payloads, else LZW-decompress.
fn unpack_acp(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() < 8 || &payload[..4] != ACP_MAGIC {
        return Ok(payload.to_vec());
    }
    let size = u32::from_be_bytes(payload[4..8].try_into().unwrap()) as usize;
    lzw_uncompress(&payload[8..], size)
}

// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct BinEntry {
    name: String,
    /// Offset of the name inside the names region (verbatim on rebuild).
    name_off: usize,
    contents_offset: usize,
    contents_size: usize,
}

#[derive(Debug)]
struct BinArchive {
    seed: u32,
    entries: Vec<BinEntry>,
}

fn parse_bin(data: &[u8]) -> Result<BinArchive> {
    if data.len() < HEADER_LEN {
        return Err(bad(0, "ESC-ARC2 header", "short file"));
    }
    if &data[..8] == SIGNATURE_V1 {
        // The reference refuses v1 explicitly ("Version 1 .BIN files are
        // not supported").
        return Err(VnforgeError::Unsupported {
            engine: "escude",
            op: "unpack",
        });
    }
    if &data[..8] != SIGNATURE_V2 {
        return Err(bad(0, "ESC-ARC2", "other bytes"));
    }
    let mut seed = le32(data, 8)?;
    let count = le32(data, 0x0C)? ^ next_key(&mut seed);
    let names_len = le32(data, 0x10)? ^ next_key(&mut seed);
    let count = count as usize;
    let names_len = names_len as usize;
    if count > 100_000 {
        return Err(bad(0x0C, "sane entry count", count.to_string()));
    }
    let meta_len = count
        .checked_mul(12)
        .ok_or_else(|| VnforgeError::engine("escude", "metadata size overflow"))?;
    let names_start = HEADER_LEN
        .checked_add(meta_len)
        .ok_or_else(|| VnforgeError::engine("escude", "offset overflow"))?;
    if names_start + names_len > data.len() {
        return Err(bad(
            0x10,
            "names region within file",
            format!("{names_len} bytes"),
        ));
    }
    let mut meta = data[HEADER_LEN..names_start].to_vec();
    decrypt_xor(&mut meta, &mut seed);
    let names = &data[names_start..names_start + names_len];

    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = i * 12;
        let name_off = u32::from_le_bytes(meta[base..base + 4].try_into().unwrap()) as usize;
        let contents_offset =
            u32::from_le_bytes(meta[base + 4..base + 8].try_into().unwrap()) as usize;
        let contents_size =
            u32::from_le_bytes(meta[base + 8..base + 12].try_into().unwrap()) as usize;
        if name_off > names.len() {
            return Err(bad(
                (HEADER_LEN + base) as u64,
                "name offset within names region",
                name_off.to_string(),
            ));
        }
        let name_bytes: Vec<u8> = names[name_off..]
            .iter()
            .copied()
            .take_while(|&b| b != 0)
            .collect();
        let name = vnforge_core::TextEncoding::ShiftJis.decode(&name_bytes);
        if contents_offset + contents_size > data.len() {
            return Err(bad(
                (HEADER_LEN + base + 4) as u64,
                "entry within file",
                format!("offset {contents_offset}, size {contents_size}"),
            ));
        }
        entries.push(BinEntry {
            name,
            name_off,
            contents_offset,
            contents_size,
        });
    }
    Ok(BinArchive {
        seed: le32(data, 8)?,
        entries,
    })
}

/// Stored (on-disk) contents of an entry, terminator included.
fn stored_contents<'a>(data: &'a [u8], e: &BinEntry) -> Result<&'a [u8]> {
    data.get(e.contents_offset..e.contents_offset + e.contents_size).ok_or_else(|| {
        bad(
            e.contents_offset as u64,
            "entry within file bounds",
            "out of range",
        )
    })
}

/// Uncompressed contents (ACP-decoded when applicable, terminator kept for
/// raw entries like the reference's output files).
fn entry_contents(data: &[u8], e: &BinEntry) -> Result<Vec<u8>> {
    unpack_acp(stored_contents(data, e)?)
}

// ---------------------------------------------------------------------------

pub struct EscudeAdapter;

impl EngineAdapter for EscudeAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "escude"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == SIGNATURE_V2 {
            return Some(Detection::certain(
                "escude",
                vec!["magic `ESC-ARC2` at offset 0".into()],
            ));
        }
        if head.as_slice() == SIGNATURE_V1 {
            return Some(Detection::certain(
                "escude",
                vec!["magic `ESC-ARC1` at offset 0 (unsupported variant)".into()],
            ));
        }
        match path.extension().and_then(|e| e.to_str())? {
            "bin" | "BIN" => Some(Detection::heuristic(
                "escude",
                0.2,
                vec!["`.bin` extension (validated on parse)".into()],
            )),
            _ => None,
        }
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_bin(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &arc.entries {
            let contents = entry_contents(&data, e)?;
            write_entry(output_dir, &e.name, &contents)?;
            files += 1;
            total_bytes += contents.len() as u64;
            names.push(e.name.clone());
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: names,
        })
    }

    fn extract_text(&self, _input: &Path) -> Result<Vec<TextEntry>> {
        // The script layer belongs to EscudeEditor (not our cited
        // reference); Bincude documents the container only — so does vnforge.
        tracing::warn!("escude: script text is outside Bincude's reference scope");
        Ok(Vec::new())
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let arc = parse_bin(&data)?;
        // Rebuild per Bin.Compile: signature, original seed, obfuscated
        // count and names_len, metadata (name offsets verbatim, contents
        // offsets recomputed), then the names and contents regions
        // verbatim — there is no text layer, so contents never change.
        let names_start = HEADER_LEN + arc.entries.len() * 12;
        let contents_total: usize = arc.entries.iter().map(|e| e.contents_size).sum();
        let names_len = data
            .len()
            .checked_sub(names_start)
            .and_then(|v| v.checked_sub(contents_total))
            .ok_or_else(|| VnforgeError::engine("escude", "region size underflow"))?;
        let mut seed = arc.seed;
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(SIGNATURE_V2);
        out.extend_from_slice(&arc.seed.to_le_bytes());
        out.extend_from_slice(&((arc.entries.len() as u32) ^ next_key(&mut seed)).to_le_bytes());
        out.extend_from_slice(&((names_len as u32) ^ next_key(&mut seed)).to_le_bytes());
        let mut cursor = names_start + names_len;
        for e in &arc.entries {
            out.extend_from_slice(&(e.name_off as u32).to_le_bytes());
            out.extend_from_slice(&(cursor as u32).to_le_bytes());
            out.extend_from_slice(&(e.contents_size as u32).to_le_bytes());
            cursor += e.contents_size;
        }
        // The metadata was written plain; obfuscate it with the same
        // keystream position (count + names_len already consumed).
        let meta_start = out.len() - arc.entries.len() * 12;
        let mut meta = out.split_off(meta_start);
        decrypt_xor(&mut meta, &mut seed);
        out.extend_from_slice(&meta);
        out.extend_from_slice(&data[names_start..]);
        // sanity: the recomputed layout must land exactly at the data end
        if out.len() != data.len() {
            return Err(bad(
                0,
                "rebuilt layout to match the original",
                format!("{} vs {} bytes", out.len(), data.len()),
            ));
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
        let rep = EscudeAdapter
            .unpack(&fixture("escude.bin"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let script = std::fs::read(dir.path().join("script/ev01.s")).unwrap();
        assert!(script.starts_with(b"ACP-decoded script: "));
        let raw = std::fs::read(dir.path().join("data/bg01.png")).unwrap();
        assert!(raw.ends_with(b"\x00")); // raw entries keep their terminator
        let _ = std::fs::read(dir.path().join("readme.txt")).unwrap();
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("escude.bin")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_bin(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn version_one_is_typed_unsupported() {
        let mut data = std::fs::read(fixture("escude.bin")).unwrap();
        data[..8].copy_from_slice(SIGNATURE_V1);
        let err = parse_bin(&data).unwrap_err();
        assert!(
            matches!(err, VnforgeError::Unsupported { engine: "escude", .. }),
            "{err}"
        );
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("escude.bin")).unwrap();
        assert_eq!(det.engine, "escude");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        EscudeAdapter
            .repack(&fixture("escude.bin"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("escude.bin")).unwrap(),
            std::fs::read(&out).unwrap()
        );
    }

    #[test]
    fn rebuild_with_nonempty_map_is_byte_identical_layout() {
        // No text layer: the rebuild must reproduce the original bytes
        // even with a non-empty map (nothing to translate).
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        EscudeAdapter
            .repack(&fixture("escude.bin"), &map, &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("escude.bin")).unwrap(),
            std::fs::read(&out).unwrap()
        );
        // And it re-parses with the same entries.
        let rebuilt = std::fs::read(&out).unwrap();
        let arc2 = parse_bin(&rebuilt).unwrap();
        assert_eq!(arc2.entries.len(), 3);
        assert_eq!(arc2.entries[0].name, "script/ev01.s");
    }
}
