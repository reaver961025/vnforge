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
//! Script text layer — port of marcussacana/EscudeEditor `BinScript.cs`
//! (the catalog's reference for Escude BIN scripts; the halfwidth-kana
//! table originates in regomne/chinesize `ACPX/extBin.py`): a script entry
//! starts with `ESCR1_00`, then
//! ```text
//! u32 string_count · u32 offsets[count] (strings-region-relative,
//! recomputed on rebuild) · u32 vm_len + VM bytes · u32 unk ·
//! string_count NUL-terminated CP932 strings in HALF-WIDTH kana
//! ```
//! Extraction maps half-width kana to full-width for display (the
//! reference's `Encoder`), repack maps them back; anything not in the
//! 66-char table passes through unchanged. Repack: empty map ⇒
//! byte-identical copy; rebuild re-derives the keystream from the
//! original seed, keeps names + non-script contents verbatim, and
//! re-stores translated scripts UNCOMPRESSED (Bincude's own Compile
//! discipline — its "fake compressor" is disabled by default).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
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
fn copy_overlapped(
    data: &mut [u8],
    mut src: usize,
    mut dst: usize,
    mut count: usize,
) -> Result<()> {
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
            0x100 => break, // end of input
            0x101 => {
                // widen
                token_width += 1;
                if token_width > 24 {
                    return Err(bad(0, "lzw width <= 24 bits", token_width.to_string()));
                }
            }
            0x102 => {
                // reset dictionary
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
                        return Err(bad(
                            0,
                            "lzw back-reference with an end marker",
                            "self-reference",
                        ));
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
    data.get(e.contents_offset..e.contents_offset + e.contents_size)
        .ok_or_else(|| {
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
// ESCR1_00 script layer (EscudeEditor BinScript.cs port)

const ESCR_SIG: &[u8; 8] = b"ESCR1_00";

/// The halfwidth→fullwidth kana table (66 chars; the third halfwidth char is
/// U+F8F0, a private-use space used by the engine). Anything not in the
/// table passes through unchanged on both directions.
const HALF_GANA: &str = "!?\u{F8F0}\u{FF61}\u{FF62}\u{FF63}\u{FF64}\u{FF65}\u{FF66}\u{FF67}\u{FF68}\u{FF69}\u{FF6A}\u{FF6B}\u{FF6C}\u{FF6D}\u{FF6E}\u{FF6F}\u{FF70}\u{FF71}\u{FF72}\u{FF73}\u{FF74}\u{FF75}\u{FF76}\u{FF77}\u{FF78}\u{FF79}\u{FF7A}\u{FF7B}\u{FF7C}\u{FF7D}\u{FF7E}\u{FF7F}\u{FF80}\u{FF81}\u{FF82}\u{FF83}\u{FF84}\u{FF85}\u{FF86}\u{FF87}\u{FF88}\u{FF89}\u{FF8A}\u{FF8B}\u{FF8C}\u{FF8D}\u{FF8E}\u{FF8F}\u{FF90}\u{FF91}\u{FF92}\u{FF93}\u{FF94}\u{FF95}\u{FF96}\u{FF97}\u{FF98}\u{FF99}\u{FF9A}\u{FF9B}\u{FF9C}\u{FF9D}\u{FF9E}\u{FF9F}";
const FULL_GANA: &str = "！？　。「」、…をぁぃぅぇぉゃゅょっーあいうえおかきくけこさしすせそたちつてとなにぬねのはひふへほまみむめもやゆよらりるれろわん゛゜";

fn half_to_full(s: &str) -> String {
    s.chars()
        .map(|c| {
            for (i, h) in HALF_GANA.chars().enumerate() {
                if h == c {
                    return FULL_GANA.chars().nth(i).unwrap_or(c);
                }
            }
            c
        })
        .collect()
}

fn full_to_half(s: &str) -> String {
    s.chars()
        .map(|c| {
            for (i, f) in FULL_GANA.chars().enumerate() {
                if f == c {
                    return HALF_GANA.chars().nth(i).unwrap_or(c);
                }
            }
            c
        })
        .collect()
}

#[derive(Debug)]
struct EscrScript {
    /// Verbatim VM blob (with its u32 length prefix).
    vm: Vec<u8>,
    unk: u32,
    /// Raw (half-width) string bytes without terminators.
    strings: Vec<Vec<u8>>,
}

fn parse_escr(data: &[u8]) -> Result<EscrScript> {
    if data.len() < 8 + 4 {
        return Err(bad(0, "ESCR1_00 header", "short file"));
    }
    if &data[..8] != ESCR_SIG {
        return Err(bad(0, "ESCR1_00", "other bytes"));
    }
    let count = le32(data, 8)? as usize;
    if count > 1_000_000 {
        return Err(bad(8, "sane string count", count.to_string()));
    }
    let mut pos = 12 + count * 4;
    if pos + 4 > data.len() {
        return Err(bad(pos as u64, "offsets region", "truncated"));
    }
    let vm_len = le32(data, pos)? as usize;
    pos += 4;
    let vm_end = pos
        .checked_add(vm_len)
        .ok_or_else(|| VnforgeError::engine("escude", "vm length overflow"))?;
    if vm_end + 4 > data.len() {
        return Err(bad(pos as u64 - 4, "vm within file", "truncated"));
    }
    let vm = data[pos - 4..vm_end].to_vec();
    pos = vm_end;
    let unk = le32(data, pos)?;
    pos += 4;
    let mut strings = Vec::with_capacity(count);
    for _ in 0..count {
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        if pos >= data.len() {
            return Err(bad(start as u64, "NUL-terminated string", "unterminated"));
        }
        strings.push(data[start..pos].to_vec());
        pos += 1;
    }
    Ok(EscrScript { vm, unk, strings })
}

/// Rebuild an ESCR script with translated strings (full→half mapped,
/// offsets recomputed like `BinScript.Export`).
fn rebuild_escr(script: &EscrScript, translated: &dyn Fn(usize) -> Option<String>) -> Vec<u8> {
    let strings: Vec<Vec<u8>> = script
        .strings
        .iter()
        .enumerate()
        .map(|(i, raw)| {
            let orig = vnforge_core::TextEncoding::ShiftJis.decode(raw);
            let new = translated(i).map(|t| half_to_full(&t)).unwrap_or(orig);
            vnforge_core::TextEncoding::ShiftJis.encode(&full_to_half(&new))
        })
        .collect();
    let mut out = Vec::new();
    out.extend_from_slice(ESCR_SIG);
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    let mut offset = 0u32;
    for s in &strings {
        out.extend_from_slice(&offset.to_le_bytes());
        offset += s.len() as u32 + 1;
    }
    out.extend_from_slice(&script.vm);
    out.extend_from_slice(&script.unk.to_le_bytes());
    for s in &strings {
        out.extend_from_slice(s);
        out.push(0);
    }
    out
}

/// Extract TextEntries from one ESCR payload (file = entry name for ids).
fn push_escr_entries(out: &mut Vec<TextEntry>, file: &str, payload: &[u8]) -> Result<()> {
    let script = parse_escr(payload)?;
    for (i, raw) in script.strings.iter().enumerate() {
        if raw.is_empty() {
            continue;
        }
        let text = half_to_full(&vnforge_core::TextEncoding::ShiftJis.decode(raw));
        out.push(TextEntry {
            id: format!("{file}:{i}"),
            source: text,
            context: Some(format!("string {i}")),
            encoding: vnforge_core::TextEncoding::ShiftJis,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------

pub struct EscudeAdapter;

impl EngineAdapter for EscudeAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "escude"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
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

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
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

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse_bin(&data)?;
        let mut out = Vec::new();
        for e in &arc.entries {
            let contents = entry_contents(&data, e)?;
            if contents.len() >= 8 && &contents[..8] == ESCR_SIG {
                push_escr_entries(&mut out, &e.name, &contents)?;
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
        let arc = parse_bin(&data)?;
        // Rebuild per Bin.Compile: signature, original seed, obfuscated
        // count and names_len, metadata (name offsets verbatim, contents
        // offsets + sizes recomputed), then the names region verbatim and
        // the payloads — translated ESCR scripts re-stored uncompressed
        // (Bincude's Compile discipline), everything else verbatim.
        let names_start = HEADER_LEN + arc.entries.len() * 12;
        // Payloads first: ESCR scripts rebuilt, the rest as stored on disk.
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let stored = stored_contents(&data, e)?.to_vec();
            let contents = entry_contents(&data, e)?;
            if contents.len() >= 8 && &contents[..8] == ESCR_SIG {
                let script = parse_escr(&contents)?;
                let file = &e.name;
                let rebuilt = rebuild_escr(&script, &|i| {
                    translations.get(&format!("{file}:{i}")).cloned()
                });
                // Identity check against the DECODED script: raw entries
                // carry a trailing container NUL (strip it), ACP streams
                // do not — untouched entries keep their original stored
                // bytes verbatim.
                let base = if stored.starts_with(ACP_MAGIC) {
                    contents.as_slice()
                } else {
                    contents.strip_suffix(&[0]).unwrap_or(&contents)
                };
                if rebuilt == base {
                    payloads.push(stored);
                } else {
                    let mut blob = rebuilt;
                    blob.push(0); // contents are always NUL-terminated
                    payloads.push(blob); // stored raw (Compile discipline)
                }
            } else {
                payloads.push(stored);
            }
        }
        let contents_total: usize = payloads.iter().map(|p| p.len()).sum();
        let names_len = data
            .len()
            .checked_sub(names_start)
            .and_then(|v| v.checked_sub(arc.entries.iter().map(|e| e.contents_size).sum::<usize>()))
            .ok_or_else(|| VnforgeError::engine("escude", "region size underflow"))?;
        let mut seed = arc.seed;
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(SIGNATURE_V2);
        out.extend_from_slice(&arc.seed.to_le_bytes());
        out.extend_from_slice(&((arc.entries.len() as u32) ^ next_key(&mut seed)).to_le_bytes());
        out.extend_from_slice(&((names_len as u32) ^ next_key(&mut seed)).to_le_bytes());
        let mut cursor = names_start + names_len;
        for (e, blob) in arc.entries.iter().zip(payloads.iter()) {
            out.extend_from_slice(&(e.name_off as u32).to_le_bytes());
            out.extend_from_slice(&(cursor as u32).to_le_bytes());
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            cursor += blob.len();
        }
        // The metadata was written plain; obfuscate it with the same
        // keystream position (count + names_len already consumed).
        let meta_start = out.len() - arc.entries.len() * 12;
        let mut meta = out.split_off(meta_start);
        decrypt_xor(&mut meta, &mut seed);
        out.extend_from_slice(&meta);
        out.extend_from_slice(&data[names_start..names_start + names_len]);
        for blob in &payloads {
            out.extend_from_slice(blob);
        }
        let _ = contents_total;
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
        assert_eq!(rep.files, 4);
        let script = std::fs::read(dir.path().join("script/ev01.s")).unwrap();
        assert!(script.starts_with(b"ESCR1_00"));
        assert!(script.ends_with(b"\x00")); // raw entries keep their terminator
                                            // the ACP entry decodes to a script too
        let acp_script = std::fs::read(dir.path().join("script/ev02.s")).unwrap();
        assert!(acp_script.starts_with(b"ESCR1_00"));
        let raw = std::fs::read(dir.path().join("data/bg01.png")).unwrap();
        assert!(raw.ends_with(b"\x00"));
        let _ = std::fs::read(dir.path().join("readme.txt")).unwrap();
    }

    #[test]
    fn extract_text_finds_escr_dialogue() {
        let entries = EscudeAdapter.extract_text(&fixture("escude.bin")).unwrap();
        // half-width kana mapped to full-width for display
        assert!(entries
            .iter()
            .any(|e| e.source.contains("夜の校舎で、少女は静かに歩いていた。")));
        assert!(entries.iter().any(|e| e.source.contains("ここはどこ")));
        // the ACP-stored script contributes too
        assert!(entries
            .iter()
            .any(|e| e.source.contains("セーブしますか？")));
        assert!(entries.iter().any(|e| e.source == "はい"));
        assert!(entries
            .iter()
            .all(|e| e.id.starts_with("script/ev0") && e.id.contains(".s:")));
    }

    #[test]
    fn translated_escr_roundtrips() {
        let entries = EscudeAdapter.extract_text(&fixture("escude.bin")).unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.source.contains("夜の校舎") {
                map.insert(e.id.clone(), "The night school, she walked quietly.".into());
            }
            if e.source.contains("セーブしますか") {
                map.insert(e.id.clone(), "Save the game?".into());
            }
        }
        assert!(!map.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.bin");
        EscudeAdapter
            .repack(&fixture("escude.bin"), &map, &out)
            .unwrap();
        let rebuilt = EscudeAdapter.extract_text(&out).unwrap();
        let m = rebuilt
            .iter()
            .find(|e| e.source.contains("night school"))
            .unwrap();
        let _ = m;
        // the ACP entry was re-stored raw (Compile discipline) and
        // re-parses; the display mapping turns ASCII `?` into `？`
        // (the reference's Encoder does the same)
        assert!(rebuilt
            .iter()
            .any(|e| e.source.starts_with("Save the game") && e.source.ends_with("？")));
        // untranslated strings survive (kana still mapped)
        assert!(rebuilt.iter().any(|e| e.source == "はい"));
        let bin2 = parse_bin(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(bin2.entries.len(), 4);
        // the raw asset entries survived verbatim
        let orig = std::fs::read(fixture("escude.bin")).unwrap();
        let arc1 = parse_bin(&orig).unwrap();
        let a = entry_contents(&orig, &arc1.entries[2]).unwrap();
        let b = entry_contents(&std::fs::read(&out).unwrap(), &bin2.entries[2]).unwrap();
        assert_eq!(a, b);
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
            matches!(
                err,
                VnforgeError::Unsupported {
                    engine: "escude",
                    ..
                }
            ),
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
    fn rebuild_with_non_matching_map_is_byte_identical_layout() {
        // A map that matches no string id keeps every stored byte —
        // including the ACP-compressed script entry.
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
        assert_eq!(arc2.entries.len(), 4);
        assert_eq!(arc2.entries[0].name, "script/ev01.s");
    }
}
