//! Minato Soft engine adapter (`.pac` archives + `.bin` scripts).
//!
//! Port of Jannabie/Minato-Arch (MIT): `minatosoft_pac.py` (archive,
//! itself derived from arc_unpacker's `pac_archive_decoder.cc`) and
//! `majikoi_bin_tool.py` (script text layer). Layout:
//!
//! ```text
//! 0x00  "PAC\0" · u32 file_count · u32 extra (=3, opaque)
//! 0x0C  entry blobs, back to back (zlib-deflated when orig != comp)
//! EOF-4 u32 table_size_comp
//! tail  Huffman-encoded file table, every byte XOR 0xFF
//!
//! table (decoded): 76-byte records
//!   name[64] (CP932, NUL-terminated) · u32 offset · u32 size_orig ·
//!   u32 size_comp (offsets absolute; stored raw when comp == orig)
//! Huffman: MSB-first bit stream; the tree is serialized pre-order
//!   (bit 1 = internal node, then left, then right; bit 0 + 8 bits =
//!   leaf byte); the decoder numbers internal nodes 256.. and pads the
//!   final byte with zeros (arc_unpacker `io::MsbBitStream` semantics).
//! ```
//!
//! `.bin` scripts (majikoi_bin_tool.py): everything after the LAST
//! occurrence of the 8-byte marker `1C 00 00 00 00 00 00 00` is a run of
//! NUL-separated CP932 segments; segments classify as SYSTEM (tag-only),
//! RESOURCE (`.bmp`/`.bin` file name), NAME (short ASCII), VOICE_DIALOGUE
//! (`@v`-prefixed) or TEXT. Head + marker stay verbatim; a translated
//! rebuild re-splices segment payloads in place (`rebuild` mode of the
//! reference).
//!
//! Repack: empty map ⇒ byte-identical copy. Rebuild reuses the original
//! stored bytes of unmodified entries (so untouched files keep their
//! original zlib streams), rebuilds translated `.bin` scripts, and
//! re-encodes the table with the same Huffman discipline.

use std::io::{Read as _, Write as _};
use std::path::Path;

use rayon::prelude::*;
use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIGNATURE: &[u8; 4] = b"PAC\x00";
const HEADER_LEN: usize = 12;
const ENTRY_SIZE: usize = 76;
const NAME_FIELD: usize = 64;
const SCRIPT_MARKER: &[u8; 8] = &[0x1C, 0, 0, 0, 0, 0, 0, 0];

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

// ---------------------------------------------------------------------------
// MSB-first bit primitives (arc_unpacker `io::MsbBitStream` semantics:
// reading past EOF yields zero bits, which is safe because the decoded
// size is known up front).

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    avail: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            avail: 0,
        }
    }

    fn read(&mut self, n: u32) -> u32 {
        while self.avail < n {
            let byte = if self.pos < self.data.len() {
                let b = self.data[self.pos];
                self.pos += 1;
                b
            } else {
                0 // zero padding past EOF
            };
            self.buf = (self.buf << 8) | byte as u32;
            self.avail += 8;
        }
        self.avail -= n;
        (self.buf >> self.avail) & ((1u32 << n) - 1)
    }
}

fn init_huffman(
    r: &mut BitReader<'_>,
    nodes: &mut [(u16, u16); 512],
    pos: &mut usize,
) -> Result<u16> {
    if r.read(1) == 1 {
        let old = *pos;
        *pos += 1;
        if old >= 512 {
            return Err(VnforgeError::engine(
                "minatosoft",
                "huffman tree too deep (node index overflow)",
            ));
        }
        let left = init_huffman(r, nodes, pos)?;
        let right = init_huffman(r, nodes, pos)?;
        nodes[old] = (left, right);
        return Ok(old as u16);
    }
    Ok(r.read(8) as u16)
}

fn huffman_decode(input: &[u8], output_size: usize) -> Result<Vec<u8>> {
    let mut r = BitReader::new(input);
    let mut nodes = [(0u16, 0u16); 512];
    let mut pos = 256usize;
    let root = init_huffman(&mut r, &mut nodes, &mut pos)?;
    let mut out = Vec::with_capacity(output_size);
    for _ in 0..output_size {
        let mut p = root as usize;
        while (256..512).contains(&p) {
            let bit = r.read(1) as usize;
            p = if bit == 0 {
                nodes[p].0 as usize
            } else {
                nodes[p].1 as usize
            };
        }
        out.push(p as u8);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Huffman encoder (minatosoft_pac.py `huffman_encode`): frequencies ->
// min-heap tree (leaves win ties by byte value, internal nodes by creation
// order) -> pre-order serialization + codes, MSB-first.

struct EncodeNode {
    freq: u64,
    left: i32, // -1 for leaves
    right: i32,
    value: u8, // valid when left == -1
}

fn huffman_encode(data: &[u8]) -> Result<Vec<u8>> {
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    // (freq, is_internal, tie-order, node index); leaves tie-break by byte
    // value first, internal nodes by creation order (minatosoft_pac.py
    // `_HNode.__lt__`; exact internal tie order only shapes the tree).
    let mut heap: Vec<(u64, u8, u32, usize)> = Vec::new();
    let mut nodes: Vec<EncodeNode> = Vec::new();
    let mut internal_created = 0u32;
    for (i, &f) in freq.iter().enumerate() {
        if f > 0 {
            nodes.push(EncodeNode {
                freq: f,
                left: -1,
                right: -1,
                value: i as u8,
            });
            heap.push((f, 0, i as u32, nodes.len() - 1));
        }
    }
    if nodes.is_empty() {
        return Err(VnforgeError::engine(
            "minatosoft",
            "cannot huffman-encode an empty table",
        ));
    }
    if nodes.len() == 1 {
        // Degenerate: give the single symbol a zero-frequency sibling so
        // the tree has two leaves (the reference does the same).
        let only = nodes[0].value;
        let sibling = only.wrapping_add(1);
        nodes.push(EncodeNode {
            freq: 0,
            left: -1,
            right: -1,
            value: sibling,
        });
        nodes.push(EncodeNode {
            freq: nodes[0].freq,
            left: 0,
            right: 1,
            value: 0,
        });
        let root = nodes.len() - 1;
        heap = vec![(nodes[root].freq, 1, 0, root)];
    } else {
        while heap.len() > 1 {
            heap.sort();
            let a = heap.remove(0).3;
            heap.sort();
            let b = heap.remove(0).3;
            let f = nodes[a].freq + nodes[b].freq;
            nodes.push(EncodeNode {
                freq: f,
                left: a as i32,
                right: b as i32,
                value: 0,
            });
            let idx = nodes.len() - 1;
            heap.push((f, 1, internal_created, idx));
            internal_created += 1;
        }
    }
    let root = heap[0].3;

    // DFS: collect leaf codes and serialize the tree pre-order at the same
    // time (bit 1 = internal, then left, then right; bit 0 + 8 bits = leaf).
    let mut codes: Vec<Vec<bool>> = vec![Vec::new(); 256];
    let mut bits: Vec<bool> = Vec::new();
    let mut stack: Vec<(usize, Vec<bool>)> = vec![(root, Vec::new())];
    while let Some((idx, prefix)) = stack.pop() {
        let n = &nodes[idx];
        if n.left == -1 {
            bits.push(false);
            for i in (0..8).rev() {
                bits.push((n.value >> i) & 1 == 1);
            }
            codes[n.value as usize] = if prefix.is_empty() {
                vec![false] // single-leaf tree: code "0"
            } else {
                prefix
            };
        } else {
            bits.push(true);
            // A LIFO pops the last push first, so push right before left
            // to serialize (and pop) the left subtree first — pre-order.
            let mut r = prefix.clone();
            r.push(true);
            stack.push((n.right as usize, r));
            let mut l = prefix;
            l.push(false);
            stack.push((n.left as usize, l));
        }
    }
    for &b in data {
        bits.extend_from_slice(&codes[b as usize]);
    }
    let mut out = Vec::with_capacity(bits.len() / 8 + 1);
    let mut acc = 0u8;
    let mut n = 0u32;
    for bit in bits {
        acc = (acc << 1) | bit as u8;
        n += 1;
        if n == 8 {
            out.push(acc);
            acc = 0;
            n = 0;
        }
    }
    if n > 0 {
        out.push(acc << (8 - n)); // zero-pad the final byte
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct PacEntry {
    name: String,
    name_bytes: Vec<u8>, // verbatim SJIS bytes (for repack fidelity)
    offset: u64,
    size_orig: u64,
    size_comp: u64,
}

impl PacEntry {
    fn is_compressed(&self) -> bool {
        self.size_orig != self.size_comp
    }
}

#[derive(Debug)]
struct Pac {
    entries: Vec<PacEntry>,
    header_extra: u32,
}

/// Stored bytes of an entry (compressed form, as on disk).
fn stored_bytes<'a>(data: &'a [u8], e: &PacEntry) -> Result<&'a [u8]> {
    let start = e.offset as usize;
    let end = start
        .checked_add(e.size_comp as usize)
        .ok_or_else(|| VnforgeError::engine("minatosoft", "entry size overflow"))?;
    data.get(start..end).ok_or_else(|| {
        bad(
            e.offset,
            "entry within file bounds",
            format!("end {end} beyond file length {}", data.len()),
        )
    })
}

fn parse_pac(data: &[u8]) -> Result<Pac> {
    if data.len() < HEADER_LEN + 4 {
        return Err(bad(0, "PAC header", "short file"));
    }
    if &data[..4] != SIGNATURE {
        return Err(bad(0, "PAC\\x00 magic", "other bytes"));
    }
    let count = le32(data, 4)? as usize;
    let header_extra = le32(data, 8)?;
    let size_comp_table = le32(data, data.len() - 4)? as usize;
    let table_start = data
        .len()
        .checked_sub(4)
        .and_then(|e| e.checked_sub(size_comp_table))
        .ok_or_else(|| bad(data.len() as u64 - 4, "table size within file", "underflow"))?;
    if table_start < HEADER_LEN {
        return Err(bad(
            table_start as u64,
            "table after the header",
            "overlaps header",
        ));
    }
    let xored = &data[table_start..data.len() - 4];
    let decoded: Vec<u8> = xored.iter().map(|b| b ^ 0xFF).collect();
    let table = huffman_decode(
        &decoded,
        count
            .checked_mul(ENTRY_SIZE)
            .ok_or_else(|| VnforgeError::engine("minatosoft", "table size overflow"))?,
    )?;
    let mut entries = Vec::with_capacity(count.min(100_000));
    for i in 0..count {
        let base = i * ENTRY_SIZE;
        let rec = table
            .get(base..base + ENTRY_SIZE)
            .ok_or_else(|| bad(base as u64, "76-byte table record", "short table"))?;
        let name_field = &rec[..NAME_FIELD];
        let name_len = name_field
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(NAME_FIELD);
        let name_bytes = name_field[..name_len].to_vec();
        let name = TextEncoding::ShiftJis.decode(&name_bytes);
        let offset = u32::from_le_bytes(rec[64..68].try_into().unwrap()) as u64;
        let size_orig = u32::from_le_bytes(rec[68..72].try_into().unwrap()) as u64;
        let size_comp = u32::from_le_bytes(rec[72..76].try_into().unwrap()) as u64;
        if offset + size_comp > data.len() as u64 {
            return Err(bad(
                base as u64 + 64,
                "entry within file",
                format!("offset {offset}, size {size_comp}"),
            ));
        }
        entries.push(PacEntry {
            name,
            name_bytes,
            offset,
            size_orig,
            size_comp,
        });
    }
    Ok(Pac {
        entries,
        header_extra,
    })
}

/// Decompressed contents of an entry.
fn entry_contents(data: &[u8], e: &PacEntry) -> Result<Vec<u8>> {
    let blob = stored_bytes(data, e)?;
    if !e.is_compressed() {
        return Ok(blob.to_vec());
    }
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(blob)
        .read_to_end(&mut out)
        .map_err(|err| bad(e.offset, "zlib stream", format!("inflate error: {err}")))?;
    if out.len() as u64 != e.size_orig {
        return Err(bad(
            e.offset,
            format!("size_orig {}", e.size_orig),
            format!("inflated {}", out.len()),
        ));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// .bin script layer (majikoi_bin_tool.py)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentKind {
    System,
    Resource,
    Name,
    VoiceDialogue,
    Text,
}

struct Segment {
    /// Raw segment bytes (between NUL separators), verbatim.
    raw: Vec<u8>,
    /// Whether the original separator NUL followed this segment.
    has_null: bool,
    kind: SegmentKind,
}

/// Strip the reference's TAG_RE (@n, @vName, @sNNN groups, @word) from the
/// byte string.
fn strip_tags(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' && i + 1 < bytes.len() {
            let rest = &bytes[i + 1..];
            let (matched, len) = if rest[0] == b'n' {
                (true, 2)
            } else if rest[0] == b'v' && rest.len() > 1 && rest[1].is_ascii_alphabetic() {
                let mut j = 2;
                while j < rest.len() && rest[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                (true, 1 + j)
            } else if rest[0] == b's' && rest.len() > 1 && rest[1].is_ascii_digit() {
                let mut j = 2;
                while j < rest.len() && rest[j].is_ascii_digit() {
                    j += 1;
                }
                // groups of (\xA9|\xB2 @sNNN)
                while j + 1 < rest.len()
                    && (rest[j] == 0xA9 || rest[j] == 0xB2)
                    && rest[j + 1] == b'@'
                {
                    let mut k = j + 3;
                    if k < rest.len()
                        && rest[k] == b's'
                        && k + 1 < rest.len()
                        && rest[k + 1].is_ascii_digit()
                    {
                        k += 2;
                        while k < rest.len() && rest[k].is_ascii_digit() {
                            k += 1;
                        }
                        j = k;
                    } else {
                        break;
                    }
                }
                // parenthesized group
                if j < rest.len() && rest[j] == b'(' {
                    if let Some(close) = rest[j..].iter().position(|&b| b == b')') {
                        j += close + 1;
                    }
                }
                (true, 1 + j)
            } else if rest[0].is_ascii_alphabetic() {
                let mut j = 1;
                while j < rest.len() && rest[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                (true, 1 + j)
            } else {
                (false, 0)
            };
            if matched {
                i += len;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn classify(raw: &[u8]) -> SegmentKind {
    if raw.is_empty() {
        return SegmentKind::System;
    }
    let stripped = strip_tags(raw);
    let stripped = {
        let s: Vec<u8> = stripped
            .iter()
            .skip_while(|&&b| (b as char).is_whitespace())
            .cloned()
            .collect();
        let mut v: Vec<u8> = s
            .iter()
            .rev()
            .skip_while(|&&b| (b as char).is_whitespace())
            .cloned()
            .collect();
        v.reverse();
        v
    };
    if stripped.is_empty() {
        return SegmentKind::System;
    }
    if stripped.ends_with(b".bmp") || stripped.ends_with(b".bin") {
        return SegmentKind::Resource;
    }
    if stripped.starts_with(b"@v") {
        return SegmentKind::VoiceDialogue;
    }
    if stripped.len() <= 24 && stripped.iter().all(|b| b.is_ascii()) && !stripped.contains(&b' ') {
        return SegmentKind::Name;
    }
    SegmentKind::Text
}

/// Split the script region after the marker into NUL-separated segments.
fn split_segments(script: &[u8]) -> Vec<Segment> {
    let mut segs = Vec::new();
    let mut pos = 0;
    while pos < script.len() {
        match script[pos..].iter().position(|&b| b == 0) {
            Some(rel) => {
                let nul = pos + rel;
                segs.push(Segment {
                    raw: script[pos..nul].to_vec(),
                    has_null: true,
                    kind: classify(&script[pos..nul]),
                });
                pos = nul + 1;
            }
            None => {
                segs.push(Segment {
                    raw: script[pos..].to_vec(),
                    has_null: false,
                    kind: classify(&script[pos..]),
                });
                pos = script.len();
            }
        }
    }
    segs
}

/// Parsed .bin script: head bytes (incl. marker) + segments.
struct BinScript {
    head: Vec<u8>,
    segments: Vec<Segment>,
}

fn parse_bin(data: &[u8], offset_of_marker: u64) -> Result<BinScript> {
    let pos = data
        .windows(8)
        .rposition(|w| w == SCRIPT_MARKER)
        .ok_or_else(|| {
            bad(
                offset_of_marker,
                "script marker 1C 00*7",
                "no occurrence in file",
            )
        })?;
    let head = data[..pos + SCRIPT_MARKER.len()].to_vec();
    let script = &data[pos + SCRIPT_MARKER.len()..];
    Ok(BinScript {
        head,
        segments: split_segments(script),
    })
}

fn rebuild_bin(b: &BinScript, translated: &dyn Fn(usize) -> Option<String>) -> Vec<u8> {
    let mut out = b.head.clone();
    for (i, seg) in b.segments.iter().enumerate() {
        let bytes = translated(i)
            .map(|t| TextEncoding::ShiftJis.encode(&t))
            .unwrap_or_else(|| seg.raw.clone());
        out.extend_from_slice(&bytes);
        if seg.has_null {
            out.push(0);
        }
    }
    out
}

// ---------------------------------------------------------------------------

pub struct MinatosoftAdapter;

const TRANSLATABLE: [SegmentKind; 2] = [SegmentKind::Text, SegmentKind::VoiceDialogue];

impl EngineAdapter for MinatosoftAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "minatosoft"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == SIGNATURE {
            return Some(Detection::certain(
                "minatosoft",
                vec!["magic `PAC\\x00` at offset 0".into()],
            ));
        }
        let ext = path.extension().and_then(|e| e.to_str())?;
        match ext {
            "pac" => Some(Detection::heuristic(
                "minatosoft",
                0.25,
                vec!["`.pac` extension (validated on parse)".into()],
            )),
            "bin" => Some(Detection::heuristic(
                "minatosoft",
                0.15,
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
        let pac = parse_pac(&data)?;
        let prepared: Vec<(String, Vec<u8>)> = pac
            .entries
            .iter()
            .map(|e| entry_contents(&data, e).map(|c| (e.name.clone(), c)))
            .collect::<Result<Vec<_>>>()?;
        let total_bytes: u64 = prepared.iter().map(|(_, c)| c.len() as u64).sum();
        let names: Vec<String> = prepared.iter().map(|(n, _)| n.clone()).collect();
        let files = prepared.len();
        prepared.into_par_iter().try_for_each(|(name, contents)| {
            write_entry(output_dir, &name, &contents).map(|_| ())
        })?;
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let mut out = Vec::new();
        let is_pac = data.len() >= 4 && &data[..4] == SIGNATURE;
        if is_pac {
            let pac = parse_pac(&data)?;
            for e in &pac.entries {
                if e.name.ends_with(".bin") {
                    let contents = entry_contents(&data, e)?;
                    let script = parse_bin(&contents, e.offset)?;
                    push_segments(&mut out, &e.name, &script);
                }
            }
        } else {
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script.bin");
            let script = parse_bin(&data, 0)?;
            push_segments(&mut out, name, &script);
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
        if data.len() < 4 || &data[..4] != SIGNATURE {
            // Stand-alone .bin script: rebuild in place.
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script.bin");
            let script = parse_bin(&data, 0)?;
            let rebuilt = rebuild_bin(&script, &|i| {
                translations.get(&format!("{name}:{i}")).cloned()
            });
            std::fs::write(output, rebuilt).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let pac = parse_pac(&data)?;
        // Rebuild every entry: unmodified files reuse their original stored
        // bytes (so untouched zlib streams stay bit-exact); translated
        // scripts are re-spliced and re-compressed when they were stored
        // deflated.
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(SIGNATURE);
        out.extend_from_slice(&(pac.entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&pac.header_extra.to_le_bytes());
        let mut records: Vec<(Vec<u8>, u64, u64, u64)> = Vec::with_capacity(pac.entries.len());
        for e in &pac.entries {
            let contents = entry_contents(&data, e)?;
            let (blob, size_orig): (Vec<u8>, u64) = if e.name.ends_with(".bin") {
                let script = parse_bin(&contents, e.offset)?;
                let rebuilt = rebuild_bin(&script, &|i| {
                    translations.get(&format!("{}:{i}", e.name)).cloned()
                });
                if rebuilt == contents {
                    (stored_bytes(&data, e)?.to_vec(), e.size_orig)
                } else {
                    let size_orig = rebuilt.len() as u64;
                    let blob = if e.is_compressed() {
                        zlib_compress(&rebuilt)
                    } else {
                        rebuilt
                    };
                    (blob, size_orig)
                }
            } else {
                (stored_bytes(&data, e)?.to_vec(), e.size_orig)
            };
            records.push((
                e.name_bytes.clone(),
                out.len() as u64,
                size_orig,
                blob.len() as u64,
            ));
            out.extend_from_slice(&blob);
        }
        // Table: 76-byte records, Huffman-encoded, XOR 0xFF, size trailer.
        let mut table = Vec::with_capacity(records.len() * ENTRY_SIZE);
        for (name_bytes, offset, size_orig, size_comp) in &records {
            let mut name = name_bytes.clone();
            name.resize(NAME_FIELD, 0);
            table.extend_from_slice(&name);
            table.extend_from_slice(&(*offset as u32).to_le_bytes());
            table.extend_from_slice(&(*size_orig as u32).to_le_bytes());
            table.extend_from_slice(&(*size_comp as u32).to_le_bytes());
        }
        let encoded = huffman_encode(&table)?;
        let xored: Vec<u8> = encoded.iter().map(|b| b ^ 0xFF).collect();
        out.extend_from_slice(&xored);
        out.extend_from_slice(&(xored.len() as u32).to_le_bytes());
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

/// zlib-deflate at the reference's level 9.
fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    // In-memory data cannot fail to encode; fall back to raw storage if
    // the impossible happens (never panic on archive data).
    if z.write_all(data).is_err() {
        return data.to_vec();
    }
    match z.finish() {
        Ok(v) => v,
        Err(_) => data.to_vec(),
    }
}

fn push_segments(out: &mut Vec<TextEntry>, file: &str, script: &BinScript) {
    for (i, seg) in script.segments.iter().enumerate() {
        if !TRANSLATABLE.contains(&seg.kind) {
            continue;
        }
        let source = TextEncoding::ShiftJis.decode(&seg.raw);
        if source.trim().is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{file}:{i}"),
            source,
            context: Some(format!(
                "segment {i} ({})",
                match seg.kind {
                    SegmentKind::VoiceDialogue => "voice dialogue",
                    _ => "text",
                }
            )),
            encoding: TextEncoding::ShiftJis,
        });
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
        let rep = MinatosoftAdapter
            .unpack(&fixture("minatosoft.pac"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let script = std::fs::read(dir.path().join("script/ev01.bin")).unwrap();
        // head + marker preserved
        assert_eq!(&script[12..20], SCRIPT_MARKER);
        let txt = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert!(txt.starts_with(b"vnforge free-content fixture"));
        let bmp = std::fs::read(dir.path().join("data/logo.bmp")).unwrap();
        assert_eq!(bmp.len(), 64);
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("minatosoft.pac")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_pac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // A corrupted table size word is typed too.
        let mut bad_tail = data.clone();
        let n = bad_tail.len();
        bad_tail[n - 4..n].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let err = parse_pac(&bad_tail).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("minatosoft.pac")).unwrap();
        assert_eq!(det.engine, "minatosoft");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = MinatosoftAdapter
            .extract_text(&fixture("minatosoft.pac"))
            .unwrap();
        assert!(entries.iter().any(|e| e.source.contains("霧の街")));
        assert!(entries.iter().any(|e| e.source.contains("@vMEI0001")));
        // NAME / SYSTEM / RESOURCE segments are not exported.
        assert!(!entries.iter().any(|e| e.source.contains(".bmp")));
        assert!(entries.iter().all(|e| e.id.starts_with("script/ev01.bin:")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pac");
        MinatosoftAdapter
            .repack(&fixture("minatosoft.pac"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("minatosoft.pac")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_repack_reparses_with_translations() {
        let entries = MinatosoftAdapter
            .extract_text(&fixture("minatosoft.pac"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            map.insert(e.id.clone(), format!("{}★", e.source));
        }
        assert!(!map.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pac");
        MinatosoftAdapter
            .repack(&fixture("minatosoft.pac"), &map, &out)
            .unwrap();
        // The rebuilt archive re-parses and carries the translations.
        let rebuilt = std::fs::read(&out).unwrap();
        let pac2 = parse_pac(&rebuilt).unwrap();
        assert_eq!(pac2.entries.len(), 3);
        let script_entry = pac2
            .entries
            .iter()
            .find(|e| e.name == "script/ev01.bin")
            .unwrap();
        let script = parse_bin(
            &entry_contents(&rebuilt, script_entry).unwrap(),
            script_entry.offset,
        )
        .unwrap();
        let texts: Vec<String> = script
            .segments
            .iter()
            .filter(|s| TRANSLATABLE.contains(&s.kind))
            .map(|s| TextEncoding::ShiftJis.decode(&s.raw))
            .collect();
        assert!(texts.iter().all(|t| t.ends_with("★")), "{texts:?}");
    }
}
