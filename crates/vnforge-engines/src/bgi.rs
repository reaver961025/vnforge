//! BGI/Ethornell v1 archive adapter (Buriko General Interpreter — engine
//! family *distinct* from the AdvHD `BURIKO ARC20` format in `buriko.rs`).
//!
//! Format reference: GARbro `ArcFormats/Ethornell/ArcBGI.cs`
//! (`ArcOpener`). Layout:
//!
//! ```text
//! 0x00  "Pack" (4) + "File    " (8) + 4 unknown
//! 0x0c  entry_count: u32
//! 0x10  entries, 0x20 bytes each:
//!         name: cp932, fixed 0x10 bytes, NUL-padded
//!         offset: u32 (relative to data region = 0x10 + 0x20*count)
//!         size:   u32
//!         8 bytes padding/unknown
//! ```
//!
//! Entries whose payload begins with `DSC FORMAT 1.00\0` and is larger
//! than 0x220 bytes are DSC-compressed (GARbro `DscDecoder`): a keyed
//! byte stream drives the 512-entry Huffman code-length table, and an
//! MSB-first bitstream then walks the canonical tree emitting literals
//! and 12-bit-offset back-references. The keystream seeds from the DSC
//! header itself (u16 at 0, u32 key at 0x10) — no external key material.
//! `unpack` decompresses DSC entries like GARbro `OpenEntry`; `repack`
//! stores payloads verbatim (GARbro `CanWrite=false`: no DSC encoder
//! exists, so translated `.txt` entries are re-stored raw, which the
//! engine accepts — that is the documented discipline, not a guess).
//!
//! Script text: Ethornell `.bgi` bytecode is not publicly documented
//! (GARbro does not decode it); text extraction targets plain `.txt`
//! payloads with the standard cp932 heuristic — not guessed at.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MAGIC: &[u8] = b"Pack";
const MAGIC2: &[u8] = b"File    ";
const ENTRY_SIZE: usize = 0x20;
const NAME_SIZE: usize = 0x10;
const DSC_MAGIC: &[u8] = b"DSC FORMAT 1.00\0";
const DSC_TABLE: usize = 0x20; // start of the 512 code-length bytes
const DSC_BITSTREAM: usize = DSC_TABLE + 512;

fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug)]
struct BgiEntry {
    name: String,
    offset: u32, // relative to data region
    size: u32,   // stored size
    /// DSC-compressed payload (GARbro detection: signed magic + > 0x220).
    is_dsc: bool,
}

#[derive(Debug)]
struct BgiArchive {
    entries: Vec<BgiEntry>,
    data_base: u64,
}

fn parse_bgi(data: &[u8]) -> Result<BgiArchive> {
    if data.len() < 0x10 {
        return Err(bad(0, "Pack/File header", "short file"));
    }
    if &data[..4] != MAGIC || &data[4..12] != MAGIC2 {
        return Err(bad(0, "Pack + File    magic", "other bytes"));
    }
    let count = le32(data, 0xc)? as usize;
    if count == 0 || count > 0xfffff {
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
        let abs = data_base + offset as u64;
        if abs + size as u64 > data.len() as u64 {
            return Err(bad(
                (p + NAME_SIZE) as u64,
                "entry within file",
                "out of bounds",
            ));
        }
        let is_dsc =
            size as usize > 0x220 && data.get(abs as usize..abs as usize + 16) == Some(DSC_MAGIC);
        entries.push(BgiEntry {
            name: name.into_owned(),
            offset,
            size,
            is_dsc,
        });
    }
    Ok(BgiArchive { entries, data_base })
}

// ---------------------------------------------------------------- DSC

/// Keyed byte generator, port of GARbro `BgiDecoderBase.UpdateKey`: the
/// u32 key (DSC header offset 0x10) and the u16 magic (file bytes 0..2)
/// feed a two-lane LCG; the high 16 bits of `m_key` are the stream byte.
struct BgiKeyStream {
    key: u32,
    magic: u32,
}

impl BgiKeyStream {
    fn new(magic: u16, key: u32) -> Self {
        Self {
            key,
            magic: u32::from(magic) << 16,
        }
    }

    fn next(&mut self) -> u8 {
        let v0 = 20021u32.wrapping_mul(self.key & 0xffff);
        let mut v1 = self.magic | (self.key >> 16);
        v1 = v1
            .wrapping_mul(20021)
            .wrapping_add(self.key.wrapping_mul(346));
        v1 = (v1.wrapping_add(v0 >> 16)) & 0xffff;
        self.key = (v1 << 16).wrapping_add(v0 & 0xffff).wrapping_add(1);
        v1 as u8
    }
}

/// MSB-first bit reader (GARbro `MsbBitStream` over the raw payload).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    /// Bits remaining in the current byte (0 = fetch the next byte).
    bit: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
        }
    }

    fn next_bit(&mut self) -> Option<u8> {
        if self.bit == 0 {
            if self.pos >= self.data.len() {
                return None;
            }
            self.bit = 8;
            self.pos += 1; // fetch the next byte (MSB-first stream)
        }
        self.bit -= 1;
        Some((self.data[self.pos - 1] >> self.bit) & 1)
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | u32::from(self.next_bit()?);
        }
        Some(v)
    }
}

/// (is_parent, code, left, right) — the flat node array GARbro builds.
type HNode = (bool, i32, i32, i32);

/// Port of GARbro `DscDecoder.Unpack`.
fn dsc_decompress(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() < DSC_BITSTREAM {
        return Err(bad(0, "DSC header + code table", "short"));
    }
    if &raw[..16] != DSC_MAGIC {
        return Err(bad(0, "DSC FORMAT 1.00 magic", "other bytes"));
    }
    let magic = le16(raw, 0)?;
    let key = le32(raw, 0x10)?;
    let output_size = le32(raw, 0x14)? as usize;
    let dec_count = le32(raw, 0x18)?;

    // 512 code-length bytes, each stored as length + keystream byte.
    let mut keystream = BgiKeyStream::new(magic, key);
    let mut codes: Vec<(u16, u8)> = Vec::new(); // (symbol, depth)
    for i in 0..512u16 {
        let src = raw[DSC_TABLE + i as usize];
        let depth = src.wrapping_sub(keystream.next());
        if depth != 0 {
            codes.push((i, depth));
        }
    }
    if codes.is_empty() {
        return Err(bad(DSC_TABLE as u64, "non-empty Huffman table", "empty"));
    }
    codes.sort_by(|a, b| (a.1, a.0).cmp(&(b.1, b.0)));

    // CreateHuffmanTree: level-ordered flat tree, root = node 0.
    let mut hnodes: Vec<HNode> = vec![(false, 0, 0, 0); 1023];
    let mut nodes_index = [[0i32; 512]; 2];
    let mut next_node_index = 1i32;
    let mut depth_nodes = 1i32;
    let mut depth = 0i32;
    let mut child_index = 0usize;
    let mut n = 0usize;
    nodes_index[0][0] = 0;
    let total = codes.len();
    while n < total {
        let huffman_nodes_index = child_index;
        child_index ^= 1;
        let mut depth_existed = 0i32;
        while n < total && i32::from(codes[n].1) == depth {
            let slot = nodes_index[huffman_nodes_index][depth_existed as usize];
            if depth_existed >= 512 || slot as usize >= hnodes.len() {
                return Err(bad(DSC_TABLE as u64, "sane Huffman table", "overflow"));
            }
            hnodes[slot as usize] = (false, i32::from(codes[n].0), 0, 0);
            depth_existed += 1;
            n += 1;
        }
        let to_create = depth_nodes - depth_existed;
        if to_create < 0 {
            return Err(bad(DSC_TABLE as u64, "sane Huffman depths", "inconsistent"));
        }
        for i in 0..to_create {
            let slot = nodes_index[huffman_nodes_index][(depth_existed + i) as usize];
            if slot as usize >= hnodes.len() || (i * 2 + 1) as usize >= 512 {
                return Err(bad(DSC_TABLE as u64, "sane Huffman table", "overflow"));
            }
            let (l, r) = (next_node_index, next_node_index + 1);
            if r >= hnodes.len() as i32 {
                return Err(bad(
                    DSC_TABLE as u64,
                    "sane Huffman table",
                    "too many nodes",
                ));
            }
            next_node_index += 2;
            nodes_index[child_index][(i * 2) as usize] = l;
            nodes_index[child_index][(i * 2 + 1) as usize] = r;
            hnodes[slot as usize] = (true, 0, l, r);
        }
        depth += 1;
        depth_nodes = to_create * 2;
    }

    // HuffmanDecompress: walk the bitstream from the root (node 0).
    let stream = raw
        .get(DSC_BITSTREAM..)
        .ok_or_else(|| bad(DSC_BITSTREAM as u64, "bitstream", "EOF"))?;
    let mut bits = BitReader::new(stream);
    let mut out: Vec<u8> = Vec::with_capacity(output_size.min(64 * 1024 * 1024));
    for _ in 0..dec_count {
        let mut node = 0usize;
        let code;
        loop {
            let bit = bits
                .next_bit()
                .ok_or_else(|| bad(DSC_BITSTREAM as u64, "complete bitstream", "EOF"))?;
            node = if bit == 0 {
                hnodes[node].2 as usize
            } else {
                hnodes[node].3 as usize
            };
            if node >= hnodes.len() {
                return Err(bad(
                    DSC_BITSTREAM as u64,
                    "tree walk within bounds",
                    "corrupt",
                ));
            }
            if !hnodes[node].0 {
                code = hnodes[node].1 as u16;
                break;
            }
        }
        if code >= 256 {
            // GARbro: offset = GetBits(12) + 2; count = (code & 0xff)+2;
            // CopyOverlapped(dst - offset, dst, count) — overlapped
            // copies replicate byte-by-byte as the window advances.
            let bits12 = bits
                .bits(12)
                .ok_or_else(|| bad(DSC_BITSTREAM as u64, "12-bit offset", "EOF"))?
                as usize;
            let dist = bits12 + 2;
            let count = (usize::from(code & 0xff)) + 2;
            if out.len() < dist {
                return Err(bad(
                    DSC_BITSTREAM as u64,
                    "back-reference within output",
                    "underflow",
                ));
            }
            let from = out.len() - dist;
            for k in 0..count {
                let b = out[from + k];
                out.push(b);
            }
        } else {
            out.push(code as u8);
        }
    }
    Ok(out)
}

/// Stored (on-disk) bytes of an entry.
fn entry_stored(data: &[u8], arc: &BgiArchive, e: &BgiEntry) -> Result<Vec<u8>> {
    let start = (arc.data_base + u64::from(e.offset)) as usize;
    data.get(start..start + e.size as usize)
        .map(|s| s.to_vec())
        .ok_or_else(|| bad(start as u64, "entry slice", "out of bounds"))
}

/// Decoded entry payload: DSC entries decompress; others verbatim.
fn entry_decoded(data: &[u8], arc: &BgiArchive, e: &BgiEntry) -> Result<Vec<u8>> {
    let stored = entry_stored(data, arc, e)?;
    if e.is_dsc {
        dsc_decompress(&stored)
    } else {
        Ok(stored)
    }
}

fn text_entries(data: &[u8], arc: &BgiArchive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = entry_decoded(data, arc, e)?;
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

pub struct BgiAdapter;

impl EngineAdapter for BgiAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "bgi"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial("plain .txt only"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 12);
        if head.len() >= 12 && &head[..4] == MAGIC && &head[4..12] == MAGIC2 {
            return Some(Detection::certain(
                "bgi",
                vec!["magic `Pack` + `File    ` at offset 0".to_string()],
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
        let arc = parse_bgi(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_decoded(&data, &arc, e)?;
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
        let arc = parse_bgi(&data)?;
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
        let arc = parse_bgi(&data)?;
        // GARbro CanWrite=false: keep stored blobs untouched; translated
        // .txt payloads are re-stored raw (no DSC encoder exists) with
        // offsets/sizes rebuilt.
        let mut body: Vec<u8> = Vec::new();
        let mut lens: Vec<u32> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let mut blob = entry_stored(&data, &arc, e)?;
            if e.name.ends_with(".txt") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let plain = entry_decoded(&data, &arc, e)?;
                    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&plain);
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
                        blob = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                    }
                }
            }
            lens.push(blob.len() as u32);
            body.extend_from_slice(&blob);
        }
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(MAGIC2);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        for (e, len) in arc.entries.iter().zip(lens.iter()) {
            let nb = encoding_rs::SHIFT_JIS.encode(&e.name).0;
            if nb.len() > NAME_SIZE {
                return Err(VnforgeError::engine(
                    "bgi",
                    "entry name exceeds the fixed 0x10 field",
                ));
            }
            out.extend_from_slice(&nb);
            out.extend(std::iter::repeat(0u8).take(NAME_SIZE - nb.len()));
            // offset patched in the second pass below
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend(std::iter::repeat(0u8).take(ENTRY_SIZE - NAME_SIZE - 8));
        }
        let mut rel = 0u32;
        for (i, len) in lens.iter().enumerate() {
            let p = 0x10 + i * ENTRY_SIZE + NAME_SIZE;
            out[p..p + 4].copy_from_slice(&rel.to_le_bytes());
            rel = rel.wrapping_add(*len);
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
        let rep = BgiAdapter.unpack(&fixture("bgi.arc"), dir.path()).unwrap();
        assert_eq!(rep.files, 3);
        let txt = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert_eq!(txt, b"bgi readme text");
        // Plain blob entry round-trips verbatim.
        let png = std::fs::read(dir.path().join("logo.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-bgi");
        // DSC entry decompresses to the known payload.
        let dsc = std::fs::read(dir.path().join("ev01.dsc")).unwrap();
        assert_eq!(dsc, b"DSC-expanded-payload-0123456789".repeat(4));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        BgiAdapter
            .repack(&fixture("bgi.arc"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("bgi.arc")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("bgi.arc")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_bgi(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn corrupt_dsc_table_errors_typed() {
        let data = std::fs::read(fixture("bgi.arc")).unwrap();
        let arc = parse_bgi(&data).unwrap();
        let e = arc.entries.iter().find(|e| e.is_dsc).unwrap();
        let mut stored = entry_stored(&data, &arc, e).unwrap();
        // Zero every code-length byte → empty Huffman table → typed error.
        for b in stored[DSC_TABLE..DSC_BITSTREAM].iter_mut() {
            *b = 0;
        }
        let err = dsc_decompress(&stored).unwrap_err();
        assert!(
            matches!(err, VnforgeError::Parse { .. }) || matches!(err, VnforgeError::Engine { .. })
        );
    }
}
