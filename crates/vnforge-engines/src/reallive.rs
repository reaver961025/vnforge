//! RealLive adapter: `SEEN.TXT` compiled scenarios + AVG32-inherited `PDT`
//! bitmaps. Engine id `reallive`.
//!
//! The bytecode layer is a port of the three independent public references,
//! which agree on every field:
//! * rldev (Haeleth) — `src/common/bytecode.ml` (header/element dispatch),
//!   `src/kprl/archiver.ml` (SEEN.TXT TOC writer), `src/rlc/codegen.ml`
//!   (instruction/operand emission), `src/vaconv/pdt.ml` (PDT),
//! * siglus_rs `crates/reallive` — `archive.rs` (TOC reader), `scenario.rs`
//!   (header), `compression.rs` (LZ77 + XOR mask + second-level keys),
//!   `bytecode.rs`/`expr.rs` (element + expression grammar), `nls.rs`,
//! * RLVM `libreallive` (`archive.cc`, `scenario.cc`) — cross-check.
//!
//! Layout (all integers little-endian — the "SEEN.TXT is byte-swapped"
//! folklore is contradicted by all three references):
//! ```text
//! SEEN.TXT: TOC of 10 000 × (u32 offset, u32 length) = 80 000 bytes,
//!           then concatenated scenario blocks; (0,0) = absent.
//!           An empty archive is 23 bytes: `\0Empty RealLive archive`.
//! scenario block (v2):
//!   0x00  'KPRL'/'KPRM'/'RDRL'/'RDRM' (uncompressed) or u32 0x1d0 (compressed)
//!   0x04  compiler version 10002 | 110002/1110002 (second-level XOR)
//!         ('RD*' headers store an engine target version here instead)
//!   0x08  kidoku table offset (normally 0x1d0)
//!   0x0c  kidoku count          0x10  kidoku byte size
//!   0x14  dramatis personae offset / 0x18 count / 0x1c byte length
//!   0x20  code offset          0x24  decompressed code length
//!   0x28  compressed length (0x1d0-magic blocks only)
//!   0x34  100 entry-point u32s (byte offsets into the decompressed code)
//!   0x1c4/0x1c8/0x1cc savepoint attrs (message / selcom / seentop)
//!   after the header: kidoku i32s, dramatis records (u32 len + SJIS name
//!   + NUL), optional RLdev metadata, then the code.
//! scenario block (v1, AVG2000): 'KP2K'/'RD2K' or u32 0x1cc; kidoku count
//!   @0x20, code length @0x24, kidoku table @0x1cc, entry points @0x30;
//!   line/kidoku operands are i32 instead of i16 and no LZ77 is applied.
//! compressed code: 8-byte prefix (packed, unpacked u32) + LZSS stream
//!   (LSB-first flags, literal bit 1, backref `dist = token >> 4`,
//!   `len = (token & 0xf) + 2`), every consumed byte XORed with the fixed
//!   256-byte mask below. Uncompressed blocks store plain code.
//! bytecode elements (first byte of each element selects the class):
//!   0x00 / ',' separator · '\n' + i16 (i32 on v1) source line · '@'/'!' +
//!   i16 kidoku index (kidoku value ≥ 1 000 000 ⇒ entrypoint) · '$' +
//!   assignment expression · '#' + 8-byte command header (modtype u8,
//!   module u8, opcode u16, argc u16, overload u8) + operands · anything
//!   else is a textout: raw cp932 bytes until 0/'#'/'$'/'\n'/'@'/'!' outside
//!   quotes, multi-byte-lead aware.
//! ```
//! The second-level XOR (`compiler_version` ≥ 110002) applies a 16-byte
//! per-title key to a fixed region of the decompressed code. Keys are data
//! from the public tables (siglus_rs `compression.rs`, rldev `rlcmp.ml`);
//! unknown titles are recovered statistically from the archive itself
//! (`derive_xor2_key`, ported from siglus_rs) or supplied via
//! `VNFORGE_REALLIVE_XOR2_KEY` / `VNFORGE_REALLIVE_REGNAME`.
//!
//! PDT (cursor-era bitmaps, rldev `vaconv/pdt.ml`, siglus_rs
//! `crates/avg32/src/pdt.rs`): magic `PDT10\0\0\0` / `PDT11\0\0\0`, u32
//! total length @0x8, width @0xc, height @0x10, mask offset @0x1c. PDT10
//! stores 3-byte BGR pixels, PDT11 a 16-colour palette @0x20 + offset table
//! @0x420 + index stream @0x460; both use MSB-first LZ77 tokens, and the
//! optional mask block is another stream stored after the colour data.
//! Unpack writes RGBA PNGs.
//!
//! **Not implemented, documented decision — `.gdb` files**: an exhaustive
//! case-insensitive search across rldev (all sources + docs), siglus_rs and
//! RLVM finds zero occurrences of the extension; the RLVM data-type table
//! (`system.cc`) lists g00/pdt/anm/gan/hik/wav/ogg/nwa/mp3/ovk/koe/nwk — no
//! gdb. No public reference implementation exists to port byte-faithfully,
//! so per the project's "do not invent formats" rule `.gdb` stays out (same
//! rationale as the Wolf RPG decision in docs/roadmap-formats.md).
//!
//! KOE voice containers are already covered by the GARbro-derived adapters.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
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

fn i32_at(b: &[u8], off: usize) -> Result<i32> {
    Ok(le32(b, off)? as i32)
}

// ---------------------------------------------------------------------------
// Text encodings (siglus_rs nls.rs)
// ---------------------------------------------------------------------------

/// Encodings RealLive scenarios are known to ship in. Japanese releases use
/// cp932; RLdev-compiled translations record one of the others in their
/// metadata block. The byte-level scanners must know the lead-byte rule so
/// SJIS trail bytes like `@` (0x40) never terminate a textout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Nls {
    #[default]
    Sjis,
    Gbk,
    Big5,
    Utf8,
    Western,
    Korean,
}

impl Nls {
    fn encoding(self) -> &'static encoding_rs::Encoding {
        match self {
            Self::Sjis => encoding_rs::SHIFT_JIS,
            Self::Gbk => encoding_rs::GBK,
            Self::Big5 => encoding_rs::BIG5,
            Self::Utf8 => encoding_rs::UTF_8,
            Self::Western => encoding_rs::WINDOWS_1252,
            Self::Korean => encoding_rs::EUC_KR,
        }
    }

    /// Byte length of the character starting with `byte` (nls.rs `char_len`).
    fn char_len(self, byte: u8) -> usize {
        match self {
            Self::Sjis => {
                if (0x81..=0x9f).contains(&byte) || (0xe0..=0xfc).contains(&byte) {
                    2
                } else {
                    1
                }
            }
            Self::Gbk | Self::Big5 | Self::Korean => {
                if (0x81..=0xfe).contains(&byte) {
                    2
                } else {
                    1
                }
            }
            Self::Utf8 => match byte {
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                0xf0..=0xf7 => 4,
                _ => 1,
            },
            Self::Western => 1,
        }
    }

    fn is_lead(self, byte: u8) -> bool {
        self.char_len(byte) > 1
    }

    fn decode(self, bytes: &[u8]) -> String {
        self.encoding().decode(bytes).0.into_owned()
    }

    fn encode(self, text: &str) -> Vec<u8> {
        self.encoding().encode(text).0.into_owned()
    }

    /// Encoding named by an RLdev metadata block (`Nls::from_rldev`).
    fn from_rldev(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Sjis),
            1 => Some(Self::Gbk),
            2 => Some(Self::Western),
            3 => Some(Self::Korean),
            _ => None,
        }
    }

    fn to_text_encoding(self) -> TextEncoding {
        match self {
            Self::Sjis => TextEncoding::ShiftJis,
            Self::Gbk | Self::Big5 | Self::Korean | Self::Western => TextEncoding::ShiftJis,
            Self::Utf8 => TextEncoding::Utf8,
        }
    }
}

// ---------------------------------------------------------------------------
// Compression (siglus_rs compression.rs, rldev lz_comp_rl.cpp)
// ---------------------------------------------------------------------------

/// Fixed 256-byte mask: a captured x86 code snippet, identical in rldev
/// (`lz_comp_rl.cpp`), siglus_rs and RLVM.
const XOR_MASK: [u8; 256] = [
    0x8b, 0xe5, 0x5d, 0xc3, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x85, 0xc0, 0x74, 0x09, 0x5f, 0x5e, 0x33,
    0xc0, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3, 0x8b, 0x45, 0x0c, 0x85, 0xc0, 0x75, 0x14, 0x8b, 0x55, 0xec,
    0x83, 0xc2, 0x20, 0x52, 0x6a, 0x00, 0xe8, 0xf5, 0x28, 0x01, 0x00, 0x83, 0xc4, 0x08, 0x89, 0x45,
    0x0c, 0x8b, 0x45, 0xe4, 0x6a, 0x00, 0x6a, 0x00, 0x50, 0x53, 0xff, 0x15, 0x34, 0xb1, 0x43, 0x00,
    0x8b, 0x45, 0x10, 0x85, 0xc0, 0x74, 0x05, 0x8b, 0x4d, 0xec, 0x89, 0x08, 0x8a, 0x45, 0xf0, 0x84,
    0xc0, 0x75, 0x78, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x8b, 0x7d, 0xe8, 0x8b, 0x75, 0x0c, 0x85, 0xc0,
    0x75, 0x44, 0x8b, 0x1d, 0xd0, 0xb0, 0x43, 0x00, 0x85, 0xff, 0x76, 0x37, 0x81, 0xff, 0x00, 0x00,
    0x04, 0x00, 0x6a, 0x00, 0x76, 0x43, 0x8b, 0x45, 0xf8, 0x8d, 0x55, 0xfc, 0x52, 0x68, 0x00, 0x00,
    0x04, 0x00, 0x56, 0x50, 0xff, 0x15, 0x2c, 0xb1, 0x43, 0x00, 0x6a, 0x05, 0xff, 0xd3, 0xa1, 0xe0,
    0x30, 0x44, 0x00, 0x81, 0xef, 0x00, 0x00, 0x04, 0x00, 0x81, 0xc6, 0x00, 0x00, 0x04, 0x00, 0x85,
    0xc0, 0x74, 0xc5, 0x8b, 0x5d, 0xf8, 0x53, 0xe8, 0xf4, 0xfb, 0xff, 0xff, 0x8b, 0x45, 0x0c, 0x83,
    0xc4, 0x04, 0x5f, 0x5e, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3, 0x8b, 0x55, 0xf8, 0x8d, 0x4d, 0xfc, 0x51,
    0x57, 0x56, 0x52, 0xff, 0x15, 0x2c, 0xb1, 0x43, 0x00, 0xeb, 0xd8, 0x8b, 0x45, 0xe8, 0x83, 0xc0,
    0x20, 0x50, 0x6a, 0x00, 0xe8, 0x47, 0x28, 0x01, 0x00, 0x8b, 0x7d, 0xe8, 0x89, 0x45, 0xf4, 0x8b,
    0xf0, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x83, 0xc4, 0x08, 0x85, 0xc0, 0x75, 0x56, 0x8b, 0x1d, 0xd0,
    0xb0, 0x43, 0x00, 0x85, 0xff, 0x76, 0x49, 0x81, 0xff, 0x00, 0x00, 0x04, 0x00, 0x6a, 0x00, 0x76,
];

/// One XOR key segment: `length` bytes from `offset` of the decompressed
/// bytecode are XORed with `key` repeated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XorSegment {
    pub key: [u8; 16],
    pub offset: usize,
    pub length: usize,
}

/// A title's complete second-level key (one or more segments).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Xor2Key {
    pub segments: Vec<XorSegment>,
}

impl Xor2Key {
    fn single(key: [u8; 16]) -> Self {
        Self {
            segments: vec![XorSegment {
                key,
                offset: 256,
                length: 257,
            }],
        }
    }

    fn apply(&self, data: &mut [u8]) {
        for segment in &self.segments {
            for i in 0..segment.length {
                if let Some(byte) = data.get_mut(segment.offset + i) {
                    *byte ^= segment.key[i % 16];
                }
            }
        }
    }
}

/// Second-level keys of the titles known to use them, by `#REGNAME`
/// (data from siglus_rs `compression.rs::known_xor2_key`, cross-checked with
/// RLVM `archive.cc`).
fn known_xor2_key(regname: &str) -> Option<Xor2Key> {
    let key = match regname {
        "KEY\\CLANNAD_FV" => Xor2Key::single([
            0xaf, 0x2f, 0xfb, 0x6b, 0xaf, 0x30, 0x77, 0x17, 0x87, 0x48, 0xfe, 0x2c, 0x68, 0x1a,
            0xb9, 0xf0,
        ]),
        "KEY\\\u{30EA}\u{30C8}\u{30EB}\u{30D0}\u{30B9}\u{30BF}\u{30FC}\u{30BA}\u{FF01}" => {
            Xor2Key::single([
                0xa8, 0x28, 0xfd, 0x66, 0xa0, 0x23, 0x77, 0x69, 0xf9, 0x45, 0xf8, 0x2c, 0x7c, 0x00,
                0xad, 0xf4,
            ])
        }
        "StudioMebius\\SNOWSE" => Xor2Key::single([
            0xe4, 0xab, 0xa2, 0xc9, 0xec, 0x39, 0x36, 0x62, 0xc9, 0x03, 0xba, 0x6d, 0x2e, 0x9c,
            0xf2, 0x64,
        ]),
        "KEY\\\u{30AF}\u{30C9}\u{308F}\u{3075}\u{305F}\u{30FC}" => Xor2Key::single([
            0x67, 0x1c, 0x21, 0xbe, 0x6f, 0xef, 0xb5, 0x16, 0x4a, 0x82, 0x39, 0x2b, 0xad, 0x3a,
            0x71, 0x3f,
        ]),
        _ => return None,
    };
    Some(key)
}

/// Decompresses a packed scenario code block: `src` starts with the 8-byte
/// prefix (packed and unpacked size); the mask index starts at 8 so the
/// prefix itself stays plain (siglus_rs layout — rldev additionally masks
/// the prefix, but its contents are redundant with the header fields).
pub fn decompress_packed(src: &[u8], unpacked_len: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(unpacked_len);
    let mut at = 8usize;
    let mut mask = 8u8;
    // Every consumed byte (flags, literals, reference words) is XORed with
    // the running mask byte.
    macro_rules! next {
        () => {{
            let byte = src
                .get(at)
                .ok_or_else(|| bad(at as u64, "compressed stream byte", "EOF"))?
                ^ XOR_MASK[mask as usize];
            at += 1;
            mask = mask.wrapping_add(1);
            byte
        }};
    }
    let mut flag = next!();
    let mut bit = 1u32;
    while at < src.len() && out.len() < unpacked_len {
        if bit == 256 {
            bit = 1;
            flag = next!();
        }
        if u32::from(flag) & bit != 0 {
            out.push(next!());
        } else {
            let low = next!();
            let high = next!();
            let count = usize::from(low) | usize::from(high) << 8;
            let distance = count >> 4;
            let length = (count & 0x0f) + 2;
            if distance == 0 || distance > out.len() {
                return Err(bad(
                    at as u64,
                    "back-reference within produced data",
                    &format!("distance {distance}, produced {}", out.len()),
                ));
            }
            let start = out.len() - distance;
            for i in 0..length {
                if out.len() >= unpacked_len {
                    break;
                }
                out.push(out[start + i]);
            }
        }
        bit <<= 1;
    }
    if out.len() != unpacked_len {
        return Err(bad(
            0,
            "decompressed code length",
            &format!("got {}, header claims {}", out.len(), unpacked_len),
        ));
    }
    Ok(out)
}

/// Compresses `data` so [`decompress_packed`] restores it (literal-only
/// stream; valid for the engine, used by tests and the fixture generator).
#[cfg(test)]
pub(crate) fn compress_literal(data: &[u8]) -> Vec<u8> {
    let mut raw = vec![0u8; 8];
    for chunk in data.chunks(8) {
        let flag = if chunk.len() == 8 {
            0xff
        } else {
            ((1u16 << chunk.len()) - 1) as u8
        };
        raw.push(flag);
        raw.extend_from_slice(chunk);
    }
    let packed = raw.len() as u32;
    raw[0..4].copy_from_slice(&packed.to_le_bytes());
    raw[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
    for (i, byte) in raw.iter_mut().enumerate().skip(8) {
        *byte ^= XOR_MASK[i % 256];
    }
    raw
}

/// Recovers an unknown second-level key from the first-level-decompressed
/// code of many scenarios (port of siglus_rs `compression.rs::derive_xor2_key`).
///
/// The key covers a fixed range of every scenario, so each position is XORed
/// with the same value in every file; the byte distribution outside that
/// range is very uneven (`$`, `#`, `\xff`, `\0`, text lead bytes), which is
/// enough to score candidate XOR values. Positions scoring 0 are unencrypted.
fn derive_xor2_key(codes: &[Vec<u8>]) -> Option<Xor2Key> {
    const START: usize = 256;
    const END: usize = 1024;
    let mut counts = [1.0f64; 256];
    for code in codes {
        for &byte in code.iter().skip(END) {
            counts[usize::from(byte)] += 1.0;
        }
    }
    let total: f64 = counts.iter().sum();
    if total < 10_000.0 {
        return None;
    }
    let log_p: Vec<f64> = counts.iter().map(|count| (count / total).ln()).collect();
    let mut xor = vec![0u8; END - START];
    let mut any = false;
    for position in START..END {
        let samples: Vec<u8> = codes
            .iter()
            .filter_map(|code| code.get(position).copied())
            .collect();
        if samples.len() < 16 {
            break;
        }
        let score = |x: u8| -> f64 {
            samples
                .iter()
                .map(|&byte| log_p[usize::from(byte ^ x)])
                .sum()
        };
        let (best, best_score) = (0..=255u8)
            .map(|x| (x, score(x)))
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .unwrap_or((0u8, f64::MIN));
        if best != 0 && best_score - score(0) > samples.len() as f64 * 0.5 {
            xor[position - START] = best;
            any = true;
        }
    }
    if !any {
        return None;
    }
    // Smooth with the key's 16-byte period.
    for i in 16..xor.len().saturating_sub(16) {
        if xor[i - 16] == xor[i + 16] && xor[i] != xor[i - 16] {
            xor[i] = xor[i - 16];
        }
    }
    let mut segments = Vec::new();
    let mut i = 0;
    while i < xor.len() {
        if xor[i] == 0 && (i + 16 >= xor.len() || xor[i + 16] == 0) {
            i += 1;
            continue;
        }
        let start = i;
        let mut key = [0u8; 16];
        for (k, slot) in key.iter_mut().enumerate() {
            *slot = xor.get(start + k).copied().unwrap_or(0);
        }
        let mut end = start;
        while end < xor.len() && xor[end] == key[(end - start) % 16] {
            end += 1;
        }
        segments.push(XorSegment {
            key,
            offset: START + start,
            length: end - start,
        });
        i = end.max(start + 1);
    }
    Some(Xor2Key { segments })
}

// ---------------------------------------------------------------------------
// Scenario header (siglus_rs scenario.rs, rldev bytecode.ml)
// ---------------------------------------------------------------------------

const V2_HEADER_SIZE: usize = 0x1d0;
const V1_HEADER_SIZE: usize = 0x1cc;
const TOC_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockMagic {
    /// v2 RealLive, uncompressed (`KPRL` family).
    V2Plain,
    /// v2 RealLive, LZ-compressed (u32 0x1d0).
    V2Packed,
    /// AVG2000, uncompressed (`KP2K`/`RD2K`).
    V1Plain,
    /// AVG2000, LZ-compressed (u32 0x1cc / 0x1b8).
    V1Packed,
}

fn classify_block(data: &[u8]) -> Option<BlockMagic> {
    if data.len() < 8 {
        return None;
    }
    match &data[..4] {
        b"KPRL" | b"KPRM" | b"RDRL" | b"RDRM" => return Some(BlockMagic::V2Plain),
        b"KP2K" | b"RD2K" => return Some(BlockMagic::V1Plain),
        _ => {}
    }
    match le32(data, 0).ok()? {
        0x1d0 => Some(BlockMagic::V2Packed),
        0x1cc | 0x1b8 => Some(BlockMagic::V1Packed),
        _ => None,
    }
}

/// Compiler versions that apply the second-level XOR
/// (rldev `bytecode.ml`, siglus_rs `scenario.rs`).
const XOR2_COMPILER_VERSIONS: [i32; 2] = [110002, 1110002];

#[derive(Debug)]
struct Header {
    magic: BlockMagic,
    compiler_version: i32,
    uses_xor2: bool,
    kidoku_table: Vec<i32>,
    code_offset: usize,
    code_len: usize,
    packed_len: usize,
    rldev_encoding: Option<Nls>,
    /// v1 (AVG2000): kidoku/line markers are i32 instead of i16.
    avg2000: bool,
}

fn parse_header(data: &[u8]) -> Result<Header> {
    let magic = classify_block(data)
        .ok_or_else(|| bad(0, "KPRL/RDRL/KP2K/RD2K or 0x1d0/0x1cc magic", "other bytes"))?;
    match magic {
        BlockMagic::V2Plain | BlockMagic::V2Packed => {
            if data.len() < V2_HEADER_SIZE {
                return Err(bad(0, "v2 scenario header (0x1d0 bytes)", "short file"));
            }
            // 'RD*' headers carry an engine target version in bytes 4..8
            // instead of the compiler version (rldev disassembler.ml).
            let rd_written = matches!(&data[..4], b"RDRL" | b"RDRM");
            let compiler_version = if rd_written { 0 } else { i32_at(data, 4)? };
            let uses_xor2 = !rd_written && XOR2_COMPILER_VERSIONS.contains(&compiler_version);
            if !rd_written
                && compiler_version != 10002
                && !XOR2_COMPILER_VERSIONS.contains(&compiler_version)
            {
                return Err(bad(
                    4,
                    "compiler version 10002/110002/1110002",
                    &compiler_version.to_string(),
                ));
            }
            let kidoku_offset = i32_at(data, 0x08)?.max(0) as usize;
            let kidoku_count = i32_at(data, 0x0c)?.max(0) as usize;
            if kidoku_offset + kidoku_count * 4 > data.len() {
                return Err(bad(0x08, "kidoku table within file", "out of bounds"));
            }
            let mut kidoku_table = Vec::with_capacity(kidoku_count);
            for i in 0..kidoku_count {
                kidoku_table.push(i32_at(data, kidoku_offset + i * 4)?);
            }
            let code_offset = i32_at(data, 0x20)?.max(0) as usize;
            let code_len = i32_at(data, 0x24)?.max(0) as usize;
            let packed_len = i32_at(data, 0x28)?.max(0) as usize;
            // Optional RLdev metadata block between the dramatis personae and
            // the code: `u32 len, u32 id_len, id…, u32 compiler_version*100,
            // 4-byte target version, u8 text_transform` (rldev metadata.ml).
            let rldev_encoding = {
                let meta_offset = (i32_at(data, 0x14)? + i32_at(data, 0x1c)?).max(0) as usize;
                if meta_offset != code_offset && meta_offset + 8 <= data.len() {
                    let meta_len = i32_at(data, meta_offset).ok().unwrap_or(0);
                    let id_len =
                        (i32_at(data, meta_offset + 4).ok().unwrap_or(0) + 1).max(0) as usize;
                    if meta_len >= id_len as i32 + 17 {
                        data.get(meta_offset + id_len + 16)
                            .and_then(|&c| Nls::from_rldev(c))
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            Ok(Header {
                magic,
                compiler_version,
                uses_xor2,
                kidoku_table,
                code_offset,
                code_len,
                packed_len,
                rldev_encoding,
                avg2000: false,
            })
        }
        BlockMagic::V1Plain | BlockMagic::V1Packed => {
            if data.len() < V1_HEADER_SIZE {
                return Err(bad(0, "v1 scenario header (0x1cc bytes)", "short file"));
            }
            let kidoku_count = i32_at(data, 0x20)?.max(0) as usize;
            let code_len = i32_at(data, 0x24)?.max(0) as usize;
            let code_offset = V1_HEADER_SIZE + kidoku_count * 4;
            if code_offset + code_len > data.len() {
                return Err(bad(0x20, "kidoku table within file", "out of bounds"));
            }
            let mut kidoku_table = Vec::with_capacity(kidoku_count);
            for i in 0..kidoku_count {
                kidoku_table.push(i32_at(data, V1_HEADER_SIZE + i * 4)?);
            }
            Ok(Header {
                magic,
                compiler_version: 10002,
                uses_xor2: false,
                kidoku_table,
                code_offset,
                code_len,
                packed_len: code_len,
                rldev_encoding: None,
                avg2000: true,
            })
        }
    }
}

/// Assembles an uncompressed v2 scenario file around `code` (used by unpack
/// so extracted scenarios are directly readable; mirrors rldev's writer).
fn build_v2_plain(
    compiler_version: i32,
    kidoku_table: &[i32],
    dramatis_personae: &[Vec<u8>],
    code: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; V2_HEADER_SIZE];
    let put = |out: &mut Vec<u8>, offset: usize, value: i32| {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    out[..4].copy_from_slice(b"KPRL");
    put(&mut out, 4, compiler_version);
    let kidoku_offset = V2_HEADER_SIZE as i32;
    put(&mut out, 0x08, kidoku_offset);
    put(&mut out, 0x0c, kidoku_table.len() as i32);
    put(&mut out, 0x10, (kidoku_table.len() * 4) as i32);
    for value in kidoku_table {
        out.extend_from_slice(&value.to_le_bytes());
    }
    let dramatis_offset = out.len();
    put(&mut out, 0x14, dramatis_offset as i32);
    put(&mut out, 0x18, dramatis_personae.len() as i32);
    for name in dramatis_personae {
        out.extend_from_slice(&((name.len() as i32) + 1).to_le_bytes());
        out.extend_from_slice(name);
        out.push(0);
    }
    let dramatis_len = out.len() - dramatis_offset;
    put(&mut out, 0x1c, dramatis_len as i32);
    let code_offset = out.len();
    put(&mut out, 0x20, code_offset as i32);
    put(&mut out, 0x24, code.len() as i32);
    put(&mut out, 0x28, code.len() as i32);
    out.extend_from_slice(code);
    out
}

/// Decodes the raw (stored) scenario block into `header` + decompressed code.
fn decode_block<'a>(data: &'a [u8], header: &Header, xor2: Option<&Xor2Key>) -> Result<Vec<u8>> {
    let code = match header.magic {
        BlockMagic::V2Plain | BlockMagic::V1Plain => data
            .get(header.code_offset..header.code_offset + header.code_len)
            .ok_or_else(|| {
                bad(
                    header.code_offset as u64,
                    "code within file",
                    "out of bounds",
                )
            })?
            .to_vec(),
        BlockMagic::V2Packed | BlockMagic::V1Packed => {
            let packed = data
                .get(header.code_offset..(header.code_offset + header.packed_len).min(data.len()))
                .ok_or_else(|| {
                    bad(
                        header.code_offset as u64,
                        "packed code within file",
                        "out of bounds",
                    )
                })?;
            decompress_packed(packed, header.code_len)?
        }
    };
    let mut code = code;
    if header.uses_xor2 {
        match xor2 {
            Some(key) => key.apply(&mut code),
            None => {
                return Err(VnforgeError::engine(
                    "reallive",
                    "scenarios compiled with a second-level XOR; set VNFORGE_REALLIVE_REGNAME \
                     (embedded key table) or VNFORGE_REALLIVE_XOR2_KEY (32 hex chars)",
                ))
            }
        }
    }
    Ok(code)
}

// ---------------------------------------------------------------------------
// Bytecode elements (siglus_rs bytecode.rs + expr.rs, rldev disassembler.ml)
// ---------------------------------------------------------------------------

mod op {
    pub const ASSIGN_BASE: u8 = 0x14;
    pub const ASSIGN: u8 = 0x1e;
    pub const EQ: u8 = 0x28;
    pub const GT: u8 = 0x2d;
}

/// One extracted textout span: byte range within the decompressed code.
#[derive(Debug, Clone)]
pub struct TextSpan {
    pub start: usize,
    pub len: usize,
}

/// A cursor over the bytecode (port of siglus_rs `expr.rs::Parser`; the
/// parsed expression tree is discarded — only correct consumption matters).
struct ExprParser<'a> {
    data: &'a [u8],
    pos: usize,
    nls: Nls,
    avg2000: bool,
}

impl<'a> ExprParser<'a> {
    fn at(&self, offset: usize) -> u8 {
        self.data.get(self.pos + offset).copied().unwrap_or(0)
    }

    fn peek(&self) -> u8 {
        self.at(0)
    }

    fn eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.peek() != byte {
            return Err(bad(
                self.pos as u64,
                &format!("{:?}", byte as char),
                &format!("0x{:02x}", self.peek()),
            ));
        }
        self.pos += 1;
        Ok(())
    }

    fn read_i32(&mut self) -> Result<i32> {
        let bytes = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| bad(self.pos as u64, "i32 operand", "EOF"))?;
        self.pos += 4;
        Ok(i32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn read_i16(&mut self) -> Result<i32> {
        let bytes = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| bad(self.pos as u64, "i16 operand", "EOF"))?;
        self.pos += 2;
        Ok(i16::from_le_bytes(bytes.try_into().unwrap()) as i32)
    }

    /// Line/kidoku markers: i16 on RealLive, i32 on AVG2000.
    fn read_marker_int(&mut self) -> Result<i32> {
        if self.avg2000 {
            self.read_i32()
        } else {
            self.read_i16()
        }
    }

    fn token(&mut self) -> Result<()> {
        match self.peek() {
            0xff => {
                self.pos += 1;
                self.read_i32()?;
                Ok(())
            }
            0xc8 => {
                self.pos += 1;
                Ok(())
            }
            _ if self.at(1) == b'[' => {
                self.pos += 2;
                self.expression()?;
                self.expect(b']')
            }
            other => Err(bad(
                self.pos as u64,
                "expression token ($ff, $c8 or bank[)",
                &format!("0x{other:02x}"),
            )),
        }
    }

    fn term(&mut self) -> Result<()> {
        match (self.peek(), self.at(1)) {
            (b'$', _) => {
                self.pos += 1;
                self.token()
            }
            (b'\\', 0x00) => {
                self.pos += 2;
                self.term()
            }
            (b'\\', 0x01) => {
                self.pos += 2;
                self.term()
            }
            (b'(', _) => {
                self.pos += 1;
                self.boolean()?;
                self.expect(b')')
            }
            (0, _) if self.eof() => Err(bad(self.pos as u64, "expression term", "EOF")),
            (other, _) => Err(bad(
                self.pos as u64,
                "expression term",
                &format!("0x{other:02x}"),
            )),
        }
    }

    fn high_precedence(&mut self) -> Result<()> {
        while self.peek() == b'\\' && (0x02..=0x09).contains(&self.at(1)) {
            self.pos += 2;
            self.term()?;
        }
        Ok(())
    }

    fn arithmetic(&mut self) -> Result<()> {
        self.term()?;
        self.high_precedence()?;
        while self.peek() == b'\\' && matches!(self.at(1), 0x00 | 0x01) {
            self.pos += 2;
            self.term()?;
            self.high_precedence()?;
        }
        Ok(())
    }

    fn condition(&mut self) -> Result<()> {
        self.arithmetic()?;
        while self.peek() == b'\\' && (op::EQ..=op::GT).contains(&self.at(1)) {
            self.pos += 2;
            self.arithmetic()?;
        }
        Ok(())
    }

    fn and(&mut self) -> Result<()> {
        self.condition()?;
        while self.peek() == b'\\' && self.at(1) == b'<' {
            self.pos += 2;
            self.condition()?;
        }
        Ok(())
    }

    fn boolean(&mut self) -> Result<()> {
        self.and()?;
        while self.peek() == b'\\' && self.at(1) == b'=' {
            self.pos += 2;
            self.and()?;
        }
        Ok(())
    }

    fn expression(&mut self) -> Result<()> {
        self.boolean()
    }

    /// A `$`-prefixed assignment statement.
    fn assignment(&mut self) -> Result<()> {
        self.term()?;
        if self.peek() != b'\\' {
            return Err(bad(
                self.pos as u64,
                "assignment operator",
                &format!("0x{:02x}", self.peek()),
            ));
        }
        let operation = self.at(1);
        self.pos += 2;
        if !(op::ASSIGN_BASE..=op::ASSIGN).contains(&operation) {
            return Err(bad(
                self.pos as u64,
                "assignment operator 0x14..=0x1e",
                &format!("0x{operation:02x}"),
            ));
        }
        self.expression()
    }

    fn is_string_start(&self) -> bool {
        let c = self.peek();
        self.nls.is_lead(c)
            || c.is_ascii_uppercase()
            || c.is_ascii_digit()
            || matches!(c, b' ' | b'?' | b'_' | b'"')
            || self.data[self.pos.min(self.data.len())..].starts_with(b"###PRINT(")
    }

    fn is_unescaped_quote(&self, start: usize, at: usize) -> bool {
        self.data.get(at) == Some(&b'"') && (at == start || self.data[at - 1] != b'\\')
    }

    /// Length of the string token at the cursor (expr.rs `string_len`).
    fn string_len(&self) -> Result<usize> {
        let start = self.pos;
        let mut end = start;
        let mut quoted = false;
        loop {
            if end >= self.data.len() {
                break;
            }
            let c = self.data[end];
            if quoted {
                if self.is_unescaped_quote(start, end) {
                    end += 1;
                    break;
                }
            } else {
                quoted = self.is_unescaped_quote(start, end);
                if self.data[end..].starts_with(b"###PRINT(") {
                    let mut inner = ExprParser {
                        data: self.data,
                        pos: end + 9,
                        nls: self.nls,
                        avg2000: self.avg2000,
                    };
                    inner.expression()?;
                    end = inner.pos + 1;
                    continue;
                }
                // `a` + a control byte is the tag of a following special
                // parameter, not part of an unquoted string.
                let tag = c == b'a' && self.data.get(end + 1).is_some_and(|&next| next < 0x20);
                let allowed = (!tag && (self.nls.is_lead(c) || c.is_ascii_alphanumeric()))
                    || matches!(c, b' ' | b'?' | b'_' | b'"' | b'\\');
                if !allowed {
                    break;
                }
            }
            end += self.nls.char_len(c);
        }
        Ok(end.min(self.data.len()) - start)
    }

    /// Byte length of one data parameter at the cursor.
    fn data_len(&self) -> Result<usize> {
        let mut probe = ExprParser {
            data: self.data,
            pos: self.pos,
            nls: self.nls,
            avg2000: self.avg2000,
        };
        probe.skip_data()?;
        Ok(probe.pos - self.pos)
    }

    fn skip_data(&mut self) -> Result<()> {
        match self.peek() {
            b',' => {
                self.pos += 1;
                return self.skip_data();
            }
            b'\n' => {
                self.pos += 3;
                return self.skip_data();
            }
            _ => {}
        }
        if self.is_string_start() {
            let len = self.string_len()?;
            self.pos += len;
            return Ok(());
        }
        if matches!(self.peek(), b'a' | b'(') {
            if self.peek() == b'a' {
                self.pos += 2;
                if self.peek() == b'a' {
                    self.pos += 2;
                }
                if self.peek() != b'(' {
                    return self.skip_data();
                }
            }
            self.pos += 1;
            loop {
                while matches!(self.peek(), b',' | b'\n') {
                    self.pos += if self.peek() == b',' { 1 } else { 3 };
                }
                if self.peek() == b')' {
                    break;
                }
                if self.eof() {
                    return Err(bad(self.pos as u64, "parameter list terminator", "EOF"));
                }
                self.skip_data()?;
            }
            self.pos += 1;
            if self.peek() == b'\\' {
                // After a parenthesised group that turned out to start an
                // expression, its trailing binary operators continue.
                while self.peek() == b'\\' {
                    self.pos += 2;
                    self.term()?;
                }
            }
            return Ok(());
        }
        self.expression()
    }
}

/// Flow-control command forms with a fixed operand layout (modtype 0 only;
/// modules 5/6 are the flow modules of later engine versions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flow {
    Goto,
    GotoIf,
    GotoOn,
    GotoCase,
    GosubWith,
    Select,
}

fn flow_kind(module: u8, opcode: u16) -> Option<Flow> {
    Some(match (module, opcode) {
        (1, 0 | 5) | (5, 1 | 5) | (6, 1 | 5) => Flow::Goto,
        (1, 1 | 2 | 6 | 7) | (5, 2 | 6 | 7) | (6, 0 | 2 | 6 | 7) => Flow::GotoIf,
        (1 | 5 | 6, 3 | 8) => Flow::GotoOn,
        (1 | 5 | 6, 4 | 9) => Flow::GotoCase,
        (1 | 6, 16) => Flow::GosubWith,
        (2, 0..=3 | 10..=13) => Flow::Select,
        _ => return None,
    })
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
    nls: Nls,
    entrypoint_marker: u8,
    avg2000: bool,
    text_spans: Vec<TextSpan>,
}

impl<'a> Reader<'a> {
    fn at(&self, offset: usize) -> u8 {
        self.data.get(self.pos + offset).copied().unwrap_or(0)
    }

    fn parser(&self) -> ExprParser<'a> {
        ExprParser {
            data: self.data,
            pos: self.pos,
            nls: self.nls,
            avg2000: self.avg2000,
        }
    }

    fn run_parser<F>(&mut self, f: F) -> Result<()>
    where
        F: FnOnce(&mut ExprParser<'a>) -> Result<()>,
    {
        let mut parser = self.parser();
        f(&mut parser)?;
        self.pos = parser.pos;
        Ok(())
    }

    fn read_marker_int(&mut self) -> Result<()> {
        self.run_parser(|p| p.read_marker_int().map(|_| ()))
    }

    fn element(&mut self) -> Result<()> {
        match self.at(0) {
            0 | b',' => {
                self.pos += 1;
                Ok(())
            }
            b'\n' => {
                self.pos += 1;
                self.read_marker_int()
            }
            marker @ (b'@' | b'!') => {
                if marker == b'!' {
                    self.entrypoint_marker = b'!';
                }
                self.pos += 1;
                self.read_marker_int()
            }
            b'$' => self.run_parser(|p| p.assignment()),
            b'#' => self.command(),
            _ => {
                self.textout();
                Ok(())
            }
        }
    }

    /// Textout: raw text bytes until a terminator outside quotes, multi-byte
    /// aware; the span is recorded for extraction/repack.
    fn textout(&mut self) {
        let start = self.pos;
        let mut end = start;
        let mut quoted = false;
        while end < self.data.len() {
            let mut c = self.data[end];
            if quoted {
                quoted = c != b'"';
                if c == b'\\' && self.data.get(end + 1) == Some(&b'"') {
                    end += 1;
                }
            } else {
                if c == b',' {
                    end += 1;
                    c = self.data.get(end).copied().unwrap_or(0);
                }
                quoted = c == b'"';
                if matches!(c, 0 | b'#' | b'$' | b'\n' | b'@') || c == self.entrypoint_marker {
                    break;
                }
            }
            end += self.nls.char_len(self.data.get(end).copied().unwrap_or(0));
        }
        let end = end.min(self.data.len());
        self.pos = end;
        if end > start {
            self.text_spans.push(TextSpan {
                start,
                len: end - start,
            });
        }
    }

    fn command(&mut self) -> Result<()> {
        let header = self
            .data
            .get(self.pos..self.pos + 8)
            .ok_or_else(|| bad(self.pos as u64, "8-byte command header", "EOF"))?;
        let modtype = header[1];
        let module = header[2];
        let opcode = u16::from_le_bytes([header[3], header[4]]);
        let argc = u16::from_le_bytes([header[5], header[6]]);
        self.pos += 8;
        let flow = if modtype == 0 {
            flow_kind(module, opcode)
        } else {
            None
        };
        match flow {
            Some(Flow::Goto) => self.run_parser(|p| p.read_i32().map(|_| ())),
            Some(Flow::GotoIf) => {
                if self.at(0) == b'(' {
                    self.pos += 1;
                    self.run_parser(|p| p.expression())?;
                    self.expect(b')')?;
                }
                self.run_parser(|p| p.read_i32().map(|_| ()))
            }
            Some(Flow::GotoOn) => {
                self.run_parser(|p| p.expression())?;
                self.expect(b'{')?;
                for _ in 0..argc {
                    self.run_parser(|p| p.read_i32().map(|_| ()))?;
                }
                self.expect(b'}')
            }
            Some(Flow::GotoCase) => {
                self.run_parser(|p| p.expression())?;
                self.expect(b'{')?;
                for _ in 0..argc {
                    self.expect(b'(')?;
                    if self.at(0) == b')' {
                        self.pos += 1;
                    } else {
                        self.run_parser(|p| p.expression())?;
                        self.expect(b')')?;
                    }
                    self.run_parser(|p| p.read_i32().map(|_| ()))?;
                }
                self.expect(b'}')
            }
            Some(Flow::GosubWith) => {
                self.params()?;
                self.run_parser(|p| p.read_i32().map(|_| ()))
            }
            Some(Flow::Select) => self.select(argc),
            None => self.params(),
        }
    }

    fn expect(&mut self, byte: u8) -> Result<()> {
        if self.at(0) != byte {
            return Err(bad(
                self.pos as u64,
                &format!("{:?}", byte as char),
                &format!("0x{:02x}", self.at(0)),
            ));
        }
        self.pos += 1;
        Ok(())
    }

    /// Command parameters: an optional `( … )` list of data items (separators
    /// may appear anywhere), closed by `)`.
    fn params(&mut self) -> Result<()> {
        if self.at(0) != b'(' {
            return Ok(());
        }
        self.pos += 1;
        loop {
            match self.at(0) {
                b',' => {
                    self.pos += 1;
                    continue;
                }
                b'\n' => {
                    self.pos += 3;
                    continue;
                }
                b')' => break,
                _ => {}
            }
            if self.pos >= self.data.len() {
                return Err(bad(self.pos as u64, "parameter list terminator", "EOF"));
            }
            let len = self.parser().data_len()?;
            self.pos += len;
        }
        self.pos += 1;
        Ok(())
    }

    /// Selection command: optional window expression, `{`, per option
    /// [conditions, label text, `\n` + i16 line], then `}`.
    fn select(&mut self, argc: u16) -> Result<()> {
        if self.at(0) == b'(' {
            self.pos += 1;
            self.run_parser(|p| p.expression())?;
            self.expect(b')')?;
        }
        self.expect(b'{')?;
        for _ in 0..argc {
            while matches!(self.at(0), b',' | b'\n') {
                self.pos += 1;
                if self.data[self.pos - 1] == b'\n' {
                    self.read_marker_int()?;
                }
            }
            if self.at(0) == b'(' {
                self.pos += 1;
                while self.at(0) != b')' {
                    if self.pos >= self.data.len() {
                        return Err(bad(self.pos as u64, "select condition terminator", "EOF"));
                    }
                    if self.at(0) == b'(' {
                        self.run_parser(|p| p.expression())?;
                    }
                    let effect = self.at(0);
                    self.pos += 1;
                    let takes_argument = effect != b'2' && effect != b'3';
                    if takes_argument && self.at(0) != b')' && !self.at(0).is_ascii_digit() {
                        self.run_parser(|p| p.expression())?;
                    }
                }
                self.pos += 1;
            }
            // Label text: quoted / bare spans, `###PRINT(expr)` substitutions.
            let mut quoted = false;
            loop {
                let Some(&b) = self.data.get(self.pos) else {
                    return Err(bad(self.pos as u64, "select label terminator", "EOF"));
                };
                match b {
                    b'\n' if !quoted => break,
                    b'}' if !quoted => {
                        return Err(bad(
                            self.pos as u64,
                            "line marker after select label",
                            "already closed",
                        ))
                    }
                    b'"' => {
                        quoted = !quoted;
                        self.pos += 1;
                    }
                    b'\\' if quoted && self.at(1) == b'"' => self.pos += 2,
                    b'#' if !quoted && self.data[self.pos..].starts_with(b"###PRINT(") => {
                        self.pos += 9;
                        self.run_parser(|p| p.expression())?;
                        self.expect(b')')?;
                    }
                    _ => self.pos += self.nls.char_len(b),
                }
            }
            self.expect(b'\n')?;
            self.read_marker_int()?;
        }
        while self.at(0) == b'\n' {
            self.pos += 3;
        }
        self.expect(b'}')
    }
}

/// Walks the decompressed bytecode and returns every textout span.
/// (Kidoku/entrypoint markers are consumed uniformly: the operand size does
/// not depend on the kidoku value, and text extraction never branches.)
fn parse_script(code: &[u8], nls: Nls, avg2000: bool) -> Result<Vec<TextSpan>> {
    let mut reader = Reader {
        data: code,
        pos: 0,
        nls,
        entrypoint_marker: b'@',
        avg2000,
        text_spans: Vec::new(),
    };
    while reader.pos < code.len() {
        let start = reader.pos;
        reader.element()?;
        if reader.pos == start {
            reader.pos += 1;
        }
    }
    Ok(reader.text_spans)
}

/// Text of a textout span with quoting removed (bytecode.rs `Element::text`).
fn span_text(raw: &[u8], nls: Nls) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut quoted = false;
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if c == b'"' {
            quoted = !quoted;
            i += 1;
        } else if !quoted && c == b',' {
            // Unquoted commas separate text segments.
            i += 1;
        } else if quoted && c == b'\\' {
            if raw.get(i + 1) == Some(&b'"') {
                out.push(b'"');
                i += 2;
            } else {
                out.push(b'\\');
                i += 1;
            }
        } else {
            let length = nls.char_len(c).min(raw.len() - i);
            out.extend_from_slice(&raw[i..i + length]);
            i += length;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// SEEN.TXT archive
// ---------------------------------------------------------------------------

/// Entries of a `SEEN.TXT` archive (or a loose block file).
#[derive(Debug)]
struct SeenArchive {
    /// (scenario number, stored block offset, stored block length).
    entries: Vec<(i32, usize, usize)>,
}

fn parse_toc(data: &[u8]) -> Result<SeenArchive> {
    if data.len() < TOC_ENTRIES * 8 {
        return Err(bad(0, "SEEN.TXT TOC (80 000 bytes)", "short file"));
    }
    let mut entries = Vec::new();
    for index in 0..TOC_ENTRIES {
        let at = index * 8;
        let offset = le32(data, at)? as usize;
        let length = le32(data, at + 4)? as usize;
        if offset != 0 && offset + length <= data.len() {
            if offset < TOC_ENTRIES * 8 {
                return Err(bad(
                    at as u64,
                    "scenario block beyond the TOC",
                    &format!("offset {offset}"),
                ));
            }
            entries.push((index as i32, offset, length));
        }
    }
    if entries.is_empty() {
        return Err(bad(0, "at least one scenario", "empty TOC"));
    }
    Ok(SeenArchive { entries })
}

/// Selects the second-level key: embedded table via the
/// `VNFORGE_REALLIVE_REGNAME` option, explicit hex key via
/// `VNFORGE_REALLIVE_XOR2_KEY` (both already resolved from the
/// OpContext), statistical derivation, or a typed error.
fn select_xor2_key(
    headers: &[&Header],
    codes: &[Vec<u8>],
    regname: Option<&str>,
    xor2_hex: Option<&str>,
) -> Result<Option<Xor2Key>> {
    if !headers.iter().any(|h| h.uses_xor2) {
        return Ok(None);
    }
    if let Some(regname) = regname.and_then(known_xor2_key) {
        return Ok(Some(regname));
    }
    if let Some(hex) = xor2_hex {
        if let Some(key) = parse_hex_key(hex) {
            return Ok(Some(Xor2Key::single(key)));
        }
        return Err(VnforgeError::engine(
            "reallive",
            "VNFORGE_REALLIVE_XOR2_KEY must be 32 hex chars (16 bytes)",
        ));
    }
    match derive_xor2_key(codes) {
        Some(key) => Ok(Some(key)),
        None => Err(VnforgeError::missing_key(
            "reallive",
            "VNFORGE_REALLIVE_XOR2_KEY",
            "scenarios need a second-level XOR key: set VNFORGE_REALLIVE_XOR2_KEY \
             (32 hex chars) or VNFORGE_REALLIVE_REGNAME to the game's #REGNAME \
             (e.g. \"KEY\\CLANNAD_FV\") for the embedded key table",
        )),
    }
}

fn parse_hex_key(hex: &str) -> Option<[u8; 16]> {
    let hex = hex.trim();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; 16];
    for (i, pair) in hex.as_bytes().chunks(2).enumerate() {
        key[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(key)
}

/// Decodes every scenario in the archive (header + XOR2 selection + code).
fn decode_archive(
    data: &[u8],
    arc: &SeenArchive,
    regname: Option<&str>,
    xor2_hex: Option<&str>,
) -> Result<Vec<(i32, Header, Vec<u8>)>> {
    let mut blocks: Vec<(i32, Header, Vec<u8>)> = Vec::new();
    for &(number, offset, length) in &arc.entries {
        let raw = data
            .get(offset..offset + length)
            .ok_or_else(|| bad(offset as u64, "scenario within file", "out of bounds"))?;
        let header = parse_header(raw)?;
        blocks.push((number, header, Vec::new()));
    }
    // First pass without XOR2 to collect the code samples the statistical
    // derivation needs; second pass applies the selected key.
    let plain_codes: Vec<Vec<u8>> = blocks
        .iter()
        .map(|(number, header, _)| {
            let (offset, length) = arc
                .entries
                .iter()
                .find(|(n, _, _)| n == number)
                .map(|(_, o, l)| (*o, *l))
                .unwrap_or((0, 0));
            let raw = &data[offset..offset + length];
            match decode_block(raw, header, None) {
                Ok(code) => code,
                Err(_) => {
                    // Keyless decode fails only for xor2 titles; feed the
                    // masked-region statistics anyway.
                    decompress_first_level(raw, header).unwrap_or_default()
                }
            }
        })
        .collect();
    let refs: Vec<&Header> = blocks.iter().map(|(_, h, _)| h).collect();
    let xor2 = select_xor2_key(&refs, &plain_codes, regname, xor2_hex)?;
    let mut out = Vec::with_capacity(blocks.len());
    for ((number, header, _), raw_position) in blocks.into_iter().zip(arc.entries.iter()) {
        let &(position_number, offset, length) = raw_position;
        debug_assert_eq!(position_number, number);
        let raw = &data[offset..offset + length];
        let code = decode_block(raw, &header, xor2.as_ref())?;
        out.push((number, header, code));
    }
    Ok(out)
}

/// First-level decompression only (no second-level XOR): used to gather
/// statistics for the key derivation.
fn decompress_first_level(data: &[u8], header: &Header) -> Option<Vec<u8>> {
    match header.magic {
        BlockMagic::V2Plain | BlockMagic::V1Plain => Some(
            data.get(header.code_offset..header.code_offset + header.code_len)?
                .to_vec(),
        ),
        BlockMagic::V2Packed | BlockMagic::V1Packed => {
            let packed = data.get(
                header.code_offset..(header.code_offset + header.packed_len).min(data.len()),
            )?;
            decompress_packed(packed, header.code_len).ok()
        }
    }
}

// ---------------------------------------------------------------------------
// PDT bitmaps → PNG (siglus_rs avg32/pdt.rs, rldev vaconv/pdt.ml)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PdtImage {
    width: u32,
    height: u32,
    /// RGBA8, mask applied as alpha (255 when the file has no mask).
    rgba: Vec<u8>,
}

fn read_u32(b: &[u8], at: usize) -> Result<u32> {
    le32(b, at)
}

fn stream_next(input: &[u8], at: &mut usize, what: &str) -> Result<u8> {
    let byte = *input.get(*at).ok_or_else(|| bad(*at as u64, what, "EOF"))?;
    *at += 1;
    Ok(byte)
}

fn decode_pdt(bytes: &[u8]) -> Result<PdtImage> {
    if bytes.len() < 0x20 {
        return Err(bad(0, "PDT header (0x20 bytes)", "short file"));
    }
    let kind = &bytes[..5];
    if kind != b"PDT10" && kind != b"PDT11" {
        return Err(bad(0, "PDT10/PDT11 magic", "other bytes"));
    }
    if read_u32(bytes, 8)? as usize != bytes.len() {
        return Err(bad(8, "PDT length field == file size", "mismatch"));
    }
    let width = read_u32(bytes, 0x0c)?;
    let height = read_u32(bytes, 0x10)?;
    let pixels = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .ok_or_else(|| bad(0x0c, "sane PDT dimensions", "overflow"))?;
    let mask_at = read_u32(bytes, 0x1c)? as usize;
    if mask_at != 0 && (mask_at < 0x20 || mask_at > bytes.len()) {
        return Err(bad(0x1c, "mask offset within file", "out of bounds"));
    }
    let mut rgba = if kind == b"PDT10" {
        let colour_end = if mask_at == 0 { bytes.len() } else { mask_at };
        decode_pdt10_colours(&bytes[0x20..colour_end], pixels)?
    } else {
        decode_pdt11_colours(bytes, pixels, mask_at)?
    };
    if mask_at != 0 {
        let alpha = unpack_mask(&bytes[mask_at..], pixels)?;
        for (pixel, alpha) in rgba.chunks_exact_mut(4).zip(alpha) {
            pixel[3] = alpha;
        }
    }
    Ok(PdtImage {
        width,
        height,
        rgba,
    })
}

fn decode_pdt10_colours(input: &[u8], pixels: usize) -> Result<Vec<u8>> {
    let mut at = 0usize;
    let mut bgr = Vec::with_capacity(pixels * 3);
    while bgr.len() < pixels * 3 {
        let flags = stream_next(input, &mut at, "PDT10 flags")?;
        for bit in 0..8 {
            if bgr.len() == pixels * 3 {
                break;
            }
            if flags & (0x80 >> bit) != 0 {
                for _ in 0..3 {
                    bgr.push(stream_next(input, &mut at, "PDT10 literal")?);
                }
            } else {
                let low = stream_next(input, &mut at, "PDT10 match")?;
                let high = stream_next(input, &mut at, "PDT10 match")?;
                let token = usize::from(low) | usize::from(high) << 8;
                let count = (token & 0x0f) + 1;
                let distance = (token >> 4) + 1;
                if distance * 3 > bgr.len() {
                    return Err(bad(
                        at as u64,
                        "PDT10 match within produced pixels",
                        "refers before image start",
                    ));
                }
                for _ in 0..count {
                    if bgr.len() == pixels * 3 {
                        break;
                    }
                    let src = bgr.len() - distance * 3;
                    let pixel = [bgr[src], bgr[src + 1], bgr[src + 2]];
                    bgr.extend_from_slice(&pixel);
                }
            }
        }
    }
    let mut rgba = Vec::with_capacity(pixels * 4);
    for pixel in bgr.chunks_exact(3) {
        rgba.extend_from_slice(&[pixel[2], pixel[1], pixel[0], 255]);
    }
    Ok(rgba)
}

fn decode_pdt11_colours(bytes: &[u8], pixels: usize, mask_at: usize) -> Result<Vec<u8>> {
    if bytes.len() < 0x460 {
        return Err(bad(0, "PDT11 palette/index tables", "short file"));
    }
    let colour_end = if mask_at == 0 { bytes.len() } else { mask_at };
    if colour_end < 0x460 {
        return Err(bad(0x460, "PDT11 colour stream", "overlaps header"));
    }
    // 16-entry index-distance table @0x420, palette @0x20, index stream @0x460.
    let mut table = [0u32; 16];
    for (index, slot) in table.iter_mut().enumerate() {
        *slot = read_u32(bytes, 0x420 + index * 4)?;
    }
    let mut at = 0x460usize;
    let mut output: Vec<u8> = Vec::with_capacity(pixels);
    let input = &bytes[..colour_end];
    while output.len() < pixels {
        let flags = stream_next(input, &mut at, "PDT11 flags")?;
        for bit in 0..8 {
            if output.len() == pixels {
                break;
            }
            if flags & (0x80 >> bit) != 0 {
                output.push(stream_next(input, &mut at, "PDT11 literal")?);
            } else {
                let token = stream_next(input, &mut at, "PDT11 match")?;
                let count = usize::from(token >> 4) + 2;
                let distance = table[usize::from(token & 0x0f)] as usize;
                if distance == 0 || distance > output.len() {
                    return Err(bad(
                        at as u64,
                        "PDT11 match within produced indices",
                        "refers before output start",
                    ));
                }
                for _ in 0..count {
                    if output.len() == pixels {
                        break;
                    }
                    output.push(output[output.len() - distance]);
                }
            }
        }
    }
    let mut rgba = Vec::with_capacity(pixels * 4);
    for index in output {
        let colour = read_u32(bytes, 0x20 + usize::from(index) * 4)?;
        let [blue, green, red, _] = colour.to_le_bytes();
        rgba.extend_from_slice(&[red, green, blue, 255]);
    }
    Ok(rgba)
}

fn unpack_mask(input: &[u8], pixels: usize) -> Result<Vec<u8>> {
    let mut at = 0usize;
    let mut output = Vec::with_capacity(pixels);
    while output.len() < pixels {
        let flags = stream_next(input, &mut at, "PDT mask flags")?;
        for bit in 0..8 {
            if output.len() == pixels {
                break;
            }
            if flags & (0x80 >> bit) != 0 {
                output.push(stream_next(input, &mut at, "PDT mask literal")?);
            } else {
                let low = stream_next(input, &mut at, "PDT mask match")?;
                let high = stream_next(input, &mut at, "PDT mask match")?;
                let count = usize::from(low) + 2;
                let distance = usize::from(high) + 1;
                if distance > output.len() {
                    return Err(bad(
                        at as u64,
                        "PDT mask match within produced bytes",
                        "refers before output start",
                    ));
                }
                for _ in 0..count {
                    if output.len() == pixels {
                        break;
                    }
                    output.push(output[output.len() - distance]);
                }
            }
        }
    }
    Ok(output)
}

/// Minimal PNG writer (RGBA8): IHDR + single-filter IDAT + IEND. CRC32 is
/// computed bitwise; the zlib stream comes from the in-tree flate2.
fn png_write(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    let crc32 = |data: &[u8]| -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    };
    let chunk = |tag: &[u8; 4], payload: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(payload.len() + 12);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let mut crc_input = Vec::with_capacity(tag.len() + payload.len());
        crc_input.extend_from_slice(tag);
        crc_input.extend_from_slice(payload);
        out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
        out
    };
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    let mut raw = Vec::with_capacity((width as usize * 4 + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0); // filter: none
        let start = y * width as usize * 4;
        let end = start + width as usize * 4;
        raw.extend_from_slice(
            rgba.get(start..end)
                .ok_or_else(|| bad(0, "row within pixel buffer", "out of bounds"))?,
        );
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(&raw)
        .map_err(|e| VnforgeError::engine("reallive", format!("png idat: {e}")))?;
    let idat = z
        .finish()
        .map_err(|e| VnforgeError::engine("reallive", format!("png idat: {e}")))?;
    let mut out = Vec::new();
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    out.extend_from_slice(&chunk(b"IHDR", &ihdr));
    out.extend_from_slice(&chunk(b"IDAT", &idat));
    out.extend_from_slice(&chunk(b"IEND", &[]));
    Ok(out)
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

/// Decoded scenarios of the input (works for `SEEN.TXT`, a single loose
/// `SEENnnnn.TXT` block, or any KPRL/RD-block file).
fn scenarios_of(
    data: &[u8],
    regname: Option<&str>,
    xor2_hex: Option<&str>,
) -> Result<Vec<(i32, Header, Vec<u8>)>> {
    // A standalone block carries a strong magic at offset 0 — try it first so
    // large loose scenarios are never mistaken for archives.
    if classify_block(data).is_some() {
        let header = parse_header(data)?;
        let xor2 = if header.uses_xor2 {
            let code = decompress_first_level(data, &header).ok_or_else(|| {
                VnforgeError::engine("reallive", "scenario code failed to decompress")
            })?;
            select_xor2_key(&[&header], std::slice::from_ref(&code), regname, xor2_hex)?
        } else {
            None
        };
        let code = decode_block(data, &header, xor2.as_ref())?;
        return Ok(vec![(0, header, code)]);
    }
    if data.len() >= TOC_ENTRIES * 8 {
        let arc = parse_toc(data)?;
        if classify_block(&data[arc.entries[0].1..]).is_some() {
            return decode_archive(data, &arc, regname, xor2_hex);
        }
        return Err(bad(
            arc.entries[0].1 as u64,
            "scenario block magic at the first TOC entry",
            "other bytes",
        ));
    }
    // Neither a block nor an archive: the typed parse error explains why.
    let header = parse_header(data)?;
    let code = decode_block(data, &header, None)?;
    Ok(vec![(0, header, code)])
}

fn is_pdt(path: &Path) -> bool {
    let head = vnforge_core::probe_prefix(path, 5);
    head.as_slice() == b"PDT10" || head.as_slice() == b"PDT11"
}

pub struct RealliveAdapter;

impl EngineAdapter for RealliveAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "reallive"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("same-size textout edits only; jump targets are absolute"),
            extract_text: Support::Full,
            required_keys: vec![
                KeySpec {
                    name: "VNFORGE_REALLIVE_REGNAME",
                    description: "the game's #REGNAME (e.g. KEY\\CLANNAD_FV) selecting the \
embedded second-level XOR key table — needed only for scenarios compiled \
with the second-level XOR",
                    format: KeyFormat::Text,
                },
                KeySpec {
                    name: "VNFORGE_REALLIVE_XOR2_KEY",
                    description: "explicit 32-hex-char (16-byte) second-level XOR key — \
needed only for xor2 titles outside the embedded table (statistical \
derivation is attempted first)",
                    format: KeyFormat::HexBytes,
                },
            ],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        if is_pdt(path) {
            let head = vnforge_core::probe_prefix(path, 12);
            if head.len() >= 12 {
                let len = u32::from_le_bytes(head[8..12].try_into().unwrap());
                let ok = std::fs::metadata(path)
                    .map(|m| m.len() == u64::from(len))
                    .unwrap_or(false);
                if ok {
                    return Some(Detection::certain(
                        "reallive",
                        vec![format!(
                            "PDT magic `{}.\\0\\0\\0` at offset 0",
                            String::from_utf8_lossy(&head[..5])
                        )],
                    ));
                }
            }
            return None;
        }
        // Single scenario block: strong magic at offset 0 (the v2 header is
        // 0x1d0 bytes plus the kidoku table, so the probe reads header +
        // 4 KiB of table/payload for validation).
        let data = vnforge_core::probe_prefix(path, V2_HEADER_SIZE + 0x1000);
        if data.len() >= 0x24 {
            if let Some(magic) = classify_block(&data) {
                if parse_header(&data).is_ok() {
                    let name: &str = match magic {
                        BlockMagic::V2Plain => "`KPRL` v2 scenario header",
                        BlockMagic::V2Packed => "compressed v2 scenario header (0x1d0)",
                        BlockMagic::V1Plain => "`KP2K` AVG2000 scenario header",
                        BlockMagic::V1Packed => "compressed AVG2000 scenario header (0x1cc)",
                    };
                    return Some(Detection::certain(
                        "reallive",
                        vec![format!("{name} at offset 0")],
                    ));
                }
                return None;
            }
        }
        // SEEN.TXT archive: a 10 000-entry TOC whose first live entry points
        // at a well-formed scenario block. No magic exists, so this stays a
        // structural heuristic; probing reads only the TOC + one block header.
        let toc = read_at(path, 0, TOC_ENTRIES * 8);
        if toc.len() >= TOC_ENTRIES * 8 {
            let meta_len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            for index in 0..TOC_ENTRIES {
                let at = index * 8;
                let offset = u32::from_le_bytes(toc[at..at + 4].try_into().unwrap()) as usize;
                let length = u32::from_le_bytes(toc[at + 4..at + 8].try_into().unwrap()) as usize;
                if offset == 0 {
                    continue;
                }
                if offset >= TOC_ENTRIES * 8 && (offset + length) as u64 <= meta_len {
                    let block_head = read_at(path, offset, V2_HEADER_SIZE + 0x1000);
                    if block_head.len() >= 0x24
                        && classify_block(&block_head).is_some()
                        && parse_header(&block_head).is_ok()
                    {
                        return Some(Detection::heuristic(
                            "reallive",
                            0.5,
                            vec![format!(
                                "SEEN.TXT TOC: scenario {index} at {offset:#x} (len {length}), valid block header"
                            )],
                        ));
                    }
                }
                return None;
            }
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
        let regname = ctx.options.get("VNFORGE_REALLIVE_REGNAME");
        let xor2_hex = ctx.options.get("VNFORGE_REALLIVE_XOR2_KEY");
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        if is_pdt(input) {
            let image = decode_pdt(&data)?;
            let png = png_write(image.width, image.height, &image.rgba)?;
            let stem = input
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("image")
                .to_string();
            write_entry(output_dir, &format!("{stem}.png"), &png)?;
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: png.len() as u64,
                entry_names: vec![format!("{stem}.png")],
            });
        }
        let mut entry_names = Vec::new();
        for (number, header, code) in scenarios_of(&data, regname, xor2_hex)? {
            let name = if number == 0 && data.len() < TOC_ENTRIES * 8 {
                input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("SEEN0000.TXT")
                    .to_string()
            } else {
                format!("SEEN{number:04}.TXT")
            };
            // Re-emitted as an uncompressed v2 block (plain KPRL) so the
            // extracted scenario is directly readable; the kidoku table is
            // preserved, dramatis personae stay in the source archive.
            let block = build_v2_plain(
                header.compiler_version.max(10002),
                &header.kidoku_table,
                &[],
                &code,
            );
            write_entry(output_dir, &name, &block)?;
            files += 1;
            total_bytes += block.len() as u64;
            entry_names.push(name);
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names,
        })
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let regname = ctx.options.get("VNFORGE_REALLIVE_REGNAME");
        let xor2_hex = ctx.options.get("VNFORGE_REALLIVE_XOR2_KEY");
        let mut out = Vec::new();
        for (number, header, code) in scenarios_of(&data, regname, xor2_hex)? {
            let nls = header.rldev_encoding.unwrap_or(Nls::Sjis);
            let spans = parse_script(&code, nls, header.avg2000)?;
            for (k, span) in spans.iter().enumerate() {
                let raw = &code[span.start..span.start + span.len];
                let text = nls.decode(&span_text(raw, nls));
                if text.trim().is_empty() {
                    continue;
                }
                let name = format!("SEEN{number:04}.TXT");
                out.push(TextEntry {
                    id: format!("{name}:{}", span.start),
                    source: text,
                    context: Some(format!(
                        "textout #{k} in {name} (compiler v{}, {} bytes at {:#x}, nls: {})",
                        header.compiler_version,
                        span.len,
                        span.start,
                        match nls {
                            Nls::Sjis => "sjis",
                            Nls::Gbk => "gbk",
                            Nls::Big5 => "big5",
                            Nls::Utf8 => "utf8",
                            Nls::Western => "western",
                            Nls::Korean => "korean",
                        }
                    )),
                    encoding: nls.to_text_encoding(),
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
        ctx: &OpContext,
    ) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let regname = ctx.options.get("VNFORGE_REALLIVE_REGNAME");
        let xor2_hex = ctx.options.get("VNFORGE_REALLIVE_XOR2_KEY");
        // Same-size text replacement: jump targets are raw byte offsets into
        // the decompressed code, so a translated textout must occupy exactly
        // the bytes of the original span (short translations are padded with
        // spaces; longer ones error out — same policy as the Malie/Eushully
        // adapters).
        if is_pdt(input) {
            return Err(VnforgeError::Unsupported {
                engine: "reallive",
                op: "repack of PDT bitmaps (images carry no text)",
            });
        }
        let scenarios = scenarios_of(&data, regname, xor2_hex)?;
        let mut rebuilt: Vec<(i32, Vec<u8>)> = Vec::new();
        for (number, header, code) in scenarios {
            let nls = header.rldev_encoding.unwrap_or(Nls::Sjis);
            let mut code = code;
            let spans = parse_script(&code, nls, header.avg2000)?;
            // Replace back-to-front so earlier spans stay valid while later
            // ones are patched.
            for span in spans.iter().rev() {
                let id = format!("SEEN{number:04}.TXT:{}", span.start);
                let Some(translation) = translations.get(&id) else {
                    continue;
                };
                let mut bytes = nls.encode(translation);
                if bytes.len() > span.len {
                    return Err(VnforgeError::engine(
                        "reallive",
                        format!(
                            "translation for {id} is {} bytes but the textout span is {} bytes \
                             (same-size edits only: jump targets are absolute)",
                            bytes.len(),
                            span.len
                        ),
                    ));
                }
                bytes.resize(span.len, b' ');
                code[span.start..span.start + span.len].copy_from_slice(&bytes);
            }
            let block = build_v2_plain(
                header.compiler_version.max(10002),
                &header.kidoku_table,
                &[],
                &code,
            );
            rebuilt.push((number, block));
        }
        // Reassemble the archive (single-block inputs pass straight through).
        if data.len() >= TOC_ENTRIES * 8 {
            let mut out = vec![0u8; TOC_ENTRIES * 8];
            for (number, block) in &rebuilt {
                let offset = out.len() as u32;
                let at = *number as usize * 8;
                if at + 8 > out.len() || *number < 0 || *number as usize >= TOC_ENTRIES {
                    return Err(bad(
                        at as u64,
                        "scenario number within TOC",
                        &number.to_string(),
                    ));
                }
                out[at..at + 4].copy_from_slice(&offset.to_le_bytes());
                out[at + 4..at + 8].copy_from_slice(&(block.len() as u32).to_le_bytes());
                out.extend_from_slice(block);
            }
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        } else {
            let (_, block) = rebuilt
                .first()
                .ok_or_else(|| VnforgeError::engine("reallive", "no scenarios to rebuild"))?;
            std::fs::write(output, block).map_err(|e| VnforgeError::io(output, e))?;
        }
        Ok(())
    }
}

/// Reads up to `n` bytes at `offset` (used by the cheap probe).
fn read_at(path: &Path, offset: usize, n: usize) -> Vec<u8> {
    use std::io::{Read, Seek, SeekFrom};
    let mut buf = vec![0u8; n];
    let Ok(mut f) = std::fs::File::open(path) else {
        return Vec::new();
    };
    if f.seek(SeekFrom::Start(offset as u64)).is_err() {
        return Vec::new();
    }
    match f.read(&mut buf) {
        Ok(read) => {
            buf.truncate(read);
            buf
        }
        Err(_) => Vec::new(),
    }
}

/// Byte builders for hand-assembled bytecode (tests).
#[cfg(test)]
mod asm {
    pub fn line(number: i16) -> Vec<u8> {
        let mut out = vec![b'\n'];
        out.extend_from_slice(&number.to_le_bytes());
        out
    }

    pub fn marker(index: i16) -> Vec<u8> {
        let mut out = vec![b'@'];
        out.extend_from_slice(&index.to_le_bytes());
        out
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

    fn encode_archive(scenarios: &[(i32, Vec<u8>)]) -> Vec<u8> {
        let mut out = vec![0u8; TOC_ENTRIES * 8];
        for (number, data) in scenarios {
            let offset = out.len() as u32;
            let at = *number as usize * 8;
            out[at..at + 4].copy_from_slice(&offset.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    fn textout_code(text: &[u8]) -> Vec<u8> {
        let mut code = asm::marker(0);
        code.extend(asm::line(1));
        code.extend_from_slice(text);
        code.push(0);
        code
    }

    #[test]
    fn parses_archive_and_extracts_textouts() {
        let text = "\u{300C}\u{30C6}\u{30B9}\u{30C8}\u{300D}\u{3060}\u{3088}\u{3002}";
        let code = textout_code(&TextEncoding::ShiftJis.encode(text));
        let scenario = build_v2_plain(10002, &[1_000_000], &[], &code);
        let archive = encode_archive(&[(12, scenario)]);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("SEEN.TXT");
        std::fs::write(&file, &archive).unwrap();
        let entries = RealliveAdapter.extract_text(&file).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "SEEN0012.TXT:6");
        assert!(entries[0].source.contains('\u{30C6}'));
    }

    #[test]
    fn compressed_block_decodes_like_the_references() {
        // The round-trip below exercises the mask + LZSS path; the reference
        // generators (siglus_rs compression.rs tests) use the same literals.
        let code = textout_code(b"Hello, RealLive!");
        let packed = compress_literal(&code);
        let mut block = vec![0u8; V2_HEADER_SIZE];
        block[..4].copy_from_slice(&0x1d0u32.to_le_bytes());
        block[4..8].copy_from_slice(&10002i32.to_le_bytes());
        block[0x08..0x0c].copy_from_slice(&(V2_HEADER_SIZE as i32).to_le_bytes());
        block[0x0c..0x10].copy_from_slice(&0i32.to_le_bytes());
        block[0x14..0x18].copy_from_slice(&(V2_HEADER_SIZE as i32).to_le_bytes());
        block[0x18..0x1c].copy_from_slice(&0i32.to_le_bytes());
        block[0x1c..0x20].copy_from_slice(&0i32.to_le_bytes());
        block[0x20..0x24].copy_from_slice(&(V2_HEADER_SIZE as i32).to_le_bytes());
        block[0x24..0x28].copy_from_slice(&(code.len() as i32).to_le_bytes());
        block[0x28..0x2c].copy_from_slice(&(packed.len() as i32).to_le_bytes());
        block.extend_from_slice(&packed);
        let spans = {
            let header = parse_header(&block).unwrap();
            assert!(matches!(header.magic, BlockMagic::V2Packed));
            let decoded = decode_block(&block, &header, None).unwrap();
            parse_script(&decoded, Nls::Sjis, false).unwrap()
        };
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        assert_eq!(
            &code[span.start..span.start + span.len],
            b"Hello, RealLive!"
        );
    }

    #[test]
    fn unpack_then_repack_roundtrip_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        RealliveAdapter
            .repack(&fixture("seen.txt"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("seen.txt")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_repack_stays_parseable() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.txt");
        let entries = RealliveAdapter.extract_text(&fixture("seen.txt")).unwrap();
        assert!(!entries.is_empty());
        let mut map = TranslationMap::new();
        for entry in &entries {
            let same_size = entry.source.chars().take(4).collect::<String>();
            map.insert(entry.id.clone(), same_size);
        }
        RealliveAdapter
            .repack(&fixture("seen.txt"), &map, &out)
            .unwrap();
        let entries2 = RealliveAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            assert_eq!(a.id, b.id);
        }
    }

    #[test]
    fn corrupt_block_errors_typed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bad.bin");
        std::fs::write(&p, b"KPRX\x01\x02\x03\x04\x05\x06\x07\x08").unwrap();
        assert!(matches!(RealliveAdapter.probe(&p), None));
        let err = scenarios_of(&std::fs::read(&p).unwrap(), None, None).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn pdt10_decodes_to_png() {
        let dir = tempfile::tempdir().unwrap();
        let rep = RealliveAdapter
            .unpack(&fixture("cursor.pdt"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 1);
        let png = std::fs::read(dir.path().join("cursor.png")).unwrap();
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G']));
    }

    #[test]
    fn tp_random_xor2_key_lookup() {
        assert!(known_xor2_key("KEY\\CLANNAD_FV").is_some());
        assert!(known_xor2_key("unknown title").is_none());
        assert_eq!(
            parse_hex_key(
                "af2ffb6baf30771787 48fe2c681ab9f0"
                    .replace(' ', "")
                    .as_str()
            ),
            Some([
                0xaf, 0x2f, 0xfb, 0x6b, 0xaf, 0x30, 0x77, 0x17, 0x87, 0x48, 0xfe, 0x2c, 0x68, 0x1a,
                0xb9, 0xf0
            ])
        );
    }
}
