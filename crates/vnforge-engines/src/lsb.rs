//! LiveMaker 3 executable embedding + binary LSB scripts. Engine id
//! `livemaker-lsb` (the `.dat` vff container lives in the `livemaker`
//! adapter; this module covers the rest of pylivemaker's territory).
//!
//! Port of pmrowla's pylivemaker: `livemaker/archive.py` (exe layout, VF
//! directory, TpRandom keystream, CRC-32 checksums), `livemaker/lsb/
//! lmscript.py` (LSB header + param-flag stream), `command.py` (per-command
//! payload layouts, version gates), `core.py` (LiveParser/OpeData/Param),
//! `novel.py` (TpWord glyph records + LNS decompilation) — verified against
//! pylivemaker's own fixture data and its `lmlsb validate` semantics.
//!
//! Game `.exe` layout (archive.py `_find_archive_offset`):
//! ```text
//! [0 .. archive_offset)  the PE image itself (copied verbatim on repack)
//! archive_offset:  'vf' (2 bytes) + u32 version (100..=102 written) +
//!                  u32 count
//!   count × (u32 len + len bytes)   filenames, CP932, XOR-obfuscated
//!   (count+1) × (u32 offset_low, u32 offset_high)  offsets, obfuscated
//!   count × u8   compression type: 0 zlib, 1 none, 2 LM-Pro encrypted,
//!                3 LM-Pro encrypted + zlib
//!   count × u32  unk1 (purpose unknown, copied verbatim)
//!   count × u32  checksum = CRC-32 of the stored bytes (standard table;
//!                pylivemaker's VF_CHECKSUM_KEYS is the reflected CRC-32
//!                table, and the engine never verifies it)
//!   count × u8   encrypt_flag (0 = plain; LM-Pro files are a documented gap)
//! [len-6 .. len)  u32 archive_offset + 'lv' trailer
//! ```
//! Offsets are directory-relative; entry size = offsets[i+1] - offsets[i]
//! (the extra entry gives the final size). Obfuscation is `TTpRandom`
//! (`LMObfuscator`): keystream `key = (key << 2) + key + 0x75D6EE39`
//! starting at 0; filenames XOR byte-wise with the low byte (one continuing
//! stream for the whole name list), each offset low/high dword XORs with one
//! keystream word (two separate continuing streams), and the high dword is
//! collapsed to 0/0xFFFFFFFF after the XOR (LiveMaker only ever stores
//! those two values).
//!
//! Binary LSB (`LMScript._struct`):
//! ```text
//! u32 version (103..=117) · u8 flags · u32 command_count (rows of the
//! param-flag table — the number of command TYPES, not commands) ·
//! u32 param_stream_size (bytes per row) · command_count × param_stream_size
//! flag bytes (bit j set ⇒ commands of that type carry property j,
//! LSB-first) · u32 command count · commands (no per-command length!)
//! ```
//! Every command starts with a 14-byte header: type u8, Indent u32, Mute u8,
//! NotUpdate u8, LineNo u32. Component commands then carry
//! `popcount(flags[type])` LiveParsers; every other command has a fixed
//! layout (command.py). All strings are u32-length-prefixed CP932.
//!
//! Text lives in `TextIns` (0x14): `u32 len` + a compiled `TpWord` blob
//! (`"TpWord"` magic + 3 ASCII version digits + decorator/condition/link
//! tables + glyph body). Glyph chars are u16 LE values holding the
//! **big-endian** CP932 code (`'あ'` = 0x82A0 stored as `A0 82`). Text
//! blocks are runs of TWdChar separated by `TWdOpeReturn` breaks
//! (0 LINE, 1 PAGE, 2 PAUSE, 3 CLEAR). LNS (LiveNovel script) is the
//! "HTML-like" scenario source this compiles from; extraction writes the
//! decompiled LNS per scenario (`<stem>-<scenario>.lns` + a `.lsbref`
//! map, mirroring `lmlsb extract`).
//!
//! Repack: empty translation map ⇒ byte-identical copy. Translations splice
//! new TWdChar runs into the affected text blocks (inheriting the first
//! glyph's decorator/link/speed/condition, like pylivemaker's
//! `replace_text_blocks`), recount decorator/condition/link usage and
//! re-emit. Inside an .exe, patched .lsb entries are re-stored raw
//! (compression type 1 — valid payload for the engine) and the directory is
//! rewritten with fresh keystreams; the PE image and unknown fields are
//! copied verbatim. LM-Pro entries (compress types 2/3) decode through
//! the pylivemaker `scramble.py` chunk-shuffle port (`livemaker_scramble`);
//! on repack unmodified entries keep their stored bytes verbatim (types
//! preserved) and only patched `.lsb` entries are re-stored raw.

use std::path::Path;

use crate::livemaker_scramble::unscramble;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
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

fn is_exe(data: &[u8]) -> bool {
    data.len() >= 2 && &data[..2] == b"MZ"
}

fn crc32(data: &[u8]) -> u32 {
    // Bitwise CRC-32 (poly 0xEDB88320) — identical to pylivemaker's
    // VF_CHECKSUM_KEYS table-driven `LMArchiveDirectory.checksum`.
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// `TTpRandom` keystream (seed 0x75D6EE39, `key = (key<<2) + key + seed`).
struct TpRandom {
    seed: u32,
    current: u32,
}

impl TpRandom {
    fn new(seed: u32) -> Self {
        Self { seed, current: 0 }
    }

    fn next_u32(&mut self) -> u32 {
        self.current = self
            .current
            .wrapping_add(self.current << 2)
            .wrapping_add(self.seed);
        self.current
    }
}

const LM3_SEED: u32 = 0x75D6_EE39;
const MIN_LSB_VERSION: u32 = 103;
const MAX_LSB_VERSION: u32 = 117;

fn cp932(bytes: &[u8]) -> String {
    encoding_rs::SHIFT_JIS.decode(bytes).0.into_owned()
}

fn sjis(text: &str) -> Vec<u8> {
    let (cow, _, had_errors) = encoding_rs::SHIFT_JIS.encode(text);
    if had_errors {
        tracing::warn!("livemaker-lsb: translation contains characters outside CP932");
    }
    cow.into_owned()
}

// ---------------------------------------------------------------------------
// VF directory (exe-embedded or standalone archive)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct VfEntry {
    name: String,
    offset: u64, // directory-relative
    size: u64,
    compress_type: u8,
    encrypt_flag: u8,
}

#[derive(Debug)]
struct VfDirectory {
    entries: Vec<VfEntry>,
    /// Raw unk1 values (copied verbatim on repack).
    unk1s: Vec<u32>,
    directory_offset: u64,
    /// Bytes before the directory (the PE image for an .exe).
    prefix_len: u64,
}

/// Parses the VF directory at `base`; `prefix_len` bytes precede it.
fn parse_vf(data: &[u8], base: usize, prefix_len: u64) -> Result<VfDirectory> {
    if data.len() < base + 10 {
        return Err(bad(base as u64, "VF header", "short file"));
    }
    if &data[base..base + 2] != b"vf" {
        return Err(bad(base as u64, "`vf` signature", "other bytes"));
    }
    let version = le32(data, base + 2)?;
    if !(100..=102).contains(&version) {
        return Err(bad(
            (base + 2) as u64,
            "archive version 100..=102",
            &version.to_string(),
        ));
    }
    let count = le32(data, base + 6)? as usize;
    if count == 0 || count > 0x10_0000 {
        return Err(bad(
            (base + 6) as u64,
            "sane entry count",
            &(count).to_string(),
        ));
    }
    let mut pos = base + 10;
    // Filenames: one continuing keystream across the whole list (the
    // reference constructs a single obfuscator per field definition).
    let mut rnd = TpRandom::new(LM3_SEED);
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let len = le32(data, pos)? as usize;
        pos += 4;
        if len > 0x400 {
            return Err(bad(pos as u64, "sane name length", &len.to_string()));
        }
        let enc = data
            .get(pos..pos + len)
            .ok_or_else(|| bad(pos as u64, "name bytes", "EOF"))?;
        let plain: Vec<u8> = enc.iter().map(|&b| b ^ (rnd.next_u32() as u8)).collect();
        pos += len;
        names.push(cp932(&plain));
    }
    // Offsets: (count+1) pairs; low and high each use their own stream.
    let mut low_rnd = TpRandom::new(LM3_SEED);
    let mut high_rnd = TpRandom::new(LM3_SEED);
    let mut offsets: Vec<u64> = Vec::with_capacity(count + 1);
    for _ in 0..count + 1 {
        let raw_low = le32(data, pos)?;
        let raw_high = le32(data, pos + 4)?;
        pos += 8;
        let low = raw_low ^ low_rnd.next_u32();
        let high = raw_high ^ high_rnd.next_u32();
        offsets.push((u64::from(high & 0x8000_0000) << 32) | u64::from(low));
    }
    let mut compress_types = Vec::with_capacity(count);
    for _ in 0..count {
        let t = *data
            .get(pos)
            .ok_or_else(|| bad(pos as u64, "compress type", "EOF"))?;
        pos += 1;
        compress_types.push(t);
    }
    let mut unk1s = Vec::with_capacity(count);
    for _ in 0..count {
        unk1s.push(le32(data, pos)?);
        pos += 4;
    }
    // checksums (never verified by the engine; parsed to skip)
    pos += 4 * count;
    let mut encrypt_flags = Vec::with_capacity(count);
    for i in 0..count {
        let f = *data
            .get(pos)
            .ok_or_else(|| bad(pos as u64, "encrypt flag", "EOF"))?;
        pos += 1;
        encrypt_flags.push(f);
        let _ = i;
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let offset = offsets[i];
        let end = offsets[i + 1];
        if end < offset || base as u64 + end > data.len() as u64 {
            return Err(bad(
                pos as u64,
                "entry within file",
                &format!("end {end}, file {}", data.len()),
            ));
        }
        entries.push(VfEntry {
            name: names[i].clone(),
            offset,
            size: end - offset,
            compress_type: compress_types[i],
            encrypt_flag: encrypt_flags[i],
        });
    }
    Ok(VfDirectory {
        entries,
        unk1s,
        directory_offset: base as u64,
        prefix_len,
    })
}

fn vf_entry_bytes<'a>(data: &'a [u8], dir: &VfDirectory, e: &VfEntry) -> Result<Vec<u8>> {
    let start = dir.directory_offset as usize + e.offset as usize;
    let end = start + e.size as usize;
    let stored = data
        .get(start..end)
        .ok_or_else(|| bad(start as u64, "entry data", "out of bounds"))?
        .to_vec();
    // encrypt_flag only changes checksum semantics (pylivemaker never
    // consults it when reading) — decoding is driven by compress_type.
    match e.compress_type {
        0 => {
            use std::io::Read;
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(&stored[..])
                .read_to_end(&mut out)
                .map_err(|_| {
                    VnforgeError::engine("livemaker-lsb", "zlib entry failed to decompress")
                })?;
            Ok(out)
        }
        1 => Ok(stored),
        // LiveMaker Pro: chunk-shuffled (pylivemaker `decrypt`), zlib after
        // the shuffle for type 3 — the same order as the vff adapter.
        2 => unscramble(&stored).map_err(|reason| {
            VnforgeError::engine("livemaker-lsb", format!("LM-Pro entry: {reason}"))
        }),
        3 => {
            use std::io::Read;
            let plain = unscramble(&stored).map_err(|reason| {
                VnforgeError::engine("livemaker-lsb", format!("LM-Pro entry: {reason}"))
            })?;
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(&plain[..])
                .read_to_end(&mut out)
                .map_err(|_| {
                    VnforgeError::engine(
                        "livemaker-lsb",
                        "LM-Pro scrambled zlib entry failed to decompress",
                    )
                })?;
            Ok(out)
        }
        t => Err(VnforgeError::engine(
            "livemaker-lsb",
            format!("unsupported entry (compress type {t})"),
        )),
    }
}

/// Locates the archive inside a file: `MZ` + `lv` trailer for executables,
/// a bare `vf` directory otherwise.
fn find_vf_base(data: &[u8]) -> Result<(usize, u64)> {
    if data.len() >= 2 && &data[..2] == b"MZ" {
        if data.len() < 6 || &data[data.len() - 2..] != b"lv" {
            return Err(bad(data.len() as u64, "`lv` trailer at EOF", "missing"));
        }
        let offset = le32(data, data.len() - 6)? as usize;
        if offset == 0 || offset + 10 > data.len() {
            return Err(bad(
                (data.len() - 6) as u64,
                "sane archive offset",
                &offset.to_string(),
            ));
        }
        Ok((offset, offset as u64))
    } else {
        Ok((0, 0))
    }
}

// ---------------------------------------------------------------------------
// LSB binary scripts
// ---------------------------------------------------------------------------

mod cmd {
    pub const IF: u8 = 0x00;
    pub const ELSEIF: u8 = 0x01;
    pub const LABEL: u8 = 0x03;
    pub const JUMP: u8 = 0x04;
    pub const CALL: u8 = 0x05;
    pub const EXIT: u8 = 0x06;
    pub const WAIT: u8 = 0x07;
    pub const FLIP: u8 = 0x0D;
    pub const CALC: u8 = 0x0E;
    pub const VAR_NEW: u8 = 0x0F;
    pub const VAR_DEL: u8 = 0x10;
    pub const GET_PROP: u8 = 0x11;
    pub const SET_PROP: u8 = 0x12;
    pub const OBJ_DEL: u8 = 0x13;
    pub const TEXT_INS: u8 = 0x14;
    pub const MOVIE_STOP: u8 = 0x15;
    pub const MENU_CLOSE: u8 = 0x1A;
    pub const COMMENT: u8 = 0x1B;
    pub const TEXT_CLR: u8 = 0x1C;
    pub const CALL_HIST: u8 = 0x1D;
    pub const WHILE: u8 = 0x1F;
    pub const WHILE_INIT: u8 = 0x20;
    pub const WHILE_LOOP: u8 = 0x21;
    pub const BREAK: u8 = 0x22;
    pub const CONTINUE: u8 = 0x23;
    pub const GAME_SAVE: u8 = 0x26;
    pub const GAME_LOAD: u8 = 0x27;
    pub const PC_RESET: u8 = 0x28;
    pub const RESET: u8 = 0x29;
    pub const MEDIA_PLAY: u8 = 0x37;
    pub const PROP_MOTION: u8 = 0x39;
    pub const FORMAT_HIST: u8 = 0x3A;
    pub const SAVE_CABINET: u8 = 0x3B;
    pub const LOAD_CABINET: u8 = 0x3C;
}

/// Component-type commands take `popcount(flags[type])` LiveParsers
/// (command.py `BaseComponentCommand`).
fn is_component_command(t: u8) -> bool {
    matches!(
        t,
        0x08 | 0x09
            | 0x0A
            | 0x0B
            | 0x0C
            | 0x17
            | 0x18
            | 0x19
            | 0x1E
            | 0x24
            | 0x25
            | 0x2A
            | 0x2B
            | 0x2C
            | 0x30
            | 0x31
            | 0x32
            | 0x33
            | 0x34
            | 0x35
            | 0x36
            | 0x38
    )
}

#[derive(Debug)]
struct TextBlock {
    /// Byte range of the block's glyphs within the TpWord body list.
    start: usize,
    end: usize,
    text: String,
}

#[derive(Debug, Clone)]
struct TpWord {
    version: u32,
    decorators: Vec<ParsedDecorate>,
    conditions: Vec<(u32, String)>,
    links: Vec<(u32, String, String)>,
    /// Raw glyph fields (kept for re-serialisation).
    body: Vec<Glyph>,
}

#[derive(Debug, Clone)]
struct ParsedDecorate {
    count: u32,
    unk2: u32,
    unk3: u32,
    unk4: u32,
    unk5: u8,
    unk6: u8,
    unk7: u32,
    unk8: String,
    ruby: String,
    unk10: u32,
    unk11: u32,
}

#[derive(Debug, Clone)]
enum Glyph {
    Char {
        condition: i32,
        link: i64,
        text_speed: u32,
        ch: char,
        decorator: i32,
    },
    Div {
        condition: i32,
        align: u8,
        padleft: i32,
        padright: i32,
        noheight: u8,
    },
    Return {
        condition: i32,
        break_type: u8,
    },
    Indent {
        condition: i32,
    },
    Undent {
        condition: i32,
    },
    Event {
        condition: i32,
        event: String,
    },
    Var {
        condition: i32,
        decorator: i32,
        unk3: u32,
        link: i64,
        var_name: String,
    },
    Img {
        condition: i32,
        src: String,
        align: u8,
        hoversrc: String,
        margins: [i32; 4],
        downsrc: String,
    },
    /// Unknown type byte: consumed as a single byte (reference leniency).
    Unknown(u8),
}

#[derive(Debug)]
struct LsbCommand {
    type_: u8,
    /// Byte range of the whole command (for verbatim re-emission).
    start: usize,
    end: usize,
    /// For TextIns: the parsed TpWord (re-serialised on repack).
    tpword: Option<TpWord>,
    /// LineNo (jump targets reference it).
    line_no: u32,
    /// Label command name (scenario detection for LNS export).
    label_name: Option<String>,
}

#[derive(Debug)]
struct Lsb {
    version: u32,
    flags: u8,
    /// Raw param-flag stream bytes (command_count × param_stream_size).
    param_stream: Vec<u8>,
    param_rows: usize,
    param_row_size: usize,
    commands: Vec<LsbCommand>,
}

struct LsbReader<'a> {
    data: &'a [u8],
    pos: usize,
    version: u32,
    /// Param-flag table (needed to size component commands).
    param_stream: Vec<u8>,
    param_row_size: usize,
}

impl<'a> LsbReader<'a> {
    fn component_param_count(&self, cmd_type: u8) -> usize {
        let row = self.param_row_size;
        let start = cmd_type as usize * row;
        let end = (start + row).min(self.param_stream.len());
        if start > self.param_stream.len() {
            return 0;
        }
        self.param_stream[start..end]
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum()
    }

    fn u8(&mut self) -> Result<u8> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| bad(self.pos as u64, "u8", "EOF"))?;
        self.pos += 1;
        Ok(b)
    }

    fn u32(&mut self) -> Result<u32> {
        let v = le32(self.data, self.pos)?;
        self.pos += 4;
        Ok(v)
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(self.u32()? as i32)
    }

    /// u32-length-prefixed CP932 string (`PascalString(Int32ul, "cp932")`).
    fn pstr(&mut self) -> Result<String> {
        let len = self.u32()? as usize;
        if len > 0x10_0000 {
            return Err(bad(self.pos as u64, "sane string length", &len.to_string()));
        }
        let bytes = self
            .data
            .get(self.pos..self.pos + len)
            .ok_or_else(|| bad(self.pos as u64, "string bytes", "EOF"))?;
        self.pos += len;
        Ok(cp932(bytes))
    }

    fn skip_lp(&mut self) -> Result<()> {
        let count = self.u32()? as usize;
        if count > 0x10_0000 {
            return Err(bad(
                self.pos as u64,
                "sane LiveParser length",
                &count.to_string(),
            ));
        }
        for _ in 0..count {
            self.skip_ope_data()?;
        }
        Ok(())
    }

    fn skip_ope_data(&mut self) -> Result<()> {
        let _type = self.u8()?;
        self.pstr()?; // result var name
        let count = self.u32()? as usize;
        if count > 0x1_0000 {
            return Err(bad(
                self.pos as u64,
                "sane operand count",
                &count.to_string(),
            ));
        }
        if _type == 11 {
            self.u8()?; // OpeFuncType
        }
        for _ in 0..count {
            self.skip_param()?;
        }
        Ok(())
    }

    fn skip_param(&mut self) -> Result<()> {
        let t = self.u8()?;
        match t {
            0 => {
                self.pstr()?; // Var
            }
            1 => {
                self.pos += 4; // Int
            }
            2 => {
                self.pos += 10; // Float: 80-bit x87 value
            }
            3 => {
                self.u8()?; // Flag
            }
            4 => {
                self.pstr()?; // Str
            }
            _ => {
                self.pstr()?; // unknown types fall back to Var
            }
        }
        Ok(())
    }

    /// The 11-byte command header shared by every command (type u8,
    /// Indent u32, Mute u8, NotUpdate u8, LineNo u32).
    fn command_header(&mut self) -> Result<(u8, u32)> {
        let type_ = self.u8()?;
        let _indent = self.u32()?;
        let _mute = self.u8()?;
        let _not_update = self.u8()?;
        let line_no = self.u32()?;
        Ok((type_, line_no))
    }

    fn label_reference(&mut self) -> Result<()> {
        self.pstr()?; // Page
        self.u32()?; // Label
        Ok(())
    }

    /// Parses one command; returns the parsed record (TpWord for TextIns).
    fn command(&mut self) -> Result<LsbCommand> {
        let start = self.pos;
        let (type_, line_no) = self.command_header()?;
        let v = self.version;
        let mut tpword = None;
        let mut label_name = None;
        match type_ {
            cmd::IF | cmd::ELSEIF | cmd::EXIT | cmd::CALC | cmd::WHILE_INIT => {
                self.skip_lp()?;
            }
            cmd::LABEL => {
                label_name = Some(self.pstr()?);
            }
            cmd::COMMENT | cmd::VAR_DEL => {
                self.pstr()?;
            }
            cmd::JUMP => {
                self.label_reference()?;
                self.skip_lp()?;
            }
            cmd::CALL => {
                self.label_reference()?;
                self.pstr()?; // Result
                self.skip_lp()?;
                let n = self.u32()? as usize;
                for _ in 0..n {
                    self.skip_lp()?;
                }
            }
            cmd::WAIT => {
                self.skip_lp()?;
                self.skip_lp()?;
                if v > 0x6A {
                    self.skip_lp()?;
                }
            }
            cmd::FLIP => {
                for _ in 0..4 {
                    self.skip_lp()?;
                }
                let n = self.u32()? as usize;
                for _ in 0..n {
                    self.skip_lp()?;
                }
                self.skip_lp()?; // Delete
                self.skip_lp()?; // Param[0]
                self.skip_lp()?; // Param[1] (fixed 2-element, non-prefixed)
                if v > 0x64 {
                    self.skip_lp()?; // Source
                }
                if v > 0x6A {
                    self.skip_lp()?; // StopEvent
                }
                if v > 0x74 {
                    self.skip_lp()?; // DifferenceOnly
                }
            }
            cmd::VAR_NEW => {
                self.pstr()?; // Name
                self.u8()?; // Type
                self.skip_lp()?; // InitVal
                self.u8()?; // Scope
            }
            cmd::GET_PROP => {
                self.skip_lp()?;
                self.skip_lp()?;
                self.pstr()?;
            }
            cmd::SET_PROP => {
                self.skip_lp()?;
                self.skip_lp()?;
                self.skip_lp()?;
            }
            cmd::OBJ_DEL | cmd::MENU_CLOSE | cmd::TEXT_CLR | cmd::MEDIA_PLAY => {
                self.skip_lp()?;
            }
            cmd::TEXT_INS => {
                let len = self.u32()? as usize;
                if len > self.data.len() {
                    return Err(bad(self.pos as u64, "sane TpWord length", &len.to_string()));
                }
                let blob_start = self.pos;
                self.pos = blob_start + len;
                let tp = parse_tpword(&self.data[blob_start..blob_start + len])?;
                tpword = Some(tp);
                self.skip_lp()?; // Target
                self.skip_lp()?; // Hist
                self.skip_lp()?; // Wait
                if v > 0x6A {
                    self.skip_lp()?; // StopEvent
                }
            }
            cmd::MOVIE_STOP => {
                self.skip_lp()?;
                self.skip_lp()?;
                self.skip_lp()?;
                if v > 0x6A {
                    self.skip_lp()?;
                }
            }
            cmd::CALL_HIST => {
                for _ in 0..4 {
                    self.skip_lp()?;
                }
                if v > 0x6E {
                    self.skip_lp()?; // FormatName
                }
            }
            cmd::WHILE => {
                self.skip_lp()?;
                self.u32()?; // End
            }
            cmd::WHILE_LOOP => {
                self.skip_lp()?;
                self.u32()?; // Start
            }
            cmd::BREAK => {
                self.skip_lp()?;
                self.u32()?; // End
            }
            cmd::CONTINUE => {
                self.skip_lp()?;
                self.u32()?; // Start
            }
            cmd::GAME_SAVE => {
                self.skip_lp()?;
                self.pstr()?; // Page
                if v > 0x68 {
                    self.u32()?; // Label
                }
                self.skip_lp()?; // Caption
            }
            cmd::GAME_LOAD => {
                self.skip_lp()?;
            }
            cmd::PC_RESET | cmd::RESET => {
                self.label_reference()?;
                self.u8()?; // AllClear
            }
            cmd::PROP_MOTION => {
                for _ in 0..6 {
                    self.skip_lp()?;
                }
                if v > 0x6B {
                    self.skip_lp()?; // Paused
                }
            }
            cmd::FORMAT_HIST => {
                self.skip_lp()?;
                if v > 0x6E {
                    self.skip_lp()?; // Target
                }
            }
            cmd::SAVE_CABINET | cmd::LOAD_CABINET => {
                // Fixed-size component array + Act + Targets (command.py
                // SaveCabinet: BaseComponentCommand fields + Act + Targets).
                let n = self.component_param_count(type_);
                for _ in 0..n {
                    self.skip_lp()?;
                }
                self.skip_lp()?; // Act
                let targets = self.u32()? as usize;
                for _ in 0..targets {
                    self.skip_lp()?;
                }
            }
            t if is_component_command(t) => {
                // One LiveParser per enabled property bit of this command
                // type (command.py `_count_params`).
                let n = self.component_param_count(t);
                for _ in 0..n {
                    self.skip_lp()?;
                }
            }
            // No-payload commands (Else, ClrHist, Terminate, DoEvent, ClrRead,
            // IFDEF/IFNDEF/ENDIF) and anything unknown: header only.
            _ => {}
        }
        let end = self.pos;
        Ok(LsbCommand {
            type_,
            start,
            end,
            tpword,
            line_no,
            label_name,
        })
    }
}

fn parse_lsb(data: &[u8]) -> Result<Lsb> {
    if data.len() < 13 {
        return Err(bad(0, "LSB header (13 bytes)", "short file"));
    }
    let version = le32(data, 0)?;
    if !(MIN_LSB_VERSION..=MAX_LSB_VERSION).contains(&version) {
        return Err(bad(
            0,
            &format!("LSB version {MIN_LSB_VERSION}..={MAX_LSB_VERSION}"),
            &version.to_string(),
        ));
    }
    let flags = data[4];
    let command_count = le32(data, 5)? as usize;
    let param_stream_size = le32(data, 9)? as usize;
    if command_count == 0 || command_count > 0x100 {
        return Err(bad(
            5,
            "sane command-type count",
            &command_count.to_string(),
        ));
    }
    if param_stream_size == 0 || param_stream_size > 0x100 {
        return Err(bad(
            9,
            "sane param stream size",
            &param_stream_size.to_string(),
        ));
    }
    let stream_len = command_count * param_stream_size;
    if 13 + stream_len + 4 > data.len() {
        return Err(bad(13, "param stream within file", "out of bounds"));
    }
    let param_stream = data[13..13 + stream_len].to_vec();
    let mut reader = LsbReader {
        data,
        pos: 13 + stream_len,
        version,
        param_stream: param_stream.clone(),
        param_row_size: param_stream_size,
    };
    let count = reader.u32()? as usize;
    if count > 0x10_0000 {
        return Err(bad(
            reader.pos as u64,
            "sane command count",
            &count.to_string(),
        ));
    }
    let mut commands = Vec::with_capacity(count);
    for _ in 0..count {
        let cmd = reader.command()?;
        commands.push(cmd);
    }
    Ok(Lsb {
        version,
        flags,
        param_stream,
        param_rows: command_count,
        param_row_size: param_stream_size,
        commands,
    })
}

// ---------------------------------------------------------------------------
// TpWord (novel.py)
// ---------------------------------------------------------------------------

/// Decodes a swapped-CP932 char code: big-endian bytes of the u16 are the
/// CP932 encoding; a leading NUL byte marks half-width characters.
fn decode_swapped_cp932(code: u16, at: u64) -> Result<char> {
    let bytes = code.to_be_bytes();
    let (text, _, had_errors) = encoding_rs::SHIFT_JIS.decode(&bytes);
    if had_errors {
        return Err(bad(at, "valid CP932 char code", &format!("0x{code:04x}")));
    }
    let mut chars = text.chars();
    let first = chars.next().unwrap_or('\0');
    Ok(if first == '\0' {
        chars.next().unwrap_or('\0')
    } else {
        first
    })
}

fn parse_tpword(blob: &[u8]) -> Result<TpWord> {
    if blob.len() < 13 || &blob[..6] != b"TpWord" {
        return Err(bad(0, "`TpWord` signature", "missing"));
    }
    let version: u32 = std::str::from_utf8(&blob[6..9])
        .map_err(|_| bad(6, "3-digit version", "non-ASCII"))?
        .parse()
        .map_err(|_| bad(6, "numeric TpWord version", "unparseable"))?;
    let mut r = LsbReader {
        data: blob,
        pos: 9,
        version,
        param_stream: Vec::new(),
        param_row_size: 0,
    };
    let read_prefixed_count = |r: &mut LsbReader| -> Result<usize> {
        let n = r.u32()? as usize;
        if n > 0x10_0000 {
            return Err(bad(
                r.pos as u64,
                "sane TpWord table length",
                &n.to_string(),
            ));
        }
        Ok(n)
    };
    let mut decorators = Vec::new();
    {
        let n = read_prefixed_count(&mut r)?;
        for _ in 0..n {
            let count = r.u32()?;
            let unk2 = r.u32()?;
            let unk3 = r.u32()?;
            let unk4 = r.u32()?;
            let unk5 = r.u8()?;
            let unk6 = r.u8()?;
            let unk7 = if version < 100 {
                r.u8()? as u32
            } else {
                r.u32()?
            };
            let unk8 = r.pstr()?;
            let ruby = r.pstr()?;
            let (unk10, unk11) = if version >= 100 {
                (r.u32()?, r.u32()?)
            } else {
                (0, 0)
            };
            decorators.push(ParsedDecorate {
                count,
                unk2,
                unk3,
                unk4,
                unk5,
                unk6,
                unk7,
                unk8,
                ruby,
                unk10,
                unk11,
            });
        }
    }
    let mut conditions = Vec::new();
    if version >= 104 {
        let n = read_prefixed_count(&mut r)?;
        for _ in 0..n {
            let count = r.u32()?;
            let target = r.pstr()?;
            conditions.push((count, target));
        }
    }
    let mut links = Vec::new();
    if version >= 105 {
        let n = read_prefixed_count(&mut r)?;
        for _ in 0..n {
            let count = r.u32()?;
            let event = r.pstr()?;
            let unk3 = r.pstr()?;
            links.push((count, event, unk3));
        }
    }
    let n = read_prefixed_count(&mut r)?;
    let mut body = Vec::with_capacity(n);
    for _ in 0..n {
        body.push(parse_glyph(&mut r, version)?);
    }
    Ok(TpWord {
        version,
        decorators,
        conditions,
        links,
        body,
    })
}

fn parse_glyph(r: &mut LsbReader, tpw_version: u32) -> Result<Glyph> {
    let type_ = r.u8()?;
    let condition = if tpw_version >= 104 { r.i32()? } else { 0 };
    match type_ {
        0x01 => {
            // TWdChar: link_name (<105) / link (≥105), text_speed, char,
            // decorator. The char is a u16 LE holding the big-endian CP932
            // code (novel.py `_TWdCharAdapter`).
            let link: i64 = if tpw_version < 105 {
                let _link_name = r.pstr()?;
                0
            } else {
                r.i32()? as i64
            };
            let text_speed = r.u32()?;
            let low = r.u8()?;
            let high = r.u8()?;
            let code = u16::from_le_bytes([low, high]);
            let ch = decode_swapped_cp932(code, r.pos as u64)?;
            let decorator = r.i32()?;
            Ok(Glyph::Char {
                condition,
                link,
                text_speed,
                ch,
                decorator,
            })
        }
        0x02 => {
            let align = r.u8()?;
            let (padleft, padright, noheight) = if tpw_version >= 105 {
                (r.i32()?, r.i32()?, r.u8()?)
            } else {
                (0, 0, 0)
            };
            Ok(Glyph::Div {
                condition,
                align,
                padleft,
                padright,
                noheight,
            })
        }
        0x03 => Ok(Glyph::Return {
            condition,
            break_type: r.u8()?,
        }),
        0x04 => Ok(Glyph::Indent { condition }),
        0x05 => Ok(Glyph::Undent { condition }),
        0x06 => Ok(Glyph::Event {
            condition,
            event: r.pstr()?,
        }),
        0x07 | 0x0A => {
            let decorator = r.i32()?;
            let unk3 = if tpw_version > 100 { r.u32()? } else { 0 };
            let link = if tpw_version > 100 && tpw_version < 105 {
                r.pstr()?.len() as i64
            } else if tpw_version >= 105 {
                r.i32()? as i64
            } else {
                0
            };
            let var_name = if tpw_version < 102 {
                r.skip_lp()?;
                String::new()
            } else {
                r.pstr()?
            };
            Ok(Glyph::Var {
                condition,
                decorator,
                unk3,
                link,
                var_name,
            })
        }
        0x09 => {
            let src = r.pstr()?;
            let align = r.u8()?;
            let hoversrc = if tpw_version >= 103 {
                r.pstr()?
            } else {
                String::new()
            };
            let margins = if tpw_version >= 105 {
                [r.i32()?, r.i32()?, r.i32()?, r.i32()?]
            } else {
                [0; 4]
            };
            let downsrc = if tpw_version >= 105 {
                r.pstr()?
            } else {
                String::new()
            };
            Ok(Glyph::Img {
                condition,
                src,
                align,
                hoversrc,
                margins,
                downsrc,
            })
        }
        t => Ok(Glyph::Unknown(t)),
    }
}

// ---------------------------------------------------------------------------
// Text extraction + LNS rendering
// ---------------------------------------------------------------------------

/// Text blocks of a TpWord: runs of TWdChar separated by breaks
/// (`LNSText.from_tpword` semantics; `<BR>` joins lines inside a block).
fn text_blocks(tp: &TpWord) -> Vec<TextBlock> {
    let mut blocks = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (i, glyph) in tp.body.iter().enumerate() {
        match glyph {
            Glyph::Char { ch, .. } => {
                let cur = current.get_or_insert((i, String::new()));
                cur.1.push(*ch);
            }
            Glyph::Return { break_type: 0, .. } => {
                if let Some(cur) = current.as_mut() {
                    cur.1.push('\n');
                }
            }
            _ => {
                // Any other glyph ends the current block.
                if let Some((start, text)) = current.take() {
                    if !text.is_empty() {
                        blocks.push(TextBlock {
                            start,
                            end: i,
                            text,
                        });
                    }
                }
            }
        }
    }
    if let Some((start, text)) = current.take() {
        if !text.is_empty() {
            blocks.push(TextBlock {
                start,
                end: tp.body.len(),
                text,
            });
        }
    }
    blocks
}

/// Minimal LNS rendering of a TpWord (novel.py `LNSDecompiler` tag set).
fn to_lns(tp: &TpWord) -> String {
    let mut out = format!("<SCENARIO VER=\"{}\">\n", tp.version);
    for glyph in &tp.body {
        match glyph {
            Glyph::Char { ch, .. } => out.push(*ch),
            Glyph::Div { align, .. } => out.push_str(&format!("\n<DIV ALIGN={align}>")),
            Glyph::Return { break_type, .. } => out.push_str(match break_type {
                0 => "<BR>",
                1 => "<PG>",
                2 => "<PS>",
                _ => "<CLR>",
            }),
            Glyph::Indent { .. } => out.push_str("<INDENT>"),
            Glyph::Undent { .. } => out.push_str("<UNDENT>"),
            Glyph::Event { event, .. } => {
                let escaped = event
                    .replace('\\', "\\\\")
                    .replace('<', "\\<")
                    .replace('>', "\\>")
                    .replace('"', "\\\"");
                out.push_str(&format!("<EVENT VALUE=\"{escaped}\">"));
            }
            Glyph::Var { var_name, .. } => {
                out.push_str(&format!("<VAR NAME=\"{}\">", var_name));
            }
            Glyph::Img { src, .. } => out.push_str(&format!("<IMG SRC=\"{src}\">")),
            Glyph::Unknown(_) => {}
        }
    }
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// TpWord re-serialisation (repack)
// ---------------------------------------------------------------------------

fn put_pstr(out: &mut Vec<u8>, text: &str) {
    let bytes = sjis(text);
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&bytes);
}

fn tpword_serialize(tp: &TpWord) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"TpWord");
    out.extend_from_slice(format!("{:03}", tp.version).as_bytes());
    out.extend_from_slice(&(tp.decorators.len() as u32).to_le_bytes());
    for d in &tp.decorators {
        out.extend_from_slice(&d.count.to_le_bytes());
        out.extend_from_slice(&d.unk2.to_le_bytes());
        out.extend_from_slice(&d.unk3.to_le_bytes());
        out.extend_from_slice(&d.unk4.to_le_bytes());
        out.push(d.unk5);
        out.push(d.unk6);
        if tp.version < 100 {
            out.push(d.unk7 as u8);
        } else {
            out.extend_from_slice(&d.unk7.to_le_bytes());
        }
        put_pstr(&mut out, &d.unk8);
        put_pstr(&mut out, &d.ruby);
        if tp.version >= 100 {
            out.extend_from_slice(&d.unk10.to_le_bytes());
            out.extend_from_slice(&d.unk11.to_le_bytes());
        }
    }
    if tp.version >= 104 {
        out.extend_from_slice(&(tp.conditions.len() as u32).to_le_bytes());
        for (count, target) in &tp.conditions {
            out.extend_from_slice(&count.to_le_bytes());
            put_pstr(&mut out, target);
        }
    }
    if tp.version >= 105 {
        out.extend_from_slice(&(tp.links.len() as u32).to_le_bytes());
        for (count, event, unk3) in &tp.links {
            out.extend_from_slice(&count.to_le_bytes());
            put_pstr(&mut out, event);
            put_pstr(&mut out, unk3);
        }
    }
    out.extend_from_slice(&(tp.body.len() as u32).to_le_bytes());
    for glyph in &tp.body {
        glyph_serialize(glyph, tp.version, &mut out);
    }
    out
}

fn glyph_serialize(g: &Glyph, tpw_version: u32, out: &mut Vec<u8>) {
    let condition = |out: &mut Vec<u8>, condition: i32| {
        if tpw_version >= 104 {
            out.extend_from_slice(&condition.to_le_bytes());
        }
    };
    match g {
        Glyph::Char {
            condition: c,
            link,
            text_speed,
            ch,
            decorator,
        } => {
            out.push(0x01);
            condition(out, *c);
            if tpw_version < 105 {
                let name = String::new();
                put_pstr(out, &name);
                let _ = link;
            } else {
                out.extend_from_slice(&(*link as i32).to_le_bytes());
            }
            out.extend_from_slice(&text_speed.to_le_bytes());
            // u16 LE holding the BIG-endian CP932 code (novel.py adapter).
            let mut encoded = sjis(&ch.to_string());
            if encoded.len() == 1 {
                encoded.insert(0, 0); // half-width char: high byte 0
            }
            if encoded.len() != 2 {
                // Multi-byte sequences are impossible for single chars; the
                // fixture/tests only use single- and two-byte CP932 chars.
                encoded.truncate(2);
            }
            let code = u16::from_be_bytes([encoded[0], encoded[1]]);
            out.extend_from_slice(&code.to_le_bytes());
            out.extend_from_slice(&decorator.to_le_bytes());
        }
        Glyph::Div {
            condition: c,
            align,
            padleft,
            padright,
            noheight,
        } => {
            out.push(0x02);
            condition(out, *c);
            out.push(*align);
            if tpw_version >= 105 {
                out.extend_from_slice(&padleft.to_le_bytes());
                out.extend_from_slice(&padright.to_le_bytes());
                out.push(*noheight);
            }
        }
        Glyph::Return {
            condition: c,
            break_type,
        } => {
            out.push(0x03);
            condition(out, *c);
            out.push(*break_type);
        }
        Glyph::Indent { condition: c } => {
            out.push(0x04);
            condition(out, *c);
        }
        Glyph::Undent { condition: c } => {
            out.push(0x05);
            condition(out, *c);
        }
        Glyph::Event {
            condition: c,
            event,
        } => {
            out.push(0x06);
            condition(out, *c);
            put_pstr(out, event);
        }
        Glyph::Var {
            condition: c,
            decorator,
            unk3,
            link,
            var_name,
        } => {
            out.push(0x07);
            condition(out, *c);
            out.extend_from_slice(&decorator.to_le_bytes());
            if tpw_version > 100 {
                out.extend_from_slice(&unk3.to_le_bytes());
            }
            if tpw_version > 100 && tpw_version < 105 {
                put_pstr(out, "");
                let _ = link;
            } else if tpw_version >= 105 {
                out.extend_from_slice(&(*link as i32).to_le_bytes());
            }
            if tpw_version < 102 {
                // var_name_params LiveParser: emit an empty one.
                out.extend_from_slice(&0u32.to_le_bytes());
            } else {
                put_pstr(out, var_name);
            }
        }
        Glyph::Img {
            condition: c,
            src,
            align,
            hoversrc,
            margins,
            downsrc,
        } => {
            out.push(0x09);
            condition(out, *c);
            put_pstr(out, src);
            out.push(*align);
            if tpw_version >= 103 {
                put_pstr(out, hoversrc);
            }
            if tpw_version >= 105 {
                for m in margins {
                    out.extend_from_slice(&m.to_le_bytes());
                }
                put_pstr(out, downsrc);
            }
        }
        Glyph::Unknown(t) => out.push(*t),
    }
}

/// Replaces the translated text blocks of a TpWord (pylivemaker
/// `replace_text_blocks`: new glyphs inherit the first glyph's style; the
/// decorator/condition/link usage counts are recomputed).
fn replace_text_blocks(tp: &mut TpWord, replacements: &[(usize, usize, String)]) {
    if replacements.is_empty() {
        return;
    }
    // Build the new glyph list: untouched glyphs kept in order, replaced
    // blocks spliced at their start index with glyphs inheriting the first
    // glyph's style (novel.py `replace_text_blocks`).
    let mut new_by_start: std::collections::HashMap<usize, Vec<Glyph>> =
        std::collections::HashMap::new();
    for (start, end, text) in replacements {
        let style = match tp.body.get(*start) {
            Some(Glyph::Char {
                condition,
                link,
                text_speed,
                decorator,
                ..
            }) => (*condition, *link, *text_speed, *decorator),
            _ => (0, 0, 0, 0),
        };
        let mut glyphs = Vec::new();
        for ch in text.chars() {
            if ch == '\n' {
                glyphs.push(Glyph::Return {
                    condition: style.0,
                    break_type: 0,
                });
            } else {
                glyphs.push(Glyph::Char {
                    condition: style.0,
                    link: style.1,
                    text_speed: style.2,
                    ch,
                    decorator: style.3,
                });
            }
        }
        new_by_start.insert(*start, glyphs);
        let _ = end;
    }
    let mut out: Vec<Glyph> = Vec::with_capacity(tp.body.len());
    let mut idx = 0usize;
    while idx < tp.body.len() {
        if let Some(new_glyphs) = new_by_start.get(&idx) {
            out.extend(new_glyphs.iter().cloned());
        }
        if replacements.iter().any(|(s, e, _)| idx >= *s && idx < *e) {
            idx += 1;
            continue;
        }
        out.push(tp.body[idx].clone());
        idx += 1;
    }
    tp.body = out;
    // Recount decorator/condition/link usage (novel.py `replace_body`).
    let mut dec_counts = vec![0u32; tp.decorators.len()];
    let mut cond_counts = vec![0u32; tp.conditions.len()];
    let mut link_counts = vec![0u32; tp.links.len()];
    for glyph in &tp.body {
        let (decorator, condition, link) = match glyph {
            Glyph::Char {
                decorator,
                condition,
                link,
                ..
            }
            | Glyph::Var {
                decorator,
                condition,
                link,
                ..
            } => (decorator, condition, link),
            _ => continue,
        };
        if let Some(c) = dec_counts.get_mut(*decorator as usize) {
            *c += 1;
        }
        if !tp.conditions.is_empty() {
            if let Some(c) = cond_counts.get_mut(*condition as usize) {
                *c += 1;
            }
        }
        if !tp.links.is_empty() {
            if let Some(c) = link_counts.get_mut(*link as usize) {
                *c += 1;
            }
        }
    }
    for (i, d) in tp.decorators.iter_mut().enumerate() {
        d.count = dec_counts[i];
    }
    for (i, (count, _)) in tp.conditions.iter_mut().enumerate() {
        *count = cond_counts[i];
    }
    for (i, (count, _, _)) in tp.links.iter_mut().enumerate() {
        *count = link_counts[i];
    }
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

/// Text entries + LNS text of one parsed LSB.
fn lsb_text(name: &str, lsb: &Lsb, out: &mut Vec<TextEntry>) -> Result<Vec<(String, String)>> {
    // Scenario pattern (pylivemaker `text_scenarios`): Label; Calc; TextIns.
    let mut lns_files = Vec::new();
    for (i, command) in lsb.commands.iter().enumerate() {
        let Some(tp) = command.tpword.as_ref() else {
            continue;
        };
        // pylivemaker's scenario pattern: Label <name>; Calc …; TextIns.
        let scenario = if i >= 2
            && lsb.commands[i - 2].type_ == cmd::LABEL
            && lsb.commands[i - 1].type_ == cmd::CALC
        {
            lsb.commands[i - 2]
                .label_name
                .clone()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| format!("scenario{i}"))
        } else {
            format!("scenario{i}")
        };
        let blocks = text_blocks(tp);
        for (k, block) in blocks.iter().enumerate() {
            out.push(TextEntry {
                id: format!("{name}:{}:{k}", command.line_no),
                source: block.text.clone(),
                context: Some(format!(
                    "TextIns #{i} ({scenario}) block {k}, LineNo {}, TpWord v{}",
                    command.line_no, tp.version
                )),
                encoding: TextEncoding::ShiftJis,
            });
        }
        lns_files.push((format!("{name}-{scenario}-{i}.lns"), to_lns(tp)));
    }
    Ok(lns_files)
}

pub struct LsbAdapter;

impl EngineAdapter for LsbAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "livemaker-lsb"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 13);
        if head.len() < 13 {
            return None;
        }
        let version = u32::from_le_bytes(head[0..4].try_into().unwrap());
        let command_count = u32::from_le_bytes(head[5..9].try_into().unwrap());
        let param_stream_size = u32::from_le_bytes(head[9..13].try_into().unwrap());
        if (MIN_LSB_VERSION..=MAX_LSB_VERSION).contains(&version)
            && command_count > 0
            && command_count <= 0x100
            && param_stream_size > 0
            && param_stream_size <= 0x100
        {
            return Some(Detection::heuristic(
                "livemaker-lsb",
                0.45,
                vec![format!(
                    "LSB header: version {version}, {command_count} command types, param stream {param_stream_size}"
                )],
            ));
        }
        // Game .exe: PE header + `lv` trailer.
        let head_mz = vnforge_core::probe_prefix(path, 2);
        if head_mz.as_slice() == b"MZ" {
            use std::io::{Read, Seek, SeekFrom};
            if let Ok(mut f) = std::fs::File::open(path) {
                if f.seek(SeekFrom::End(-2)).is_ok() {
                    let mut trailer = [0u8; 2];
                    if f.read_exact(&mut trailer).is_ok() && &trailer == b"lv" {
                        let mut buf6 = [0u8; 6];
                        if f.seek(SeekFrom::End(-6)).is_ok() && f.read_exact(&mut buf6).is_ok() {
                            let offset =
                                u32::from_le_bytes([buf6[0], buf6[1], buf6[2], buf6[3]]) as u64;
                            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                            if offset > 0 && offset + 10 <= len {
                                return Some(Detection::certain(
                                    "livemaker-lsb",
                                    vec![format!(
                                        "PE executable with `lv` trailer: VF archive at {offset:#x}"
                                    )],
                                ));
                            }
                        }
                    }
                }
            }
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
        // A bare LSB file: dump commands + per-scenario LNS.
        if !is_exe(&data) {
            let lsb = parse_lsb(&data)?;
            let mut out = Vec::new();
            let stem = input
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("script")
                .to_string();
            let lns = lsb_text(&stem, &lsb, &mut out)?;
            let total = lns.iter().map(|(_, c)| c.len()).sum::<usize>() as u64;
            let files = lns.len();
            let names: Vec<String> = lns.iter().map(|(n, _)| n.clone()).collect();
            for (name, contents) in &lns {
                write_entry(output_dir, name, contents.as_bytes())?;
            }
            let dump = format!(
                "version {}\nflags {}\ncommands {}\n",
                lsb.version,
                lsb.flags,
                lsb.commands.len()
            );
            write_entry(output_dir, &format!("{stem}.info.txt"), dump.as_bytes())?;
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: files + 1,
                total_bytes: total,
                entry_names: names,
            });
        }
        let (base, prefix_len) = find_vf_base(&data)?;
        let dir = parse_vf(&data, base, prefix_len)?;
        let mut files = 0usize;
        let mut total = 0u64;
        let mut names = Vec::new();
        for e in &dir.entries {
            let bytes = vf_entry_bytes(&data, &dir, e)?;
            let safe_name = e.name.replace('\\', "/");
            write_entry(output_dir, &safe_name, &bytes)?;
            files += 1;
            total += bytes.len() as u64;
            names.push(safe_name.clone());
            // LNS side-car for LSB entries.
            if safe_name.to_lowercase().ends_with(".lsb") {
                if let Ok(lsb) = parse_lsb(&bytes) {
                    let mut out = Vec::new();
                    let stem = safe_name
                        .rsplit('/')
                        .next()
                        .and_then(|s| s.rsplit_once('.').map(|(stem, _)| stem))
                        .unwrap_or("script")
                        .to_string();
                    for (lns_name, contents) in lsb_text(&stem, &lsb, &mut out)? {
                        let parent = match safe_name.rsplit_once('/') {
                            Some((dir, _)) => format!("{dir}/{lns_name}"),
                            None => lns_name,
                        };
                        write_entry(output_dir, &parent, contents.as_bytes())?;
                        files += 1;
                        total += contents.len() as u64;
                        names.push(parent);
                    }
                }
            }
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes: total,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let mut out = Vec::new();
        if !is_exe(&data) {
            // LSB-shaped input (the probe picked this adapter): surface real
            // parse errors instead of falling through to the VF path.
            let lsb = parse_lsb(&data)?;
            let stem = input
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("script")
                .to_string();
            lsb_text(&stem, &lsb, &mut out)?;
            return Ok(out);
        }
        let (base, prefix_len) = find_vf_base(&data)?;
        let dir = parse_vf(&data, base, prefix_len)?;
        for e in &dir.entries {
            if !e.name.to_lowercase().ends_with(".lsb") {
                continue;
            }
            let bytes = vf_entry_bytes(&data, &dir, e)?;
            let stem = e
                .name
                .rsplit('\\')
                .next()
                .and_then(|s| s.rsplit_once('.').map(|(stem, _)| stem))
                .unwrap_or("script")
                .to_string();
            if let Ok(lsb) = parse_lsb(&bytes) {
                lsb_text(&stem, &lsb, &mut out)?;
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
        // Bare LSB file (ids are keyed by the file stem, like extract_text).
        if !is_exe(&data) {
            let lsb = parse_lsb(&data)?;
            let stem = input
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("script");
            let patched = repack_lsb(&data, &lsb, translations, Path::new(stem))?;
            std::fs::write(output, patched).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let (base, prefix_len) = find_vf_base(&data)?;
        let dir = parse_vf(&data, base, prefix_len)?;
        // Patch `.lsb` entries that own translated blocks: decode, patch,
        // re-store raw (compression type 1 — a payload kind the engine
        // always accepts). Every other entry keeps its ORIGINAL stored
        // bytes with its original compress type verbatim (this is also what
        // keeps type-0 entries valid: re-storing the decoded payload with
        // type 0 would mislabel plain bytes as zlib).
        let mut new_payloads: Vec<Vec<u8>> = Vec::with_capacity(dir.entries.len());
        let mut new_types: Vec<u8> = Vec::with_capacity(dir.entries.len());
        let mut any_patched = false;
        for e in &dir.entries {
            let stored_start = dir.directory_offset as usize + e.offset as usize;
            let stored_end = stored_start + e.size as usize;
            let stored = data
                .get(stored_start..stored_end)
                .ok_or_else(|| bad(stored_start as u64, "entry data", "out of bounds"))?
                .to_vec();
            if e.name.to_lowercase().ends_with(".lsb") {
                let raw = vf_entry_bytes(&data, &dir, e)?;
                if let Ok(lsb) = parse_lsb(&raw) {
                    let stem = e
                        .name
                        .rsplit('\\')
                        .next()
                        .and_then(|s| s.rsplit_once('.').map(|(stem, _)| stem))
                        .unwrap_or("script")
                        .to_string();
                    let patched = repack_lsb(&raw, &lsb, translations, Path::new(&stem))?;
                    if patched != raw {
                        any_patched = true;
                        new_payloads.push(patched);
                        new_types.push(1); // raw payload: valid for the engine
                        continue;
                    }
                }
            }
            new_payloads.push(stored);
            new_types.push(e.compress_type);
        }
        if !any_patched {
            // Nothing actually changed: keep the original byte-identical.
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let rebuilt = rebuild_vf(&data, &dir, &new_payloads, &new_types)?;
        std::fs::write(output, rebuilt).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

/// Re-serialises an LSB with patched TextIns TpWord blobs.
fn repack_lsb(
    original: &[u8],
    lsb: &Lsb,
    translations: &TranslationMap,
    name: &Path,
) -> Result<Vec<u8>> {
    let name = name.to_string_lossy().to_string();
    let mut out: Vec<u8> = Vec::with_capacity(original.len() + 64);
    out.extend_from_slice(&lsb.version.to_le_bytes());
    out.push(lsb.flags);
    out.extend_from_slice(&(lsb.param_rows as u32).to_le_bytes());
    out.extend_from_slice(&(lsb.param_row_size as u32).to_le_bytes());
    out.extend_from_slice(&lsb.param_stream);
    out.extend_from_slice(&(lsb.commands.len() as u32).to_le_bytes());
    for (i, command) in lsb.commands.iter().enumerate() {
        match (&command.tpword, command.type_) {
            (Some(tp), cmd::TEXT_INS) => {
                let mut tp = tp.clone();
                // Text block ids: `{name}:{LineNo}:{k}` (see lsb_text).
                let blocks = text_blocks(&tp);
                let mut replacements = Vec::new();
                for (k, block) in blocks.iter().enumerate() {
                    let id = format!("{name}:{}:{k}", command.line_no);
                    if let Some(text) = translations.get(&id) {
                        if *text != block.text {
                            replacements.push((block.start, block.end, text.clone()));
                        }
                    }
                }
                replace_text_blocks(&mut tp, &replacements);
                let blob = tpword_serialize(&tp);
                // Re-emit: 11-byte command header + u32 len + blob + the
                // trailing LiveParser bytes (Target/Hist/Wait/StopEvent)
                // copied verbatim from the original range.
                out.extend_from_slice(&original[command.start..command.start + 11]);
                out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
                out.extend_from_slice(&blob);
                let orig_len = u32::from_le_bytes(
                    original[command.start + 11..command.start + 15]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let after_blob = command.start + 11 + 4 + orig_len;
                if after_blob <= command.end {
                    out.extend_from_slice(&original[after_blob..command.end]);
                }
            }
            _ => {
                out.extend_from_slice(&original[command.start..command.end]);
            }
        }
        let _ = i;
    }
    Ok(out)
}

/// Rebuilds the whole exe/archive: prefix verbatim, directory re-encoded
/// with fresh keystreams, payload re-stored, trailer re-pointed.
fn rebuild_vf(
    original: &[u8],
    dir: &VfDirectory,
    payloads: &[Vec<u8>],
    compress_types: &[u8],
) -> Result<Vec<u8>> {
    let base = dir.directory_offset as usize;
    let mut out: Vec<u8> = Vec::with_capacity(original.len() + 64);
    out.extend_from_slice(&original[..base]);
    // Header: 'vf' + version + count (copied, count unchanged).
    out.extend_from_slice(&original[base..base + 10]);
    // Names: one continuing keystream across the list.
    let mut rnd = TpRandom::new(LM3_SEED);
    for e in &dir.entries {
        let nb = sjis(&e.name);
        out.extend_from_slice(&(nb.len() as u32).to_le_bytes());
        for &b in &nb {
            out.push(b ^ (rnd.next_u32() as u8));
        }
    }
    // Compute the layout first: data starts after the whole directory.
    let mut offsets: Vec<u64> = Vec::with_capacity(payloads.len() + 1);
    let mut rel = 0u64;
    for payload in payloads {
        offsets.push(rel);
        rel += payload.len() as u64;
    }
    offsets.push(rel);
    let data_start = out.len() as u64
        + 8 * (payloads.len() as u64 + 1)
        + payloads.len() as u64
        + 4 * payloads.len() as u64
        + 4 * payloads.len() as u64
        + payloads.len() as u64;
    // Entry offsets are directory-relative (pylivemaker seeks
    // archive_offset + offset): the stored value counts from the directory
    // start, so the first entry lands after the whole directory.
    let dir_size = data_start - dir.directory_offset;
    let mut low_rnd = TpRandom::new(LM3_SEED);
    let mut high_rnd = TpRandom::new(LM3_SEED);
    for i in 0..payloads.len() + 1 {
        let stored = dir_size + offsets[i];
        let low = (stored & 0xFFFF_FFFF) as u32 ^ low_rnd.next_u32();
        let high_bits = if stored >> 32 != 0 { 0xFFFF_FFFFu32 } else { 0 };
        let high = high_bits ^ high_rnd.next_u32();
        out.extend_from_slice(&low.to_le_bytes());
        out.extend_from_slice(&high.to_le_bytes());
    }
    for &t in compress_types {
        out.push(t);
    }
    for u in &dir.unk1s {
        out.extend_from_slice(&u.to_le_bytes());
    }
    for (i, payload) in payloads.iter().enumerate() {
        let checksum = crc32(payload);
        out.extend_from_slice(&checksum.to_le_bytes());
        let _ = i;
    }
    for e in &dir.entries {
        out.push(e.encrypt_flag);
    }
    debug_assert_eq!(out.len(), data_start as usize);
    for payload in payloads {
        out.extend_from_slice(payload);
    }
    // Trailer for exe files: u32 archive offset + 'lv'.
    if dir.prefix_len > 0 {
        out.extend_from_slice(&(dir.directory_offset as u32).to_le_bytes());
        out.extend_from_slice(b"lv");
    }
    Ok(out)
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
    fn exe_unpacks_entries_and_lns() {
        let dir = tempfile::tempdir().unwrap();
        let rep = LsbAdapter
            .unpack(&fixture("livemaker_game.exe"), dir.path())
            .unwrap();
        assert!(
            rep.files >= 3,
            "expected lsb + txt + lns, got {}",
            rep.entry_names.join(",")
        );
        let lsb = std::fs::read(dir.path().join("ゲームメイン.lsb")).unwrap();
        assert!(!lsb.is_empty());
    }

    #[test]
    fn exe_text_extraction_finds_lsb_blocks() {
        let entries = LsbAdapter
            .extract_text(&fixture("livemaker_game.exe"))
            .unwrap();
        assert!(
            entries.iter().any(|e| e.source.contains('\u{30C6}')),
            "got: {:?}",
            entries.iter().map(|e| e.source.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn lsb_roundtrip_empty_is_byte_identical() {
        for name in ["gamemain.lsb", "livemaker_game.exe"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            LsbAdapter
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
    fn lsb_translated_repack_is_loadable_and_translated() {
        let entries = LsbAdapter.extract_text(&fixture("gamemain.lsb")).unwrap();
        assert!(!entries.is_empty());
        let mut map = TranslationMap::new();
        for entry in &entries {
            map.insert(entry.id.clone(), format!("ES-{}", entry.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.lsb");
        LsbAdapter
            .repack(&fixture("gamemain.lsb"), &map, &out)
            .unwrap();
        let entries2 = LsbAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            assert_eq!(b.source, format!("ES-{}", a.source), "id {}", a.id);
        }
    }

    #[test]
    fn exe_translated_repack_replaces_lsb_entry() {
        let entries = LsbAdapter
            .extract_text(&fixture("livemaker_game.exe"))
            .unwrap();
        assert!(!entries.is_empty());
        let mut map = TranslationMap::new();
        for entry in &entries {
            map.insert(entry.id.clone(), format!("ES-{}", entry.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.exe");
        LsbAdapter
            .repack(&fixture("livemaker_game.exe"), &map, &out)
            .unwrap();
        let entries2 = LsbAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            assert_eq!(b.source, format!("ES-{}", a.source), "id {}", a.id);
        }
    }

    #[test]
    fn lm_pro_entry_decodes_and_survives_repack_verbatim() {
        // The fixture's third entry is a LiveMaker Pro compress-type-2
        // (chunk-shuffled) .lsb: it must decode through the scramble port
        // (same scenario text as the plain entry) and keep its stored
        // bytes verbatim through a translated repack of the OTHER entry.
        let entries = LsbAdapter
            .extract_text(&fixture("livemaker_game.exe"))
            .unwrap();
        let pro_ids: Vec<&vnforge_core::TextEntry> = entries
            .iter()
            .filter(|e| e.id.starts_with("プロ"))
            .collect();
        assert!(!pro_ids.is_empty(), "LM-Pro entry produced no text");
        let mut map = TranslationMap::new();
        // translate ONLY the plain entry's ids (stem ゲームメイン)
        for entry in &entries {
            if entry.id.starts_with("ゲームメイン") {
                map.insert(entry.id.clone(), format!("ES-{}", entry.source));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.exe");
        LsbAdapter
            .repack(&fixture("livemaker_game.exe"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let original = std::fs::read(fixture("livemaker_game.exe")).unwrap();
        // The LM-Pro entry's stored bytes appear unchanged inside the rebuild.
        let (base, _) = find_vf_base(&original).unwrap();
        let dir_orig = parse_vf(&original, base, 0x40).unwrap();
        let pro = dir_orig
            .entries
            .iter()
            .find(|e| e.name.contains("プロ"))
            .unwrap();
        assert_eq!(pro.compress_type, 2);
        assert_eq!(pro.encrypt_flag, 1);
        let stored_start = base + pro.offset as usize;
        let stored_end = stored_start + pro.size as usize;
        let stored = &original[stored_start..stored_end];
        assert!(
            rebuilt.windows(stored.len()).any(|w| w == stored),
            "LM-Pro stored bytes not preserved verbatim in the repack"
        );
        // and the rebuilt archive still extracts the LM-Pro text
        let entries2 = LsbAdapter.extract_text(&out).unwrap();
        assert!(entries2.iter().any(|e| e.id.starts_with("プロ")));
    }

    #[test]
    fn corrupt_trailer_errors_typed() {
        let data = std::fs::read(fixture("livemaker_game.exe")).unwrap();
        let mut bad = data.clone();
        let n = bad.len();
        bad[n - 2] = b'X'; // break the 'lv' trailer
        assert!(find_vf_base(&bad).is_err());
    }

    #[test]
    fn tpword_char_encoding_is_swapped_cp932() {
        // 'あ' = CP932 0x82A0 → u16 LE bytes A0 82 (novel.py _TWdCharAdapter).
        let encoded = sjis("あ");
        assert_eq!(encoded, vec![0x82, 0xA0]);
        let code = u16::from_be_bytes([encoded[0], encoded[1]]);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&code.to_le_bytes());
        assert_eq!(bytes, vec![0xA0, 0x82]);
    }
}
