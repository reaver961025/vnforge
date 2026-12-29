//! Propeller engine adapter (MPK archives, MSC scripts, MGR images).
//!
//! Port of vn-tools/propeller-tools (MIT): `mpk_archiver`,
//! `msc_compiler`, `mgr_converter`. Layouts:
//!
//! ```text
//! MPK: u32 table_offset · u32 entry_count
//!      table: entry × { name[32] · u32 offset · u32 size }, obfuscated by
//!      XOR with a key byte repeated 4× (names bytewise, fields as dwords);
//!      the key = byte 31 of the first obfuscated name. Names are CP932
//!      with a leading `\\` and a NUL terminator.
//!
//! MSC: u16 0 · u32 script_start · two label directories
//!      (u32 byte_length, then length/9 × { u8 0 · u32 key · u32 pos }),
//!      pos being script_start-relative; then the opcode stream:
//!      u8 op_hi · u8 op_lo + typed params — B u8, L u32, N = u8 + i32,
//!      S/D = u32 length + CP932 bytes. (5,0) is dialogue (`ND`).
//!      D strings are the text layer; the reference's compile-time
//!      auto-wrapping (textwrap at 60/62 columns, `<,>` comma workaround)
//!      is a translation convenience we leave to the translator.
//!
//! MGR: u16 count; count == 1 → entries start at 2, else u32 offsets[];
//!      each entry: u32 size_original · u32 size_compressed · stream.
//!      Streams decompress with the reference's LZ: byte < 0x20 → that
//!      many literal bytes follow; otherwise length = (b>>5)+2 (+next
//!      byte when b>>5 == 7), look_behind = ((b&0x1F)<<8 | next)+1.
//!      Entries are BMP files (with alpha) named %04d.bmp.
//! ```
//! Repack: empty map ⇒ byte-identical copy. Rebuild keeps every payload
//! verbatim except translated MSC D-strings (label positions relocated,
//! header recomputed — the compiler's own two-pass discipline).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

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

// ===========================================================================
// MPK container

#[derive(Debug, Clone)]
struct MpkEntry {
    /// Verbatim (still XORed) 32-byte name field.
    name_field: Vec<u8>,
    /// Decoded name (leading `\` stripped, NUL-trimmed).
    name: String,
    offset: u32,
    size: u32,
}

#[derive(Debug)]
struct Mpk {
    entries: Vec<MpkEntry>,
    /// The key byte (first entry's obfuscated name[31]).
    key: u8,
}

fn mpk_parse(data: &[u8]) -> Result<Mpk> {
    if data.len() < 8 {
        return Err(bad(0, "MPK header", "short file"));
    }
    let table_offset = le32(data, 0)? as usize;
    let count = le32(data, 4)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(4, "sane entry count", count.to_string()));
    }
    let end = table_offset
        .checked_add(
            count
                .checked_mul(40)
                .ok_or_else(|| VnforgeError::engine("propeller", "table size overflow"))?,
        )
        .ok_or_else(|| VnforgeError::engine("propeller", "table end overflow"))?;
    if end > data.len() {
        return Err(bad(0, "table within file", "truncated"));
    }
    let key = *data
        .get(table_offset + 31)
        .ok_or_else(|| bad(table_offset as u64, "key byte at name[31]", "EOF"))?;
    let key32 = u32::from_le_bytes([key, key, key, key]);
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = table_offset + i * 40;
        let field = data[base..base + 32].to_vec();
        let mut name_bytes: Vec<u8> = field.iter().map(|b| b ^ key).collect();
        let nul = name_bytes.iter().position(|&b| b == 0).unwrap_or(32);
        name_bytes.truncate(nul);
        let mut name = TextEncoding::ShiftJis.decode(&name_bytes);
        if name.starts_with('\\') {
            name.remove(0);
        }
        let offset = le32(data, base + 32)? ^ key32;
        let size = le32(data, base + 36)? ^ key32;
        if offset as usize + size as usize > data.len() {
            return Err(bad(
                (base + 32) as u64,
                "entry within file",
                format!("offset {offset}, size {size}"),
            ));
        }
        entries.push(MpkEntry {
            name_field: field,
            name,
            offset,
            size,
        });
    }
    Ok(Mpk { entries, key })
}

fn mpk_entry_bytes<'a>(data: &'a [u8], e: &MpkEntry) -> Result<&'a [u8]> {
    data.get(e.offset as usize..e.offset as usize + e.size as usize)
        .ok_or_else(|| bad(e.offset as u64, "entry within file bounds", "out of range"))
}

// ===========================================================================
// MSC script layer

/// One decoded opcode parameter.
#[derive(Debug, Clone)]
enum Param {
    /// N: u8 + i32 pair.
    N(u8, i32),
    /// B: u8.
    B(u8),
    /// L: u32.
    L(u32),
    /// S: raw string bytes.
    S(Vec<u8>),
    /// D: dialog string bytes.
    D(Vec<u8>),
}

#[derive(Debug, Clone)]
struct Opcode {
    op0: u8,
    op1: u8,
    params: Vec<Param>,
    /// Position relative to script_start (for label relocation).
    pos: u32,
}

#[derive(Debug, Clone)]
struct Label {
    /// Directory index (0 or 1).
    dir: u8,
    key: u32,
    /// script_start-relative position of the opcode it marks.
    pos: u32,
}

#[derive(Debug)]
struct Msc {
    labels: Vec<Label>,
    opcodes: Vec<Opcode>,
}

/// The reference's opcode signature table (msc_compiler `opcodes`):
/// B byte, L long, N byte+long, S string, D dialog (special treatment).
fn opcode_signature(op0: u8, op1: u8) -> Option<&'static str> {
    Some(match (op0, op1) {
        (0, 0) => "BLBN",
        (0, 1) => "NBNBN",
        (0, 2) => "N",
        (0, 3) => "N",
        (0, 4) => "",
        (0, 5) => "NB",
        (0, 6) => "",
        (0, 7) => "B",
        (0, 8) => "S",
        (0, 9) => "",
        (0, 10) => "B",
        (0, 11) | (0, 12) | (0, 13) | (0, 14) | (0, 15) => "",
        (0, 16) | (0, 17) => "N",
        (0, 18) | (0, 19) | (0, 20) => "",
        (0, 22) => "B",
        (0, 23) => "N",
        (0, 32) => "2NBB",
        (0, 48) | (0, 49) | (0, 50) => "",
        (0, 51) => "N",
        (0, 52) => "N",
        (0, 53) => "",
        (0, 54) => "B",
        (0, 55) => "B2N",
        (1, 0) => "S",
        (1, 1) => "BS",
        (1, 2) => "N",
        (1, 3) => "L2S",
        (1, 4) => "BS",
        (1, 5) | (1, 6) | (1, 7) => "2N",
        (1, 8) => "7N",
        (1, 9) => "3SB",
        (1, 10) => "2N",
        (1, 11) => "2NS",
        (1, 12) => "BN",
        (1, 13) => "N2S",
        (1, 14) => "B4N",
        (1, 15) => "N",
        (1, 16) => "B3N",
        (1, 17) => "N",
        (1, 18) => "7N",
        (1, 19) => "5N",
        (1, 20) => "N",
        (1, 21) => "BS",
        (1, 22) => "N",
        (1, 23) => "2S",
        (1, 24) => "S",
        (1, 25) => "SN",
        (1, 26) => "BB",
        (1, 27) => "BN",
        (1, 28) => "B2N",
        (1, 29) => "B2N",
        (1, 30) => "2S",
        (1, 31) => "3S",
        (2, 0) => "NS",
        (2, 1) => "3N",
        (2, 2) => "NB",
        (2, 3) => "5N",
        (2, 4) => "2N",
        (2, 5) => "3N",
        (2, 6) => "2N",
        (2, 7) => "2N",
        (2, 8) => "4N",
        (2, 9) => "6N",
        (2, 10) => "3N",
        (2, 11) => "4N",
        (2, 12) => "4NB",
        (2, 13) | (2, 14) | (2, 15) => "2N",
        (2, 16) | (2, 17) => "3N",
        (2, 18) => "5NS",
        (2, 19) => "2N",
        (2, 20) => "NS3NB",
        (2, 21) => "4N",
        (2, 22) => "NS4N",
        (2, 23) => "NB",
        (3, 0) => "NSNB",
        (3, 1) => "2NB",
        (3, 2) => "N",
        (3, 3) => "SB",
        (4, 0) => "NBN",
        (4, 1) | (4, 2) => "NB",
        (4, 3) | (4, 4) => "2N",
        (5, 0) => "ND",
        (5, 1) => "8N",
        (5, 2) => "7N",
        (5, 3) | (5, 4) => "2N",
        (5, 5) => "B",
        (5, 6) => "",
        (5, 7) => "BB",
        (6, 0) => "SBN",
        (6, 1) => "N",
        (6, 2) => "S",
        (6, 3) => "",
        (6, 4) => "NS",
        (6, 5) => "NB",
        (6, 6) => "N",
        (6, 7) => "",
        (6, 8) => "N",
        (6, 9) => "N",
        (6, 10) => "S",
        (6, 11) => "B2N",
        (6, 12) => "4N",
        (6, 13) => "",
        (6, 14) => "2N",
        _ => return None,
    })
}

fn read_params(data: &[u8], pos: &mut usize, sig: &str, at: u64) -> Result<Vec<Param>> {
    let mut params = Vec::new();
    let chars: Vec<char> = sig.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let mut rep = 1usize;
        let mut t = chars[i];
        if t.is_ascii_digit() {
            rep = t
                .to_digit(10)
                .ok_or_else(|| bad(at, "digit", t.to_string()))? as usize;
            i += 1;
            if i >= chars.len() {
                return Err(bad(at, "signature", "truncated"));
            }
            t = chars[i];
        }
        for _ in 0..rep {
            match t {
                'N' => {
                    let b = *data.get(*pos).ok_or_else(|| bad(at, "u8 param", "EOF"))?;
                    *pos += 1;
                    let v = le32(data, *pos)? as i32;
                    *pos += 4;
                    params.push(Param::N(b, v));
                }
                'B' => {
                    let b = *data.get(*pos).ok_or_else(|| bad(at, "u8 param", "EOF"))?;
                    *pos += 1;
                    params.push(Param::B(b));
                }
                'L' => {
                    let v = le32(data, *pos)?;
                    *pos += 4;
                    params.push(Param::L(v));
                }
                'S' | 'D' => {
                    let len = le32(data, *pos)? as usize;
                    *pos += 4;
                    let start = *pos;
                    let end = start.checked_add(len).ok_or_else(|| {
                        VnforgeError::engine("propeller", "string length overflow")
                    })?;
                    let bytes = data
                        .get(start..end)
                        .ok_or_else(|| bad(at, "string bytes", "EOF"))?
                        .to_vec();
                    *pos = end;
                    params.push(if t == 'S' {
                        Param::S(bytes)
                    } else {
                        Param::D(bytes)
                    });
                }
                _ => return Err(bad(at, "known signature char", t.to_string())),
            }
        }
        i += 1;
    }
    Ok(params)
}

fn parse_msc(data: &[u8]) -> Result<Msc> {
    if data.len() < 10 {
        return Err(bad(0, "MSC header", "short file"));
    }
    if le16(data, 0)? != 0 {
        return Err(bad(0, "MSC version word 0", "non-zero"));
    }
    let script_start = le32(data, 2)? as usize;
    let mut pos = 6usize;
    let mut labels = Vec::new();
    for dir in 0..2u8 {
        let byte_len = le32(data, pos)? as usize;
        pos += 4;
        if byte_len % 9 != 0 {
            return Err(bad(
                pos as u64 - 4,
                "label directory length multiple of 9",
                byte_len.to_string(),
            ));
        }
        for _ in 0..byte_len / 9 {
            let marker = *data
                .get(pos)
                .ok_or_else(|| bad(pos as u64, "label marker 0", "EOF"))?;
            if marker != 0 {
                return Err(bad(pos as u64, "label marker 0", marker.to_string()));
            }
            let key = le32(data, pos + 1)?;
            let p = le32(data, pos + 5)?;
            labels.push(Label { dir, key, pos: p });
            pos += 9;
        }
    }
    if pos != script_start || script_start > data.len() {
        return Err(bad(
            2,
            format!("script start at {pos} (after the label dirs)"),
            script_start.to_string(),
        ));
    }
    let mut opcodes = Vec::new();
    while pos < data.len() {
        let op_pos = pos - script_start;
        let op0 = *data
            .get(pos)
            .ok_or_else(|| bad(pos as u64, "opcode hi", "EOF"))?;
        let op1 = *data
            .get(pos + 1)
            .ok_or_else(|| bad(pos as u64, "opcode lo", "EOF"))?;
        pos += 2;
        let sig = opcode_signature(op0, op1).ok_or_else(|| {
            bad(
                op_pos as u64 + script_start as u64,
                format!("known opcode ({op0:#04x},{op1:#04x})"),
                "unknown",
            )
        })?;
        let param_at = pos as u64;
        let params = read_params(data, &mut pos, sig, param_at)?;
        opcodes.push(Opcode {
            op0,
            op1,
            params,
            pos: op_pos as u32,
        });
    }
    let _ = script_start;
    Ok(Msc { labels, opcodes })
}

fn emit_param(out: &mut Vec<u8>, p: &Param) {
    match p {
        Param::N(b, v) => {
            out.push(*b);
            out.extend_from_slice(&v.to_le_bytes());
        }
        Param::B(b) => out.push(*b),
        Param::L(v) => out.extend_from_slice(&v.to_le_bytes()),
        Param::S(bytes) | Param::D(bytes) => {
            out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
}

/// Dialogue strings of an MSC in opcode order (matching extract_text ids).
fn msc_dialogue(msc: &Msc) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (seq, op) in msc.opcodes.iter().enumerate() {
        for p in &op.params {
            if let Param::D(bytes) = p {
                out.push((seq, TextEncoding::ShiftJis.decode(bytes)));
            }
        }
    }
    out
}

fn msc_id(file: &str, seq: usize) -> String {
    format!("{file}:{seq}")
}

// ===========================================================================
// MGR image container

fn mgr_decompress(input: &[u8], size_uncompressed: usize) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(size_uncompressed);
    let mut i = 0usize;
    while i < input.len() && output.len() < size_uncompressed {
        let c = input[i];
        i += 1;
        if c < 0x20 {
            let length = c as usize + 1;
            let end = i
                .checked_add(length)
                .ok_or_else(|| VnforgeError::engine("propeller", "literal run overflow"))?;
            let literals = input
                .get(i..end)
                .ok_or_else(|| bad(i as u64, "literal run", "EOF"))?;
            output.extend_from_slice(literals);
            i = end;
        } else {
            let mut length = (c >> 5) as usize;
            if length == 0b111 {
                length += *input
                    .get(i)
                    .ok_or_else(|| bad(i as u64, "length byte", "EOF"))?
                    as usize;
                i += 1;
            }
            length += 2;
            let look_behind = (((c & 0x1F) as usize) << 8)
                + *input
                    .get(i)
                    .ok_or_else(|| bad(i as u64, "look-behind byte", "EOF"))?
                    as usize
                + 1;
            i += 1;
            if look_behind > output.len() {
                return Err(bad(
                    i as u64,
                    "look-behind within output",
                    look_behind.to_string(),
                ));
            }
            for _ in 0..length {
                if output.len() >= size_uncompressed {
                    break;
                }
                let b = output[output.len() - look_behind];
                output.push(b);
            }
        }
    }
    if output.len() != size_uncompressed {
        return Err(bad(
            0,
            format!("decompressed size {size_uncompressed}"),
            output.len().to_string(),
        ));
    }
    Ok(output)
}

#[derive(Debug)]
struct MgrEntry {
    offset: u32,
    size_original: u32,
    size_compressed: u32,
}

#[derive(Debug)]
struct Mgr {
    single: bool,
    entries: Vec<MgrEntry>,
}

fn mgr_parse(data: &[u8]) -> Result<Mgr> {
    if data.len() < 2 {
        return Err(bad(0, "MGR header", "short file"));
    }
    let count = le16(data, 0)? as usize;
    if count == 0 {
        return Err(bad(0, "non-zero entry count", "0"));
    }
    let mut pos = 2usize;
    let single = count == 1;
    let mut offsets = Vec::with_capacity(count);
    if single {
        offsets.push(2u32);
    } else {
        for _ in 0..count {
            offsets.push(le32(data, pos)?);
            pos += 4;
        }
    }
    let mut entries = Vec::with_capacity(count);
    for off in offsets {
        let base = off as usize;
        let size_original = le32(data, base)?;
        let size_compressed = le32(data, base + 4)?;
        if base + 8 + size_compressed as usize > data.len() {
            return Err(bad(
                base as u64,
                "entry within file",
                format!("compressed {size_compressed} bytes"),
            ));
        }
        entries.push(MgrEntry {
            offset: off,
            size_original,
            size_compressed,
        });
    }
    Ok(Mgr { single, entries })
}

// ===========================================================================

enum Kind {
    Mpk,
    Msc,
    Mgr,
}

fn sniff(data: &[u8]) -> Option<Kind> {
    if mpk_parse(data).is_ok() {
        return Some(Kind::Mpk);
    }
    if parse_msc(data).is_ok() {
        return Some(Kind::Msc);
    }
    if mgr_parse(data).is_ok() {
        return Some(Kind::Mgr);
    }
    None
}

pub struct PropellerAdapter;

impl EngineAdapter for PropellerAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "propeller"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        if let Ok(data) = std::fs::read(path) {
            if let Some(kind) = sniff(&data) {
                let what = match kind {
                    Kind::Mpk => "MPK table arithmetic (keyed index, in-bounds entries)",
                    Kind::Msc => "MSC header + label directories",
                    Kind::Mgr => "MGR entry table",
                };
                return Some(Detection::heuristic(
                    "propeller",
                    0.45,
                    vec![format!("{what} validated")],
                ));
            }
        }
        match path.extension().and_then(|e| e.to_str())? {
            "mpk" | "msc" | "mgr" => Some(Detection::heuristic(
                "propeller",
                0.25,
                vec!["propeller-tools file extension (validated on parse)".into()],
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
        match sniff(&data) {
            Some(Kind::Mpk) => {
                let mpk = mpk_parse(&data)?;
                let mut files = 0usize;
                let mut total_bytes = 0u64;
                let mut names = Vec::new();
                for e in &mpk.entries {
                    let bytes = mpk_entry_bytes(&data, e)?;
                    write_entry(output_dir, &e.name, bytes)?;
                    files += 1;
                    total_bytes += bytes.len() as u64;
                    names.push(e.name.clone());
                }
                Ok(UnpackReport {
                    output_dir: output_dir.to_path_buf(),
                    files,
                    total_bytes,
                    entry_names: names,
                })
            }
            Some(Kind::Mgr) => {
                let mgr = mgr_parse(&data)?;
                let mut files = 0usize;
                let mut total_bytes = 0u64;
                let mut names = Vec::new();
                for (i, e) in mgr.entries.iter().enumerate() {
                    let base = e.offset as usize;
                    let compressed = &data[base + 8..base + 8 + e.size_compressed as usize];
                    let bmp = mgr_decompress(compressed, e.size_original as usize)?;
                    let name = format!("{:04}.bmp", i);
                    write_entry(output_dir, &name, &bmp)?;
                    files += 1;
                    total_bytes += bmp.len() as u64;
                    names.push(name);
                }
                Ok(UnpackReport {
                    output_dir: output_dir.to_path_buf(),
                    files,
                    total_bytes,
                    entry_names: names,
                })
            }
            Some(Kind::Msc) => {
                // A stand-alone script unpacks to itself (decoded .txt
                // side-car): the reference's decompile output. We keep the
                // binary verbatim — extract_text is the text view.
                let name = input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("script.msc");
                write_entry(output_dir, name, &data)?;
                Ok(UnpackReport {
                    output_dir: output_dir.to_path_buf(),
                    files: 1,
                    total_bytes: data.len() as u64,
                    entry_names: vec![name.to_string()],
                })
            }
            None => {
                let _ = mpk_parse(&data)?; // surface the typed error
                unreachable!("sniff and parse disagree")
            }
        }
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let mut out = Vec::new();
        match sniff(&data) {
            Some(Kind::Msc) => {
                let msc = parse_msc(&data)?;
                for (seq, text) in msc_dialogue(&msc) {
                    if text.is_empty() {
                        continue;
                    }
                    let name = input
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("script.msc");
                    out.push(TextEntry {
                        id: msc_id(name, seq),
                        source: text,
                        context: Some("MSC dialog (opcode 05 00)".into()),
                        encoding: TextEncoding::ShiftJis,
                    });
                }
            }
            Some(Kind::Mpk) => {
                let mpk = mpk_parse(&data)?;
                for e in &mpk.entries {
                    if e.name.ends_with(".msc") {
                        let bytes = mpk_entry_bytes(&data, e)?.to_vec();
                        let msc = parse_msc(&bytes)?;
                        for (seq, text) in msc_dialogue(&msc) {
                            if text.is_empty() {
                                continue;
                            }
                            out.push(TextEntry {
                                id: msc_id(&e.name, seq),
                                source: text,
                                context: Some("MSC dialog (opcode 05 00)".into()),
                                encoding: TextEncoding::ShiftJis,
                            });
                        }
                    }
                }
            }
            _ => {}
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
        match sniff(&data) {
            Some(Kind::Msc) => {
                let name = input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("script.msc");
                let msc = parse_msc(&data)?;
                let rebuilt = rebuild_msc(&msc, &|seq, _orig| {
                    translations.get(&msc_id(name, seq)).cloned()
                });
                std::fs::write(output, rebuilt).map_err(|e| VnforgeError::io(output, e))?;
                Ok(())
            }
            Some(Kind::Mpk) => {
                let mpk = mpk_parse(&data)?;
                // Blobs: translated MSC scripts rebuilt, everything else
                // verbatim.
                let table: Vec<(MpkEntry, Vec<u8>)> = mpk
                    .entries
                    .iter()
                    .map(|e| {
                        let bytes = mpk_entry_bytes(&data, e)?.to_vec();
                        let blob = if e.name.ends_with(".msc") {
                            let msc = parse_msc(&bytes)?;
                            let rebuilt = rebuild_msc(&msc, &|seq, _orig| {
                                translations.get(&msc_id(&e.name, seq)).cloned()
                            });
                            if rebuilt == bytes {
                                bytes
                            } else {
                                rebuilt
                            }
                        } else {
                            bytes
                        };
                        Ok((e.clone(), blob))
                    })
                    .collect::<Result<Vec<_>>>()?;
                // Layout per pack_mpk: 8-byte header, data back to back,
                // table at the end with the original key and name fields.
                let key32 = u32::from_le_bytes([mpk.key, mpk.key, mpk.key, mpk.key]);
                let blobs_len: usize = table.iter().map(|(_, b)| b.len()).sum();
                let table_offset = 8 + blobs_len;
                let mut out = Vec::with_capacity(data.len());
                out.extend_from_slice(&(table_offset as u32).to_le_bytes());
                out.extend_from_slice(&(table.len() as u32).to_le_bytes());
                let mut starts = Vec::with_capacity(table.len());
                let mut cursor = 8u32;
                for (_, blob) in &table {
                    starts.push(cursor);
                    out.extend_from_slice(blob);
                    cursor += blob.len() as u32;
                }
                debug_assert_eq!(out.len(), table_offset);
                for ((e, blob), start) in table.iter().zip(starts.iter()) {
                    out.extend_from_slice(&e.name_field);
                    out.extend_from_slice(&(start ^ key32).to_le_bytes());
                    out.extend_from_slice(&((blob.len() as u32) ^ key32).to_le_bytes());
                }
                std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
                Ok(())
            }
            Some(Kind::Mgr) => {
                // No text layer: rebuild the index with verbatim entries.
                let mgr = mgr_parse(&data)?;
                let mut out = Vec::with_capacity(data.len());
                out.extend_from_slice(&(mgr.entries.len() as u16).to_le_bytes());
                if mgr.single {
                    let e = &mgr.entries[0];
                    out.extend_from_slice(&data[e.offset as usize..]);
                } else {
                    let mut cursor = 2 + 4 * mgr.entries.len();
                    let mut offsets = Vec::new();
                    for e in &mgr.entries {
                        offsets.push(cursor as u32);
                        cursor += 8 + e.size_compressed as usize;
                    }
                    for off in &offsets {
                        out.extend_from_slice(&off.to_le_bytes());
                    }
                    for e in &mgr.entries {
                        out.extend_from_slice(&data[e.offset as usize..]);
                    }
                }
                std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
                Ok(())
            }
            None => {
                let _ = mpk_parse(&data)?;
                unreachable!("sniff and parse disagree")
            }
        }
    }
}

/// Rebuild with translations applied to D params (keyed by opcode seq).
fn rebuild_msc(msc: &Msc, translate: &dyn Fn(usize, &str) -> Option<String>) -> Vec<u8> {
    let mut opcode_stream = Vec::new();
    let mut new_pos: Vec<u32> = Vec::with_capacity(msc.opcodes.len());
    for (seq, op) in msc.opcodes.iter().enumerate() {
        new_pos.push(opcode_stream.len() as u32);
        opcode_stream.push(op.op0);
        opcode_stream.push(op.op1);
        for p in &op.params {
            if let Param::D(bytes) = p {
                let orig = TextEncoding::ShiftJis.decode(bytes);
                match translate(seq, &orig) {
                    Some(t) => {
                        let enc = TextEncoding::ShiftJis.encode(&t);
                        opcode_stream.extend_from_slice(&(enc.len() as u32).to_le_bytes());
                        opcode_stream.extend_from_slice(&enc);
                    }
                    None => {
                        opcode_stream.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                        opcode_stream.extend_from_slice(bytes);
                    }
                }
            } else {
                emit_param(&mut opcode_stream, p);
            }
        }
    }
    let pos_of = |old: u32| -> Option<u32> {
        msc.opcodes
            .iter()
            .zip(new_pos.iter())
            .find(|(op, _)| op.pos == old)
            .map(|(_, &np)| np)
    };
    let mut label_counts = [0usize; 2];
    for l in &msc.labels {
        label_counts[l.dir as usize] += 1;
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    let script_start = 2 + 4 + (4 + label_counts[0] * 9) + (4 + label_counts[1] * 9);
    out.extend_from_slice(&(script_start as u32).to_le_bytes());
    for dir in [0usize, 1] {
        out.extend_from_slice(&((label_counts[dir] * 9) as u32).to_le_bytes());
        for l in msc.labels.iter().filter(|l| l.dir as usize == dir) {
            let np = pos_of(l.pos).unwrap_or(0);
            out.push(0u8);
            out.extend_from_slice(&l.key.to_le_bytes());
            out.extend_from_slice(&np.to_le_bytes());
        }
    }
    out.extend_from_slice(&opcode_stream);
    out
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
        let rep = PropellerAdapter
            .unpack(&fixture("propeller.mpk"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let msc = std::fs::read(dir.path().join("ev01.msc")).unwrap();
        assert_eq!(le16(&msc, 0).unwrap(), 0);
        let mgr = std::fs::read(dir.path().join("title.mgr")).unwrap();
        assert_eq!(le16(&mgr, 0).unwrap(), 2);
        let ogg = std::fs::read(dir.path().join("bgm01.ogg")).unwrap();
        assert!(ogg.starts_with(b"OggS"));
    }

    #[test]
    fn mgr_standalone_unpacks_bmps() {
        let dir = tempfile::tempdir().unwrap();
        let rep = PropellerAdapter
            .unpack(&fixture("propeller.mgr"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let bmp = std::fs::read(dir.path().join("0000.bmp")).unwrap();
        assert!(bmp.starts_with(b"BM"));
        assert_eq!(bmp.len(), 66);
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("propeller.mpk")).unwrap();
        let mut bad_data = data.clone();
        // Break the entry count so the table arithmetic no longer fits.
        bad_data[4] = 0xFF;
        let err = mpk_parse(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        let mut bad_msc = std::fs::read(fixture("propeller.msc")).unwrap();
        bad_msc[0] = 1; // version word must be 0
        let err = parse_msc(&bad_msc).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        for fix in ["propeller.mpk", "propeller.msc", "propeller.mgr"] {
            let det = registry.detect(&fixture(fix)).unwrap();
            assert_eq!(det.engine, "propeller", "{fix}");
            assert!(det.confidence > 0.4, "{fix}");
        }
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = PropellerAdapter
            .extract_text(&fixture("propeller.msc"))
            .unwrap();
        assert!(entries.iter().any(|e| e.source.contains("放課後の教室")));
        assert!(entries.iter().any(|e| e.source.contains("待ち合わせ")));
        assert!(entries.iter().all(|e| e.id.starts_with("propeller.msc:")));
        // via the archive too
        let via_mpk = PropellerAdapter
            .extract_text(&fixture("propeller.mpk"))
            .unwrap();
        assert_eq!(via_mpk.len(), entries.len());
        assert!(via_mpk.iter().all(|e| e.id.starts_with("ev01.msc:")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["propeller.mpk", "propeller.msc", "propeller.mgr"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            PropellerAdapter
                .repack(&fixture(fix), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(fix)).unwrap(),
                std::fs::read(&out).unwrap(),
                "{fix}"
            );
        }
    }

    #[test]
    fn msc_rebuild_with_original_texts_is_byte_identical() {
        // The two-pass layout math must reproduce the compiler's layout
        // exactly when nothing changes.
        let data = std::fs::read(fixture("propeller.msc")).unwrap();
        let msc = parse_msc(&data).unwrap();
        let rebuilt = rebuild_msc(&msc, &|_seq, _orig| None);
        assert_eq!(rebuilt, data);
    }

    #[test]
    fn translated_msc_roundtrips() {
        let entries = PropellerAdapter
            .extract_text(&fixture("propeller.msc"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            map.insert(e.id.clone(), format!("《{}》", e.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.msc");
        PropellerAdapter
            .repack(&fixture("propeller.msc"), &map, &out)
            .unwrap();
        let rebuilt = parse_msc(&std::fs::read(&out).unwrap()).unwrap();
        let dialogue: Vec<String> = msc_dialogue(&rebuilt).into_iter().map(|(_, t)| t).collect();
        assert!(dialogue
            .iter()
            .all(|t| t.starts_with("《") && t.ends_with("》")));
        assert_eq!(dialogue.len(), entries.len());
    }

    #[test]
    fn translated_mpk_roundtrips() {
        let entries = PropellerAdapter
            .extract_text(&fixture("propeller.mpk"))
            .unwrap();
        assert!(!entries.is_empty());
        let mut map = TranslationMap::new();
        for e in &entries {
            map.insert(e.id.clone(), format!("〔{}〕", e.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.mpk");
        PropellerAdapter
            .repack(&fixture("propeller.mpk"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let mpk2 = mpk_parse(&rebuilt).unwrap();
        assert_eq!(mpk2.entries.len(), 3);
        assert_eq!(mpk2.entries[0].name, "ev01.msc");
        let msc = parse_msc(mpk_entry_bytes(&rebuilt, &mpk2.entries[0]).unwrap()).unwrap();
        for (_, t) in msc_dialogue(&msc) {
            assert!(t.starts_with("〔") && t.ends_with("〕"), "{t}");
        }
    }
}
