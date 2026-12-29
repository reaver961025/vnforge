//! Whale engine adapter (`.dat` script/asset archives).
//!
//! Port of vn-tools/whale-tools (MIT): `archiver` + `crc64.py` (ECMA-182)
//! — **both generations the reference implements**: v2 (little-endian,
//! CRC-64 name hashes, 21-byte table rows) and v1 (big-endian, CRC-32
//! name hashes, 17-byte rows; the reference selects via its `VERSION`
//! constant, we discriminate structurally — the 0x26ACA46E mask's high
//! byte makes a v1 count word read as LE always exceed any sane count,
//! and vice versa, so LE-first / BE-fallback is deterministic).
//!
//! ```text
//! 0x00  u32 entry_count ^ 0x26ACA46E (LE in v2, BE in v1)
//! table: entry × { name_hash · u8 type · u32 offset · u32 size_compressed ·
//!         u32 size_original }, each field after the hash XORed with the
//!         hash's low 32 bits (the type with its low byte)
//! types: 0 plain · 1 obfuscated · 2 script
//! ```
//! Names are NOT stored in the archive. Scripts (type 2) decompress as
//! zlib with a per-dword XOR of `(hash ^ SCRIPT_HASH) & 0xFFFFFFFF` —
//! `SCRIPT_HASH` = CRC of the game title (CP932; CRC-64 in v2, CRC-32 in
//! v1), supplied via `VNFORGE_WHALE_TITLE` (the title string) or
//! `VNFORGE_WHALE_SCRIPT_HASH` (the hex value); without them the adapter
//! raises a typed error naming the variables (eushully-index pattern).
//! Non-script entries need their names: `VNFORGE_WHALE_NAMES` points at
//! a `.lst` file (one path per line) — without a name, a non-script
//! entry's real offset is not even recoverable (the fields XOR with name
//! bytes), so every non-script extraction is a typed error naming the
//! variable (the reference refuses the same case).
//!
//! The table fields of non-script entries additionally XOR with
//! name-derived bytes (`archiver.transform_entry`): offset with
//! `name[len >> 1]`, sizes with `name[len >> 2]` / `name[len >> 3]`
//! (CP932 byte indices). Type-1 content XORs block-wise with the name
//! (block length = size_compressed / len(name), first len-1 name bytes).
//!
//! Script text layer — port of arcusmaximus/VNTranslationTools
//! `WhaleScript.cs` (MIT): decompressed scripts are plain CP932 text,
//! line-oriented. Blank lines and `*`-prefixed label lines are skipped;
//! a line whose first char is > U+00FF is a dialogue line
//! (`【name,…】「message」` / `（…）` / bare text), `SELECT ` lines carry
//! quoted `"choice,*label"` groups, and `CS`/`MS.HS` command lines carry
//! quoted/bare args of which the Japanese ones are dialogue. `[n]`
//! marks a newline; on re-insert a translation that starts with a
//! non-Japanese char at a line start gains a full-width space prefix
//! (the engine's ASCII-is-code rule — see the whale-tools README).
//! Word wrapping is left to the translator (VNTT's MonospaceWordWrapper
//! is a display aid, not a format concern). Ids are
//! `{entry:05}_{hash}:L{line}:{slot}` with slots `nm` (name), `tx`
//! (text), `cNN` (choices) and `aNN{nm,tx}` (command-arg pieces).

use std::collections::HashMap;
use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const ENTRY_COUNT_HASH: u32 = 0x26AC_A46E;
/// v1 table rows are 4+1+4+4+4 bytes; v2 8+1+4+4+4.
const TABLE_ENTRY_LEN_V1: usize = 17;
const TABLE_ENTRY_LEN_V2: usize = 21;

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn be32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_be_bytes(s.try_into().unwrap()))
}

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "u64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

/// CRC-64/ECMA-182 (normal, non-reflected; init/xor-out all ones),
/// byte-identical to whale-tools `crc64.py`.
/// Check value: crc64(b"123456789") == 0x62EC59E3F1A4F00A.
fn crc64(data: &[u8]) -> u64 {
    const POLY: u64 = 0x42F0_E1EB_A9EA_3693;
    let mut crc = u64::MAX;
    for &b in data {
        for i in (0..8).rev() {
            let bit = ((crc >> 63) ^ ((b >> i) as u64 & 1)) & 1;
            crc <<= 1;
            if bit == 1 {
                crc ^= POLY;
            }
        }
    }
    crc ^ u64::MAX
}

/// CRC-32 (zlib's crc32: reflected, poly 0xEDB88320) — the v1 name hash.
/// Check value: crc32(b"123456789") == 0xCBF43926.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc ^ u32::MAX
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryType {
    Plain,
    Obfuscated,
    Script,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableVersion {
    V1,
    V2,
}

impl TableVersion {
    fn entry_len(self) -> usize {
        match self {
            Self::V1 => TABLE_ENTRY_LEN_V1,
            Self::V2 => TABLE_ENTRY_LEN_V2,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::V1 => 4,
            Self::V2 => 8,
        }
    }
}

#[derive(Debug, Clone)]
struct WhaleEntry {
    hash: u64,
    ty: EntryType,
    offset: u32,
    size_compressed: u32,
    size_original: u32,
}

#[derive(Debug)]
struct Whale {
    version: TableVersion,
    entries: Vec<WhaleEntry>,
}

fn parse_whale(data: &[u8]) -> Result<Whale> {
    // v2 first, v1 fallback: the 0x26ACA46E mask's high byte makes a v1
    // count word read as LE exceed any sane count, and vice versa.
    if let Ok(w) = parse_whale_versioned(data, TableVersion::V2) {
        return Ok(w);
    }
    parse_whale_versioned(data, TableVersion::V1)
}

fn parse_whale_versioned(data: &[u8], v: TableVersion) -> Result<Whale> {
    if data.len() < 4 {
        return Err(bad(0, "whale table header", "short file"));
    }
    let count_word = match v {
        TableVersion::V1 => be32(data, 0)?,
        TableVersion::V2 => le32(data, 0)?,
    };
    let count = (count_word ^ ENTRY_COUNT_HASH) as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(0, "sane entry count", count.to_string()));
    }
    let table_end = 4 + count
        .checked_mul(v.entry_len())
        .ok_or_else(|| VnforgeError::engine("whale", "table size overflow"))?;
    if table_end > data.len() {
        return Err(bad(0, "table within file", "truncated"));
    }
    let read_field = |off: usize| -> Result<u32> {
        match v {
            TableVersion::V1 => be32(data, off),
            TableVersion::V2 => le32(data, off),
        }
    };
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = 4 + i * v.entry_len();
        let hash = match v {
            TableVersion::V1 => be32(data, base)? as u64,
            TableVersion::V2 => le64(data, base)?,
        };
        let low = hash as u32;
        let ty_off = base + v.hash_len();
        let ty_byte = *data
            .get(ty_off)
            .ok_or_else(|| bad(ty_off as u64, "entry type byte", "EOF"))?
            ^ (hash & 0xFF) as u8;
        let offset = read_field(ty_off + 1)? ^ low;
        let size_compressed = read_field(ty_off + 5)? ^ low;
        let size_original = read_field(ty_off + 9)? ^ low;
        let ty = match ty_byte {
            0 => EntryType::Plain,
            1 => EntryType::Obfuscated,
            2 => EntryType::Script,
            other => return Err(bad(ty_off as u64, "entry type 0..=2", other.to_string())),
        };
        // NOTE: offsets/sizes of non-script entries also XOR with
        // name-derived bytes (`transform_entry`), which the parse cannot
        // undo without the name list — bounds are validated in `unpack`
        // after the name transform resolves the real values.
        entries.push(WhaleEntry {
            hash,
            ty,
            offset,
            size_compressed,
            size_original,
        });
    }
    Ok(Whale {
        version: v,
        entries,
    })
}

/// Resolve the script XOR key from the `VNFORGE_WHALE_TITLE` /
/// `VNFORGE_WHALE_SCRIPT_HASH` options (title preferred; already resolved
/// from the OpContext). The title hash is version-dependent (CRC-64 in
/// v2, CRC-32 in v1).
fn script_key_from_options(
    version: TableVersion,
    title: Option<&str>,
    hash: Option<&str>,
) -> Result<u64> {
    if let Some(title) = title {
        let bytes = TextEncoding::ShiftJis.encode(title);
        return Ok(match version {
            TableVersion::V1 => crc32(&bytes) as u64,
            TableVersion::V2 => crc64(&bytes),
        });
    }
    if let Some(hex) = hash {
        let h = hex.trim().replace("0x", "");
        if let Ok(v) = u64::from_str_radix(&h, 16) {
            return Ok(v);
        }
    }
    Err(VnforgeError::missing_key(
        "whale",
        "VNFORGE_WHALE_TITLE",
        "script entries need the per-game key: the game title (CRC'd as \
         CP932 — CRC-64 in v2 archives, CRC-32 in v1), or an explicit \
         VNFORGE_WHALE_SCRIPT_HASH (hex)",
    ))
}

/// The reference's name-to-hash map from the `.lst` file named by the
/// `VNFORGE_WHALE_NAMES` option (already resolved from the OpContext).
fn names_from_options(version: TableVersion, path: Option<&str>) -> HashMap<u64, String> {
    let mut map = HashMap::new();
    if let Some(path) = path {
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines() {
                let name = line.trim();
                if name.is_empty() {
                    continue;
                }
                let bytes = TextEncoding::ShiftJis.encode(name);
                let h = match version {
                    TableVersion::V1 => crc32(&bytes) as u64,
                    TableVersion::V2 => crc64(&bytes),
                };
                map.insert(h, name.to_string());
            }
        }
    }
    map
}

/// `transform_entry`: the table fields of non-script entries XOR with
/// name-derived CP932 bytes (offset: name[len>>1], comp: name[len>>2],
/// orig: name[len>>3]).
fn transform_entry_fields(e: &mut WhaleEntry, name_sjis: &[u8]) {
    if name_sjis.is_empty() {
        return;
    }
    let pick = |shift: usize| name_sjis[name_sjis.len() >> shift] as u32;
    e.offset ^= pick(1);
    e.size_compressed ^= pick(2);
    e.size_original ^= pick(3);
}

/// `transform_regular_content`: type-1 payload XOR, block-wise with the
/// name's first len-1 bytes (block length = limit / len(name)).
fn deobfuscate_content(content: &mut [u8], name_sjis: &[u8], limit: usize) {
    if name_sjis.is_empty() {
        return;
    }
    let block_len = limit / name_sjis.len();
    let mut pos = 0usize;
    for &nb in &name_sjis[..name_sjis.len() - 1] {
        for _ in 0..block_len {
            if pos >= content.len() {
                return;
            }
            content[pos] ^= nb;
            pos += 1;
        }
    }
}

/// `transform_script_content`: per-dword XOR with (hash ^ script_hash)'s
/// low 32 bits (self-inverse); the trailing len%4 bytes stay plain.
fn script_xor(content: &mut [u8], key: u32) {
    let full = content.len() / 4;
    for i in 0..full {
        let dw = u32::from_le_bytes(content[i * 4..i * 4 + 4].try_into().unwrap()) ^ key;
        content[i * 4..i * 4 + 4].copy_from_slice(&dw.to_le_bytes());
    }
}

fn stored_bytes<'a>(data: &'a [u8], e: &WhaleEntry) -> Result<&'a [u8]> {
    data.get(e.offset as usize..e.offset as usize + e.size_compressed as usize)
        .ok_or_else(|| bad(e.offset as u64, "entry within file bounds", "out of range"))
}

/// Decompressed contents of an entry (all key material already resolved).
fn entry_contents(data: &[u8], e: &WhaleEntry, script_hash: Option<u64>) -> Result<Vec<u8>> {
    let blob = stored_bytes(data, e)?;
    match e.ty {
        EntryType::Plain => Ok(blob.to_vec()),
        EntryType::Script => {
            let key = match script_hash {
                Some(k) => k,
                None => return Err(VnforgeError::engine("whale", "script key missing")),
            };
            let mut buf = blob.to_vec();
            script_xor(&mut buf, (e.hash ^ key) as u32);
            let mut out = Vec::with_capacity(e.size_original as usize);
            let mut z = flate2::read::ZlibDecoder::new(buf.as_slice());
            std::io::Read::read_to_end(&mut z, &mut out).map_err(|err| {
                bad(
                    e.offset as u64,
                    "zlib script stream",
                    format!("inflate error: {err}"),
                )
            })?;
            if out.len() as u32 != e.size_original {
                return Err(bad(
                    e.offset as u64,
                    format!("size_original {}", e.size_original),
                    format!("inflated {}", out.len()),
                ));
            }
            Ok(out)
        }
        EntryType::Obfuscated => Err(VnforgeError::engine(
            "whale",
            "obfuscated entries need their name (see VNFORGE_WHALE_NAMES)",
        )),
    }
}

/// zlib level 6 (Python's `zlib.compress` default) — what `archiver.pack`
/// produced the original streams with.
fn zlib_compress_default(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    if z.write_all(data).is_err() {
        return data.to_vec(); // unreachable for in-memory data; never panic
    }
    match z.finish() {
        Ok(v) => v,
        Err(_) => data.to_vec(),
    }
}

/// The unpack/extract name of a script entry (`00000_<hash>.script`).
fn script_entry_id(w: &Whale, index: usize) -> String {
    let e = &w.entries[index];
    match w.version {
        TableVersion::V1 => format!("{:05}_{:08x}", index, e.hash),
        TableVersion::V2 => format!("{:05}_{:016x}", index, e.hash),
    }
}

// ===========================================================================
// Script text layer (WhaleScript.cs port)

fn is_japanese_char(c: char) -> bool {
    let u = c as u32;
    (0x3000..=0x30FF).contains(&u)
        || (0x4E00..=0x9FFF).contains(&u)
        || (0xFF00..=0xFFEF).contains(&u)
}

fn contains_japanese(s: &str) -> bool {
    s.chars().any(is_japanese_char)
}

/// One replaceable string inside a script line.
#[derive(Debug, Clone)]
struct Slot {
    /// Id suffix after the line part (`nm`/`tx`/`cNN`/`aNNnm`/`aNNtx`).
    suffix: String,
    kind: &'static str,
    text: String,
    /// Line-start dialogue gets a full-width space before non-Japanese
    /// translations (the engine's ASCII-is-code rule).
    prepend_space: bool,
}

#[derive(Debug)]
enum Piece {
    Lit(String),
    Slot(Slot),
}

/// Port of `GetMessageRanges` over one slice (a line or a command arg):
/// optional `【name,…】` prefix, then `「message」` / `（message）`, or
/// the whole slice as the message (the reference's else branch).
fn message_pieces(slice: &str, at_line_start: bool, suffix_base: &str) -> Vec<Piece> {
    // optional 【name(,voice)*】 prefix (VNTT: `【(?<name>.+?)(?:,\w+)*】`)
    let mut rest = slice;
    let mut name: Option<(String, String)> = None; // (name, literal tail incl. 】)
    if rest.starts_with('【') {
        if let Some(close) = rest.find('】') {
            let inner = &rest['【'.len_utf8()..close];
            // the lazy name ends at the first ",word" voice group
            let (n, tail) = match inner.find(',') {
                Some(c)
                    if !inner[c + 1..].is_empty()
                        && inner[c + 1..]
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_') =>
                {
                    (&inner[..c], &inner[c..])
                }
                _ => (inner, ""),
            };
            name = Some((n.to_string(), format!("{tail}】")));
            rest = &rest[close + '】'.len_utf8()..];
        }
    }
    // message: 「…」? / （…）? at the start of the remainder
    if rest.starts_with('「') || rest.starts_with('（') {
        let (open_ch, close_ch) = if rest.starts_with('「') {
            ('「', '」')
        } else {
            ('（', '）')
        };
        let after = &rest[open_ch.len_utf8()..];
        let msg = match after.find(close_ch) {
            Some(c) => &after[..c],
            None => after,
        };
        let mut pieces = Vec::new();
        if let Some((n, tail)) = name.clone() {
            pieces.push(Piece::Lit("【".to_string()));
            if !n.is_empty() {
                pieces.push(Piece::Slot(Slot {
                    suffix: format!("{suffix_base}nm"),
                    kind: "speaker name",
                    text: n.clone(),
                    prepend_space: false,
                }));
            }
            pieces.push(Piece::Lit(tail.clone()));
        }
        pieces.push(Piece::Lit(open_ch.to_string()));
        pieces.push(Piece::Slot(Slot {
            suffix: format!("{suffix_base}tx"),
            kind: "message",
            text: msg.to_string(),
            prepend_space: at_line_start && name.is_none(),
        }));
        pieces.push(Piece::Lit(
            rest[open_ch.len_utf8() + msg.len()..].to_string(),
        ));
        return pieces;
    }
    // fallback: name parsed but the message is not bracket-shaped —
    // keep the name slot and take the remainder as the message.
    if let Some((n, tail)) = &name {
        let mut pieces = vec![Piece::Lit("【".to_string())];
        if !n.is_empty() {
            pieces.push(Piece::Slot(Slot {
                suffix: format!("{suffix_base}nm"),
                kind: "speaker name",
                text: n.clone(),
                prepend_space: false,
            }));
        }
        pieces.push(Piece::Lit(tail.clone()));
        pieces.push(Piece::Slot(Slot {
            suffix: format!("{suffix_base}tx"),
            kind: "message",
            text: rest.to_string(),
            prepend_space: false,
        }));
        return pieces;
    }
    vec![Piece::Slot(Slot {
        suffix: format!("{suffix_base}tx"),
        kind: "message",
        text: slice.to_string(),
        prepend_space: at_line_start,
    })]
}

/// Port of `GetSelectRanges`: `SELECT "choice,*label" …` groups.
fn select_pieces(line: &str) -> Vec<Piece> {
    let body = &line["SELECT".len()..];
    let mut out = Vec::new();
    // the command word is re-emitted through the pending literal
    let mut lit = String::from("SELECT");
    let mut idx = 0usize;
    let mut k = 0usize;
    while let Some(q) = body[idx..].find('"') {
        let start = idx + q + 1;
        let Some(end_rel) = body[start..].find('"') else {
            lit.push_str(&body[idx..]);
            idx = body.len();
            break;
        };
        let group = &body[start..start + end_rel];
        let after = start + end_rel + 1;
        lit.push_str(&body[idx..idx + q]);
        let valid = group.find(',').is_some_and(|c| {
            let label = &group[c + 1..];
            label.starts_with('*')
                && !label['*'.len_utf8()..].is_empty()
                && label['*'.len_utf8()..]
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        });
        if valid {
            let comma = group.find(',').unwrap();
            if !lit.is_empty() {
                out.push(Piece::Lit(std::mem::take(&mut lit)));
            }
            out.push(Piece::Lit("\"".to_string()));
            out.push(Piece::Slot(Slot {
                suffix: format!("c{k}"),
                kind: "choice",
                text: group[..comma].to_string(),
                prepend_space: false,
            }));
            lit = format!(",{}", &group[comma + 1..]);
            lit.push('"');
            k += 1;
        } else {
            lit.push_str(&format!("\"{group}\""));
        }
        idx = after;
    }
    lit.push_str(&body[idx.min(body.len())..]);
    if !lit.is_empty() {
        out.push(Piece::Lit(lit));
    }
    out
}

/// Port of `GetCommandRanges`: `CS`/`MS.HS` args; Japanese args are
/// dialogue (possibly `【】「」` shaped inside the arg).
fn command_pieces(line: &str) -> Vec<Piece> {
    let mut out = Vec::new();
    let (cmd, body) = line.split_once(' ').unwrap_or((line, ""));
    out.push(Piece::Lit(format!("{cmd} ")));
    let mut rest = body;
    let mut lit = String::new();
    let mut k = 0usize;
    while !rest.is_empty() {
        // separators (`,` and spaces) accumulate into the pending literal
        let trimmed = rest.trim_start_matches([',', ' ']);
        lit.push_str(&rest[..rest.len() - trimmed.len()]);
        if trimmed.is_empty() {
            break;
        }
        rest = trimmed;
        if let Some(after) = rest.strip_prefix('"') {
            let Some(end_rel) = after.find('"') else {
                lit.push_str(rest);
                break;
            };
            let arg = &after[..end_rel];
            rest = &after[end_rel + '"'.len_utf8()..];
            if !lit.is_empty() {
                out.push(Piece::Lit(std::mem::take(&mut lit)));
            }
            if contains_japanese(arg) {
                out.push(Piece::Lit("\"".to_string()));
                out.extend(message_pieces(arg, false, &format!("a{k}")));
                out.push(Piece::Lit("\"".to_string()));
                k += 1;
            } else {
                out.push(Piece::Lit(format!("\"{arg}\"")));
            }
        } else {
            let end = rest.find([',', ' ']).unwrap_or(rest.len());
            let arg = &rest[..end];
            rest = &rest[end..];
            if !lit.is_empty() {
                out.push(Piece::Lit(std::mem::take(&mut lit)));
            }
            if contains_japanese(arg) {
                out.extend(message_pieces(arg, false, &format!("a{k}")));
                k += 1;
            } else {
                out.push(Piece::Lit(arg.to_string()));
            }
        }
    }
    if !lit.is_empty() {
        out.push(Piece::Lit(lit));
    }
    out
}

/// Parse a whole decompressed script into lines of pieces.
fn parse_script_lines(text: &str) -> Vec<Vec<Piece>> {
    text.split('\n')
        .map(|raw| {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.is_empty() || line.starts_with('*') {
                return vec![Piece::Lit(raw.to_string())];
            }
            let mut pieces = {
                let first = line.chars().next().unwrap_or('\0');
                if (first as u32) > 0xFF {
                    message_pieces(line, true, "")
                } else if line.starts_with("SELECT ") {
                    select_pieces(line)
                } else if line.starts_with("CS ") || line.starts_with("MS.HS ") {
                    command_pieces(line)
                } else {
                    vec![Piece::Lit(raw.to_string())]
                }
            };
            if raw.len() != line.len() {
                // the line was \r-stripped: keep the terminator verbatim
                pieces.push(Piece::Lit("\r".to_string()));
            }
            pieces
        })
        .collect()
}

/// Render one line's pieces with translations applied (`GetTextForWrite`).
fn render_line(
    pieces: &[Piece],
    id_prefix: &str,
    line_no: usize,
    translations: &TranslationMap,
) -> String {
    let mut out = String::new();
    for p in pieces {
        match p {
            Piece::Lit(l) => out.push_str(l),
            Piece::Slot(s) => {
                let text = match translations.get(&format!("{id_prefix}:L{line_no}:{}", s.suffix)) {
                    Some(t) => {
                        let mut t = t.replace("\r\n", "\n").replace('\n', "[n]");
                        if s.prepend_space
                            && !t.is_empty()
                            && !is_japanese_char(t.chars().next().unwrap_or('A'))
                        {
                            t.insert(0, '　');
                        }
                        t
                    }
                    None => s.text.replace('\n', "[n]"),
                };
                out.push_str(&text);
            }
        }
    }
    out
}

// ===========================================================================

pub struct WhaleAdapter;

impl EngineAdapter for WhaleAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "whale"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![
                KeySpec {
                    name: "VNFORGE_WHALE_TITLE",
                    description: "game title for the script XOR-key hash \
(CRC-64 in v2, CRC-32 in v1), needed only for archives with type-2 \
scripts",
                    format: KeyFormat::Text,
                },
                KeySpec {
                    name: "VNFORGE_WHALE_SCRIPT_HASH",
                    description: "explicit u64 script-key hash, the \
alternative to VNFORGE_WHALE_TITLE",
                    format: KeyFormat::HexBytes,
                },
                KeySpec {
                    name: "VNFORGE_WHALE_NAMES",
                    description: "path to a `.lst` name-to-hash list, needed \
only for v1 archives with type-1 name-block obfuscation",
                    format: KeyFormat::FilePath,
                },
            ],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: structural validation (XOR'd count + table fields
        // within bounds) is the signature — both table generations.
        if let Ok(data) = std::fs::read(path) {
            if let Ok(w) = parse_whale(&data) {
                let gen = match w.version {
                    TableVersion::V1 => "v1 big-endian table",
                    TableVersion::V2 => "v2 table",
                };
                return Some(Detection::heuristic(
                    "whale",
                    0.45,
                    vec![format!("count word ^ 0x26ACA46E and keyed {gen} validated")],
                ));
            }
        }
        match path.extension().and_then(|e| e.to_str())? {
            "dat" => Some(Detection::heuristic(
                "whale",
                0.2,
                vec!["`.dat` archive naming (validated on parse)".into()],
            )),
            _ => None,
        }
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let title = ctx.options.get("VNFORGE_WHALE_TITLE");
        let hash = ctx.options.get("VNFORGE_WHALE_SCRIPT_HASH");
        let names_path = ctx.options.get("VNFORGE_WHALE_NAMES");
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let whale = parse_whale(&data)?;
        let names = names_from_options(whale.version, names_path);
        let needs_scripts = whale.entries.iter().any(|e| e.ty == EntryType::Script);
        let script_hash = if needs_scripts {
            Some(script_key_from_options(whale.version, title, hash)?)
        } else {
            None
        };
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut out_names = Vec::new();
        for (i, e) in whale.entries.iter().enumerate() {
            // Table fields of non-script entries XOR with name bytes, and
            // the reference refuses to extract unnamed entries at all
            // ("Hash %x not found") — the name list is the authority.
            let mut e2 = e.clone();
            let name = names.get(&e.hash).cloned();
            if let Some(n) = &name {
                if e.ty != EntryType::Script {
                    let nb = TextEncoding::ShiftJis.encode(n);
                    transform_entry_fields(&mut e2, &nb);
                }
            } else if e.ty != EntryType::Script {
                return Err(VnforgeError::engine(
                    "whale",
                    format!(
                        "entry {i} (hash {:#018x}) has no name in the list: point \
                         VNFORGE_WHALE_NAMES at a file-name list",
                        e.hash
                    ),
                ));
            }
            if e2.offset as usize + e2.size_compressed as usize > data.len() {
                return Err(bad(
                    e2.offset as u64,
                    "entry within file",
                    format!("offset {}, size {}", e2.offset, e2.size_compressed),
                ));
            }
            let (out_name, contents) = match e.ty {
                EntryType::Script => {
                    let contents = entry_contents(&data, &e2, script_hash)?;
                    (format!("{}.script", script_entry_id(&whale, i)), contents)
                }
                EntryType::Obfuscated => {
                    let n = name.clone().unwrap_or_default();
                    let mut contents = stored_bytes(&data, &e2)?.to_vec();
                    let nb = TextEncoding::ShiftJis.encode(&n);
                    deobfuscate_content(&mut contents, &nb, e2.size_compressed as usize);
                    (n, contents)
                }
                EntryType::Plain => {
                    let contents = stored_bytes(&data, &e2)?.to_vec();
                    (name.clone().unwrap_or_default(), contents)
                }
            };
            write_entry(output_dir, &out_name, &contents)?;
            files += 1;
            total_bytes += contents.len() as u64;
            out_names.push(out_name);
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: out_names,
        })
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let title = ctx.options.get("VNFORGE_WHALE_TITLE");
        let hash = ctx.options.get("VNFORGE_WHALE_SCRIPT_HASH");
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let whale = parse_whale(&data)?;
        let mut out = Vec::new();
        let script_hash = if whale.entries.iter().any(|e| e.ty == EntryType::Script) {
            Some(script_key_from_options(whale.version, title, hash)?)
        } else {
            None
        };
        for (i, e) in whale.entries.iter().enumerate() {
            if e.ty != EntryType::Script {
                continue;
            }
            let contents = entry_contents(&data, e, script_hash)?;
            let text = TextEncoding::ShiftJis.decode(&contents);
            let id_prefix = script_entry_id(&whale, i);
            for (n, pieces) in parse_script_lines(&text).iter().enumerate() {
                for p in pieces {
                    if let Piece::Slot(s) = p {
                        if s.text.is_empty() {
                            continue;
                        }
                        out.push(TextEntry {
                            id: format!("{id_prefix}:L{n}:{}", s.suffix),
                            source: s.text.replace("[n]", "\n"),
                            context: Some(format!("line {n} ({})", s.kind)),
                            encoding: TextEncoding::ShiftJis,
                        });
                    }
                }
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
        let title = ctx.options.get("VNFORGE_WHALE_TITLE");
        let hash = ctx.options.get("VNFORGE_WHALE_SCRIPT_HASH");
        let names_path = ctx.options.get("VNFORGE_WHALE_NAMES");
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let whale = parse_whale(&data)?;
        let names = names_from_options(whale.version, names_path);
        let script_hash = if whale.entries.iter().any(|e| e.ty == EntryType::Script) {
            Some(script_key_from_options(whale.version, title, hash)?)
        } else {
            None
        };
        // Build the blobs first (translations applied to scripts; the
        // rest verbatim), then the keyed table with recomputed offsets —
        // `archiver.pack`'s order: table at 0, blobs after. Non-script
        // rows re-apply the name transform (`transform_entry`), scripts
        // only the hash XOR.
        let mut rows: Vec<WhaleEntry> = Vec::with_capacity(whale.entries.len());
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(whale.entries.len());
        let mut cursor = 4 + whale.entries.len() * whale.version.entry_len();
        for (i, e) in whale.entries.iter().enumerate() {
            let mut e_read = e.clone();
            let mut name_bytes: Option<Vec<u8>> = None;
            if let Some(n) = names.get(&e.hash) {
                if e.ty != EntryType::Script {
                    let nb = TextEncoding::ShiftJis.encode(n);
                    transform_entry_fields(&mut e_read, &nb);
                    name_bytes = Some(nb);
                }
            } else if e.ty != EntryType::Script {
                return Err(VnforgeError::engine(
                    "whale",
                    format!(
                        "entry (hash {:#018x}) has no name in the list: point \
                         VNFORGE_WHALE_NAMES at a file-name list",
                        e.hash
                    ),
                ));
            }
            let mut row = e_read.clone(); // raw values
            if e.ty == EntryType::Script {
                let contents = entry_contents(&data, &e_read, script_hash)?;
                let id_prefix = script_entry_id(&whale, i);
                let text = TextEncoding::ShiftJis.decode(&contents);
                let rebuilt = parse_script_lines(&text)
                    .iter()
                    .enumerate()
                    .map(|(n, pieces)| render_line(pieces, &id_prefix, n, translations))
                    .collect::<Vec<_>>()
                    .join("\n");
                let rebuilt_bytes = TextEncoding::ShiftJis.encode(&rebuilt);
                let blob = if rebuilt_bytes == contents {
                    // untouched script: keep the original stored stream
                    stored_bytes(&data, &e_read)?.to_vec()
                } else {
                    row.size_original = rebuilt_bytes.len() as u32;
                    let mut comp = zlib_compress_default(&rebuilt_bytes);
                    script_xor(&mut comp, (e.hash ^ script_hash.unwrap_or(0)) as u32);
                    comp
                };
                row.offset = cursor as u32;
                row.size_compressed = blob.len() as u32;
                blobs.push(blob);
            } else {
                let blob = stored_bytes(&data, &e_read)?.to_vec();
                row.offset = cursor as u32;
                row.size_compressed = blob.len() as u32;
                // re-apply the name transform for the stored form
                if let Some(nb) = &name_bytes {
                    transform_entry_fields(&mut row, nb);
                }
                blobs.push(blob);
            }
            cursor += blobs.last().map(|b| b.len()).unwrap_or(0);
            rows.push(row);
        }
        // Assemble: count word, keyed table, blobs.
        let mut out = Vec::with_capacity(cursor);
        let count_word = (rows.len() as u32) ^ ENTRY_COUNT_HASH;
        match whale.version {
            TableVersion::V1 => out.extend_from_slice(&count_word.to_be_bytes()),
            TableVersion::V2 => out.extend_from_slice(&count_word.to_le_bytes()),
        }
        for row in &rows {
            let low = row.hash as u32;
            match whale.version {
                TableVersion::V1 => out.extend_from_slice(&(row.hash as u32).to_be_bytes()),
                TableVersion::V2 => out.extend_from_slice(&row.hash.to_le_bytes()),
            }
            let ty_byte = match row.ty {
                EntryType::Plain => 0u8,
                EntryType::Obfuscated => 1,
                EntryType::Script => 2,
            } ^ (row.hash & 0xFF) as u8;
            out.push(ty_byte);
            let field = |v: u32| -> [u8; 4] {
                match whale.version {
                    TableVersion::V1 => v.to_be_bytes(),
                    TableVersion::V2 => v.to_le_bytes(),
                }
            };
            out.extend_from_slice(&field(row.offset ^ low));
            out.extend_from_slice(&field(row.size_compressed ^ low));
            out.extend_from_slice(&field(row.size_original ^ low));
        }
        for blob in &blobs {
            out.extend_from_slice(blob);
        }
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Env-var tests must not interleave (they set/clear the same
    /// variables), and the suite runs in parallel.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn crc_check_values() {
        assert_eq!(crc64(b"123456789"), 0x62EC_59E3_F1A4_F00A);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn parse_and_table_roundtrip() {
        let data = std::fs::read(fixture("whale.dat")).unwrap();
        let whale = parse_whale(&data).unwrap();
        assert_eq!(whale.version, TableVersion::V2);
        assert_eq!(whale.entries.len(), 3);
        assert_eq!(whale.entries[0].ty, EntryType::Script);
        assert_eq!(whale.entries[1].ty, EntryType::Obfuscated);
        assert_eq!(whale.entries[2].ty, EntryType::Plain);
    }

    #[test]
    fn v1_table_parses() {
        let data = std::fs::read(fixture("whale_v1.dat")).unwrap();
        let whale = parse_whale(&data).unwrap();
        assert_eq!(whale.version, TableVersion::V1);
        assert_eq!(whale.entries.len(), 3);
        assert_eq!(whale.entries[0].ty, EntryType::Script);
        // v1 name hashes are 32-bit
        assert!(whale.entries.iter().all(|e| e.hash <= u32::MAX as u64));
    }

    #[test]
    fn v1_not_misparsed_as_v2() {
        let data = std::fs::read(fixture("whale_v1.dat")).unwrap();
        assert!(parse_whale_versioned(&data, TableVersion::V2).is_err());
        assert!(parse_whale_versioned(&data, TableVersion::V1).is_ok());
        // and the reverse for the v2 fixture
        let v2 = std::fs::read(fixture("whale.dat")).unwrap();
        assert!(parse_whale_versioned(&v2, TableVersion::V2).is_ok());
    }

    #[test]
    fn corrupt_table_errors_typed() {
        let data = std::fs::read(fixture("whale.dat")).unwrap();
        let mut bad_data = data.clone();
        // Break the count word so the XOR no longer yields a sane count.
        bad_data[0] ^= 0xFF;
        let err = parse_whale(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // A type byte that decodes to 3+ is typed as well.
        let mut bad_ty = data.clone();
        bad_ty[4 + 8] ^= 0x55; // flip low hash byte used for the type XOR
        let err = parse_whale(&bad_ty).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("whale.dat")).unwrap();
        assert_eq!(det.engine, "whale");
        assert!(det.confidence > 0.4);
        let det = registry.detect(&fixture("whale_v1.dat")).unwrap();
        assert_eq!(det.engine, "whale");
    }

    #[test]
    fn unpack_with_env_material() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        std::env::set_var("VNFORGE_WHALE_TITLE", "vnforge whale fixture");
        let dir = tempfile::tempdir().unwrap();
        let rep = WhaleAdapter
            .unpack(&fixture("whale.dat"), dir.path())
            .unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        assert_eq!(rep.files, 3);
        let script = std::fs::read(dir.path().join(format!(
            "{:05}_{:016x}.script",
            0,
            rep_hash(0)
        )))
        .unwrap();
        assert!(script.starts_with(b"*scene01"));
        assert!(TextEncoding::ShiftJis.decode(&script).contains("夜の校舎"));
        let obf = std::fs::read(dir.path().join("data/title.bmp")).unwrap();
        assert!(obf.starts_with(b"BM"));
        let plain = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert!(plain.starts_with(b"whale plain asset"));
    }

    #[test]
    fn unpack_v1_with_env_material() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        std::env::set_var("VNFORGE_WHALE_TITLE", "vnforge whale fixture");
        let dir = tempfile::tempdir().unwrap();
        let rep = WhaleAdapter
            .unpack(&fixture("whale_v1.dat"), dir.path())
            .unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        assert_eq!(rep.files, 3);
        let script_name = &rep.entry_names[0];
        assert!(script_name.ends_with(".script"));
        let script = std::fs::read(dir.path().join(script_name)).unwrap();
        assert!(script.starts_with(b"*scene01"));
    }

    fn rep_hash(i: usize) -> u64 {
        let data = std::fs::read(fixture("whale.dat")).unwrap();
        let whale = parse_whale(&data).unwrap();
        whale.entries[i].hash
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_WHALE_TITLE", "vnforge whale fixture");
        std::env::remove_var("VNFORGE_WHALE_SCRIPT_HASH");
        let entries = WhaleAdapter.extract_text(&fixture("whale.dat")).unwrap();
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        // message line with name
        assert!(entries.iter().any(|e| {
            e.source.contains("三日月") && e.context.as_deref().unwrap().contains("name")
        }));
        assert!(entries.iter().any(|e| e.source.contains("夜の校舎")));
        // bare message line
        assert!(entries.iter().any(|e| e.source.contains("蝉の声")));
        // select choices
        assert!(entries.iter().any(|e| {
            e.source == "校舎裏へ向かう" && e.context.as_deref().unwrap().contains("choice")
        }));
        // command-arg dialogue (MS.HS with a Japanese arg)
        assert!(entries.iter().any(|e| e.source.contains("システム音")));
        // [n] markers decode to newlines
        assert!(entries.iter().any(|e| e.source.contains('\n')));
        assert!(entries.iter().all(|e| e.id.contains(":L")));
    }

    #[test]
    fn missing_script_key_is_typed_error() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        std::env::remove_var("VNFORGE_WHALE_SCRIPT_HASH");
        let dir = tempfile::tempdir().unwrap();
        let err = WhaleAdapter
            .unpack(&fixture("whale.dat"), dir.path())
            .unwrap_err();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        assert!(
            matches!(&err, VnforgeError::MissingKey { variable, .. } if *variable == "VNFORGE_WHALE_TITLE"),
            "{err}"
        );
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["whale.dat", "whale_v1.dat"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.dat");
            WhaleAdapter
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
    fn rebuild_with_non_matching_map_is_byte_identical() {
        // A map whose ids match nothing still exercises the rebuild path
        // and must reproduce the original (all scripts stay verbatim).
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        std::env::set_var("VNFORGE_WHALE_TITLE", "vnforge whale fixture");
        let mut map = TranslationMap::new();
        map.insert("no:such:id".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        WhaleAdapter
            .repack(&fixture("whale.dat"), &map, &out)
            .unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        assert_eq!(
            std::fs::read(fixture("whale.dat")).unwrap(),
            std::fs::read(&out).unwrap()
        );
    }

    #[test]
    fn translated_script_roundtrips() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_WHALE_TITLE", "vnforge whale fixture");
        std::env::remove_var("VNFORGE_WHALE_SCRIPT_HASH");
        let entries = WhaleAdapter.extract_text(&fixture("whale.dat")).unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.source.contains("夜の校舎") {
                // after a 【name】 prefix the message is NOT at the line
                // start: no full-width-space prepend (VNTT IsAtStartOfLine)
                map.insert(
                    e.id.clone(),
                    "The night school building was quiet.\nLine two".into(),
                );
            }
            if e.source == "校舎裏へ向かう" {
                map.insert(e.id.clone(), "Go behind the school".into());
            }
            if e.source.contains("蝉の声") {
                // a bare message line: ASCII start gains the full-width space
                map.insert(e.id.clone(), "Cicadas echoed in the dusk".into());
            }
        }
        assert!(!map.is_empty());
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        WhaleAdapter
            .repack(&fixture("whale.dat"), &map, &out)
            .unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        // re-extract from the rebuilt archive
        let rebuilt = WhaleAdapter.extract_text(&out).unwrap();
        let target = rebuilt
            .iter()
            .find(|e| e.source.contains("The night school"))
            .unwrap();
        // [n] re-encoding; no prepend after the 【name】 prefix
        assert!(!target.source.starts_with("　"));
        assert!(target.source.contains("\nLine two"));
        // the bare line's ASCII start gained the full-width space prefix
        let bare = rebuilt
            .iter()
            .find(|e| e.source.contains("Cicadas"))
            .unwrap();
        assert!(bare.source.starts_with("　"));
        // choices splice inside quotes, no space prepend
        assert!(rebuilt.iter().any(|e| e.source == "Go behind the school"));
        // untranslated entries survive (the name, the second choice…)
        assert!(rebuilt.iter().any(|e| e.source == "教室で待つ"));
        // the rebuilt archive still unpacks (assets byte-identical)
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        let dir2 = tempfile::tempdir().unwrap();
        let rep = WhaleAdapter.unpack(&out, dir2.path()).unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        assert_eq!(rep.files, 3);
        let obf = std::fs::read(dir2.path().join("data/title.bmp")).unwrap();
        assert!(obf.starts_with(b"BM"));
    }
}
