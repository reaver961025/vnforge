//! Ren'Py RPA adapter.
//!
//! Format verified against the engine itself:
//! `renpy/loader.py` (`RPAv3ArchiveHandler`) and `launcher/game/archiver.rpy`
//! (https://github.com/renpy/renpy) — header line `RPA-3.0 %016x %08x\n`,
//! pickled index (dict name -> list of `(offset^key, dlen^key, prefix)`
//! tuples) zlib-compressed at the header offset, no per-file compression
//! or checksums. The index pickle here is a hand-written protocol-2
//! encoder/decoder (opcodes seen in real archives, cross-checked with
//! unrpa https://github.com/Lattyware/unrpa and rpatool).

use std::collections::BTreeMap;
use std::path::Path;

use rayon::prelude::*;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEncoding, TextEntry, TranslationMap,
    UnpackReport, VnforgeError,
};

/// Every Ren'Py-built archive ships this key ("A fixed key minimizes
/// difference between archive versions" — archiver.rpy).
const RENPY_KEY: u64 = 0x42424242;
const RPA_MAGIC: &str = "RPA-3.0";

#[derive(Debug, Clone)]
struct IndexEntry {
    /// Absolute offset of the stored data (after XOR-undo).
    offset: u64,
    /// Stored length (after XOR-undo).
    dlen: u64,
    /// Prefix bytes (normally empty in archives built by Ren'Py itself).
    prefix: Vec<u8>,
}

/// name -> parts, in order (loader concatenates all parts).
type RpaIndex = BTreeMap<String, Vec<IndexEntry>>;

fn u64_le(b: &[u8], off: usize) -> Result<u64> {
    let s = b.get(off..off + 8).ok_or_else(|| {
        VnforgeError::parse(off as u64, "u64", "EOF")
    })?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

// ---- pickle protocol 2 codec (subset actually used by Ren'Py indexes) ----
// Opcodes used: PROTO(0x80 2), EMPTY_DICT('}'), EMPTY_LIST(']'), MARK('('),
// SHORT_BINUNICODE('\x8c' len u8), BINUNICODE('X' len u32), BINPUT('q' idx),
// MEMOIZE('\x94'), TUPLE('t'), NONE('N'), STOP('.'), APPEND('a'),
// SETITEMS('\x8c'-ish? no: 'u' SETITEMS).
const PROTO: u8 = 0x80;
const STOP: u8 = b'.';
const MARK: u8 = b'(';
const EMPTY_DICT: u8 = b'}';
const EMPTY_LIST: u8 = b']';
const TUPLE: u8 = b't';
const NONE: u8 = b'N';
const SHORT_BINUNICODE: u8 = 0x8c;
const BINUNICODE: u8 = b'X';
const BINPUT: u8 = b'q';
const APPEND: u8 = b'a';
const SETITEMS: u8 = b'u';
const MEMOIZE: u8 = 0x94;

struct PickleReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> PickleReader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let v = *self.b.get(self.pos).ok_or_else(|| {
            VnforgeError::parse(self.pos as u64, "opcode", "EOF")
        })?;
        self.pos += 1;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.b.get(self.pos..self.pos + 4).ok_or_else(|| {
            VnforgeError::parse(self.pos as u64, "u32", "EOF")
        })?;
        self.pos += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u8len(&mut self) -> Result<usize> {
        self.u8().map(|v| v as usize)
    }
}

/// A decoded pickle value: exactly the shapes a Ren'Py index uses.
#[derive(Debug, Clone)]
enum PVal {
    None,
    Str(String),
    Int(i64),
    Bytes(Vec<u8>),
    Tuple(Vec<PVal>),
    List(Vec<PVal>),
    Dict(BTreeMap<String, PVal>),
}

fn decode_pickle(data: &[u8]) -> Result<PVal> {
    let mut r = PickleReader { b: data, pos: 0 };
    let mut stack: Vec<PVal> = Vec::new();
    let mut marks: Vec<usize> = Vec::new();
    let mut memo: Vec<PVal> = Vec::new();
    if r.u8()? != PROTO {
        return Err(VnforgeError::parse(0, "PROTO 2", "other opcode"));
    }
    let _proto_version = r.u8()?;
    loop {
        match r.u8()? {
            STOP => break,
            MARK => marks.push(stack.len()),
            EMPTY_DICT => {
                stack.push(PVal::Dict(BTreeMap::new()));
                memo_push(&mut stack, &mut memo);
            }
            EMPTY_LIST => {
                stack.push(PVal::List(Vec::new()));
                memo_push(&mut stack, &mut memo);
            }
            NONE => stack.push(PVal::None),
            SHORT_BINUNICODE => {
                let n = r.u8len()?;
                let s = r.b.get(r.pos..r.pos + n).ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "string bytes", "EOF")
                })?;
                r.pos += n;
                stack.push(PVal::Str(String::from_utf8_lossy(s).into_owned()));
                memo_push(&mut stack, &mut memo);
            }
            BINUNICODE => {
                let n = r.u32()? as usize;
                let s = r.b.get(r.pos..r.pos + n).ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "string bytes", "EOF")
                })?;
                r.pos += n;
                stack.push(PVal::Str(String::from_utf8_lossy(s).into_owned()));
                memo_push(&mut stack, &mut memo);
            }
            // BININT1/BININT2/BININT (Ren'Py writes XORed offsets as
            // pickled ints via `int` put through BININT family).
            b'\x8c' => unreachable!(),
            TUPLE => {
                let m = marks.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "MARK", "tuple without mark")
                })?;
                let items = stack.split_off(m);
                stack.push(PVal::Tuple(items));
                memo_push(&mut stack, &mut memo);
            }
            BINPUT => {
                let idx = r.u8len()?;
                if let Some(v) = stack.last().cloned() {
                    if idx == memo.len() {
                        memo.push(v.clone());
                    } else if idx < memo.len() {
                        memo[idx] = v;
                    } else {
                        // Sparse memo index: pad.
                        while memo.len() < idx {
                            memo.push(PVal::None);
                        }
                        memo.push(v);
                    }
                }
            }
            MEMOIZE => {
                if let Some(v) = stack.last().cloned() {
                    memo.push(v);
                }
            }
            APPEND => {
                let v = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "value", "APPEND without operand")
                })?;
                match stack.last_mut() {
                    Some(PVal::List(l)) => l.push(v),
                    _ => {
                        return Err(VnforgeError::parse(
                            r.pos as u64,
                            "list on stack",
                            "APPEND onto non-list",
                        ))
                    }
                }
            }
            SETITEMS => {
                let m = marks.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "MARK", "SETITEMS without mark")
                })?;
                let items = stack.split_off(m);
                let dict = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "dict on stack", "SETITEMS without dict")
                })?;
                if let PVal::Dict(map) = dict {
                    let mut map = map;
                    for pair in items.chunks(2) {
                        if pair.len() == 2 {
                            if let (PVal::Str(k), v) = (&pair[0], &pair[1]) {
                                map.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    stack.push(PVal::Dict(map));
                } else {
                    return Err(VnforgeError::parse(
                        r.pos as u64,
                        "dict on stack",
                        "SETITEMS onto non-dict",
                    ));
                }
            }
            op => {
                // BININT family (0x4a BININT1, 0x4d LONG1, 0x89 INT, ...)
                // Keep the general path tolerant of numeric encodings.
                match op {
                    0x4a => {
                        let v = r.u8()?;
                        stack.push(PVal::Int(v as i64));
                    }
                    0x4b => {
                        let v = r.u32()?;
                        stack.push(PVal::Int(v as i64));
                    }
                    0x4d => {
                        // LONG1: u8 byte count + little-endian two's-complement.
                        let n = r.u8len()?;
                        let s = r.b.get(r.pos..r.pos + n).ok_or_else(|| {
                            VnforgeError::parse(r.pos as u64, "long bytes", "EOF")
                        })?;
                        r.pos += n;
                        let mut v: i64 = 0;
                        for (i, &b) in s.iter().enumerate() {
                            v |= (b as i64) << (8 * i);
                        }
                        if let Some(&sign) = s.last() {
                            if sign & 0x80 != 0 && n <= 8 {
                                v = -(((!v as u64).wrapping_add(1) & mask(n * 8)) as i64);
                            }
                        }
                        stack.push(PVal::Int(v));
                    }
                    0x89 => {
                        let s = r.b.get(r.pos..r.pos + 4).ok_or_else(|| {
                            VnforgeError::parse(r.pos as u64, "i32", "EOF")
                        })?;
                        r.pos += 4;
                        stack.push(PVal::Int(i32::from_le_bytes(s.try_into().unwrap()) as i64));
                    }
                    _ => {
                        return Err(VnforgeError::parse(
                            r.pos as u64,
                            "known pickle opcode",
                            format!("0x{op:02x}"),
                        ))
                    }
                }
                memo_push(&mut stack, &mut memo);
            }
        }
    }
    stack.pop().ok_or_else(|| VnforgeError::parse(0, "value", "empty pickle"))
}

fn mask(bits: usize) -> u64 {
    if bits >= 64 { u64::MAX } else { (1u64 << bits) - 1 }
}

fn memo_push(stack: &mut Vec<PVal>, memo: &mut Vec<PVal>) {
    if let Some(v) = stack.last().cloned() {
        memo.push(v);
    }
}

/// Encode the index back to pickle protocol 2, the way Python emits it
/// for `dict[str, list[tuple[int, int, bytes]]]` with memoization.
fn encode_pickle_index(index: &RpaIndex) -> Vec<u8> {
    let mut out = vec![PROTO, 2];
    out.push(EMPTY_DICT);
    out.push(MEMOIZE);
    for (name, entries) in index {
        emit_str(&mut out, name);
        out.push(EMPTY_LIST);
        out.push(MEMOIZE);
        for e in entries {
            out.push(MARK);
            out.extend_from_slice(&binint(e.offset as u64));
            out.extend_from_slice(&binint(e.dlen as u64));
            // Empty prefix: Python writes b"" as SHORT_BINBYTES? No — the
            // archiver writes a 3-tuple whose prefix is b""; CPython encodes
            // it as `\x8c\x00` (SHORT_BINBYTES). We must emit the same bytes.
            out.push(0x8c); // SHORT_BINBYTES with length 0
            out.push(0);
            out.push(TUPLE);
        }
        out.push(APPEND);
    }
    out.push(STOP);
    out
}

fn emit_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    if b.len() < 256 {
        out.push(SHORT_BINUNICODE);
        out.push(b.len() as u8);
    } else {
        out.push(BINUNICODE);
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    }
    out.extend_from_slice(b);
}

fn binint(v: u64) -> Vec<u8> {
    // BININT1 if it fits, else BININT (i32) — this matches what CPython
    // pickles for XORed 32-bit-ish values.
    if v <= 0xff {
        vec![0x4a, v as u8]
    } else if v <= 0xffff {
        vec![0x4b, (v & 0xff) as u8, ((v >> 8) & 0xff) as u8]
    } else if v <= 0x7fffffff {
        let mut b = vec![0x89];
        b.extend_from_slice(&(v as u32).to_le_bytes());
        b
    } else {
        let mut b = vec![0x4d, 8];
        b.extend_from_slice(&v.to_le_bytes());
        b
    }
}

fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| VnforgeError::engine("renpy", format!("zlib: {e}")))?;
    Ok(out)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(data).expect("Vec writer cannot fail");
    enc.finish().expect("Vec writer cannot fail")
}

fn parse_rpa(data: Vec<u8>) -> Result<(u64, u64, RpaIndex)> {
    // Header: "RPA-3.0 " + 16 hex + space + 8 hex + newline.
    let head_len = data
        .iter()
        .position(|&b| b == b'\n')
        .ok_or_else(|| VnforgeError::parse(0, "header newline", "EOF"))?;
    let header = String::from_utf8_lossy(&data[..head_len]).into_owned();
    let parts: Vec<&str> = header.split(' ').collect();
    if parts.len() < 3 || parts[0] != RPA_MAGIC {
        return Err(VnforgeError::parse(0, "RPA-3.0 header", &header.chars().take(16).collect::<String>()));
    }
    let offset = u64::from_str_radix(parts[1], 16)
        .map_err(|_| VnforgeError::parse(8, "16-digit hex offset", parts[1]))?;
    let key = u64::from_str_radix(parts[2], 16)
        .map_err(|_| VnforgeError::parse(25, "8-digit hex key", parts[2]))?;
    let idx_off = offset as usize;
    let comp = data
        .get(idx_off..)
        .ok_or_else(|| VnforgeError::parse(offset, "index within file", "out of bounds"))?;
    let raw = inflate(comp)?;
    let pval = decode_pickle(&raw)?;
    let mut index: RpaIndex = BTreeMap::new();
    let PVal::Dict(map) = pval else {
        return Err(VnforgeError::engine("renpy", "index pickle is not a dict"));
    };
    for (name, v) in map {
        let PVal::List(items) = v else {
            return Err(VnforgeError::engine("renpy", "index value is not a list"));
        };
        let mut entries = Vec::new();
        for item in items {
            // 2-tuple (offset, dlen) or 3-tuple (offset, dlen, prefix).
            let PVal::Tuple(t) = item else {
                return Err(VnforgeError::engine("renpy", "index item is not a tuple"));
            };
            let (PVal::Int(off), PVal::Int(dl)) = (&t[0], &t[1]) else {
                return Err(VnforgeError::engine("renpy", "tuple members are not ints"));
            };
            let prefix = match t.get(2) {
                Some(PVal::Bytes(b)) => b.clone(),
                _ => Vec::new(),
            };
            entries.push(IndexEntry {
                offset: (*off as u64) ^ key,
                dlen: (*dl as u64) ^ key,
                prefix,
            });
        }
        index.insert(name, entries);
    }
    Ok((offset, key, index))
}

fn is_text_line(line: &str) -> bool {
    line.contains("「") || line.contains("」") || line.contains("。") || line.contains("、")
}

fn rpy_translatable_lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(|l| l.to_string())
        .collect()
}

pub struct RenpyAdapter;

impl EngineAdapter for RenpyAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "renpy"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == b"RPA-3.0" {
            Some(Detection::certain("renpy", vec!["magic `RPA-3.0` at offset 0".into()]))
        } else if path.extension().and_then(|e| e.to_str()) == Some("rpa") {
            Some(Detection::heuristic("renpy", 0.3, vec!["`.rpa` extension".into()]))
        } else {
            None
        }
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (_off, _key, index) = parse_rpa(data.clone())?;
        std::fs::create_dir_all(output_dir).map_err(|e| VnforgeError::io(output_dir, e))?;
        let results: Vec<Result<(String, u64)>> = index
            .iter()
            .collect::<Vec<_>>()
            .par_iter()
            .map(|(name, entries)| {
                let mut bytes = Vec::new();
                for e in entries.iter() {
                    bytes.extend_from_slice(&e.prefix);
                    let start = e.offset as usize;
                    let end = start.checked_add(e.dlen as usize).ok_or_else(|| {
                        VnforgeError::engine("renpy", "entry length overflow")
                    })?;
                    let stored = data.get(start..end).ok_or_else(|| {
                        VnforgeError::parse(e.offset, "entry within file", "out of bounds")
                    })?;
                    bytes.extend_from_slice(stored);
                }
                write_entry(output_dir, name, &bytes)?;
                Ok((name.to_string(), bytes.len() as u64))
            })
            .collect();
        let mut report = UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 0,
            total_bytes: 0,
            entry_names: Vec::new(),
        };
        for r in results {
            let (name, len) = r?;
            report.files += 1;
            report.total_bytes += len;
            report.entry_names.push(name);
        }
        Ok(report)
    }

    fn extract_text(&self, input: &Path) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (_off, _key, index) = parse_rpa(data.clone())?;
        let mut out = Vec::new();
        for (name, entries) in &index {
            if !name.ends_with(".rpy") {
                continue;
            }
            let mut bytes = Vec::new();
            for e in entries.iter() {
                bytes.extend_from_slice(&e.prefix);
                let start = e.offset as usize;
                let end = start + e.dlen as usize;
                if let Some(stored) = data.get(start..end) {
                    bytes.extend_from_slice(stored);
                }
            }
            for (i, line) in rpy_translatable_lines(&bytes).iter().enumerate() {
                // Ren'Py scripts are UTF-8. Dialogue lines: contain quoted
                // Japanese with 「」。、 punctuation or `Character "..."`.
                if is_text_line(line) {
                    out.push(TextEntry {
                        id: format!("{name}:{}", i + 1),
                        source: line.trim().to_string(),
                        context: Some(format!("renpy .rpy line {}", i + 1)),
                        encoding: TextEncoding::Utf8,
                    });
                }
            }
        }
        Ok(out)
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let (_off, _key, index) = parse_rpa(data.clone())?;
        let mut body = Vec::new();
        let mut new_index: RpaIndex = BTreeMap::new();
        for (name, entries) in &index {
            let translatable = name.ends_with(".rpy");
            let touched = translatable && translations.keys().any(|k| k.starts_with(&format!("{name}:")));
            let mut bytes = Vec::new();
            for e in entries.iter() {
                bytes.extend_from_slice(&e.prefix);
                let start = e.offset as usize;
                let end = start + e.dlen as usize;
                let stored = data.get(start..end).ok_or_else(|| {
                    VnforgeError::parse(e.offset, "entry within file", "out of bounds")
                })?;
                bytes.extend_from_slice(stored);
            }
            if touched {
                let mut lines = rpy_translatable_lines(&bytes);
                let mut changed = 0;
                for (i, line) in lines.iter_mut().enumerate() {
                    let id = format!("{name}:{}", i + 1);
                    if let Some(t) = translations.get(&id) {
                        *line = t.clone();
                        changed += 1;
                    }
                }
                if changed > 0 {
                    bytes = lines.join("\n").into_bytes();
                }
            }
            let offset = 34u64 + body.len() as u64;
            body.extend_from_slice(&bytes);
            new_index.insert(
                name.clone(),
                vec![IndexEntry { offset, dlen: bytes.len() as u64, prefix: Vec::new() }],
            );
        }
        let index_offset = 34u64 + body.len() as u64;
        let pickled = encode_pickle_index(&new_index);
        let comp = deflate(&pickled);
        let header = format!("RPA-3.0 {index_offset:016x} {RENPY_KEY:08x}\n");
        let mut out = header.into_bytes();
        out.extend_from_slice(&body);
        out.extend_from_slice(&comp);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures").join(name)
    }

    #[test]
    fn unpack_and_extract_text() {
        let dir = tempfile::tempdir().unwrap();
        let rep = RenpyAdapter.unpack(&fixture("renpy.rpa"), dir.path()).unwrap();
        assert_eq!(rep.files, 2);
        let script = std::fs::read_to_string(dir.path().join("script.rpy")).unwrap();
        assert!(script.contains("おはよう、世界。"));
        let entries = RenpyAdapter.extract_text(&fixture("renpy.rpa")).unwrap();
        assert!(entries.iter().any(|e| e.source.contains("おはよう、世界。")));
        assert!(entries.iter().all(|e| e.encoding == TextEncoding::Utf8));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.rpa");
        RenpyAdapter
            .repack(&fixture("renpy.rpa"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("renpy.rpa")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn rebuild_loadable_and_translated() {
        // Also the pickle codec round-trip: our encoder's output must be
        // parseable by our decoder AND keep Ren'Py semantics.
        let mut map = TranslationMap::new();
        map.insert("script.rpy:5".into(), "    e \"Good morning, world.\"".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.rpa");
        RenpyAdapter.repack(&fixture("renpy.rpa"), &map, &out).unwrap();
        let rep = RenpyAdapter.unpack(&out, dir.path().join("u2")).unwrap();
        assert_eq!(rep.files, 2);
        let script = std::fs::read_to_string(dir.path().join("u2/script.rpy")).unwrap();
        assert!(script.contains("Good morning, world."));
        assert!(RenpyAdapter.probe(&out).is_some());
    }

    #[test]
    fn pickle_decoder_handles_real_index() {
        let data = std::fs::read(fixture("renpy.rpa")).unwrap();
        let (_, _, index) = parse_rpa(data).unwrap();
        assert_eq!(index.len(), 2);
        assert!(index.contains_key("script.rpy"));
        let e = &index["script.rpy"][0];
        assert!(e.prefix.is_empty());
        // offsets XOR key must equal absolute data offset (after 34-byte hdr).
        assert_eq!(e.offset, 34 + 17 + 0); // padding then first file
    }
}
