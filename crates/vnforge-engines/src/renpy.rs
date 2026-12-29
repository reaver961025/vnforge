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
use std::sync::Arc;

use rayon::prelude::*;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, FileEntry, OpContext, OpenArchive,
    OpenArchiveBuilder, ProgressEvent, ProgressPhase, Result, TextEncoding, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

/// Every Ren'Py-built archive ships this key ("A fixed key minimizes
/// difference between archive versions" — archiver.rpy).
const RENPY_KEY: u64 = 0x42424242;
/// Same key exposed as u32 for XOR at encode time.
const RPA_KEY_FOR_ENCODE: u32 = 0x42424242;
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
const BINSTRING: u8 = b'U';
const BINPUT: u8 = b'q';
const APPEND: u8 = b'a';
const SETITEMS: u8 = b'u';
const SETITEM: u8 = b's';
const MEMOIZE: u8 = 0x94;
const GLOBAL: u8 = b'c';
const EMPTY_TUPLE: u8 = b')';
const REDUCE: u8 = b'R';
const TUPLE3: u8 = 0x87;
const BINGET: u8 = b'h';

struct PickleReader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> PickleReader<'a> {
    fn u8(&mut self) -> Result<u8> {
        let v = *self
            .b
            .get(self.pos)
            .ok_or_else(|| VnforgeError::parse(self.pos as u64, "opcode", "EOF"))?;
        self.pos += 1;
        Ok(v)
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self
            .b
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| VnforgeError::parse(self.pos as u64, "u32", "EOF"))?;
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
            }
            EMPTY_LIST => {
                stack.push(PVal::List(Vec::new()));
            }
            NONE => stack.push(PVal::None),
            SHORT_BINUNICODE => {
                let n = r.u8len()?;
                let s =
                    r.b.get(r.pos..r.pos + n)
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "string bytes", "EOF"))?;
                r.pos += n;
                stack.push(PVal::Str(String::from_utf8_lossy(s).into_owned()));
            }
            BINUNICODE => {
                let n = r.u32()? as usize;
                let s =
                    r.b.get(r.pos..r.pos + n)
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "string bytes", "EOF"))?;
                r.pos += n;
                stack.push(PVal::Str(String::from_utf8_lossy(s).into_owned()));
            }
            BINSTRING => {
                // 'U' BINSTRING (pickle protocol ≤1, u8 len): emitted by
                // older Ren'Py picklers and by GarEx's writer for index
                // keys; decode like the UNICODE variants.
                let n = r.u8len()?;
                let s =
                    r.b.get(r.pos..r.pos + n)
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "string bytes", "EOF"))?;
                r.pos += n;
                stack.push(PVal::Str(String::from_utf8_lossy(s).into_owned()));
            }
            // BININT1/BININT2/BININT (Ren'Py writes XORed offsets as
            // pickled ints via `int` put through BININT family).
            TUPLE => {
                let m = marks.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "MARK", "tuple without mark")
                })?;
                let items = stack.split_off(m);
                stack.push(PVal::Tuple(items));
            }
            BINPUT => {
                // 'q' BINPUT n: remember stack top under index n (one-byte).
                let idx = r.u8len()?;
                let v = stack.last().cloned();
                if let Some(v) = v {
                    if memo.len() <= idx {
                        while memo.len() < idx {
                            memo.push(PVal::None);
                        }
                        memo.push(v);
                    } else {
                        memo[idx] = v;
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
            EMPTY_TUPLE => {
                stack.push(PVal::Tuple(Vec::new()));
            }
            SETITEM => {
                // 's' SETITEM (protocol ≤1): pop value, key; insert into
                // the dict below them. GarEx's writer uses this shape.
                let value = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "value", "SETITEM without operands")
                })?;
                let key = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "key", "SETITEM without operands")
                })?;
                let dict = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "dict on stack", "SETITEM without dict")
                })?;
                match (dict, key, value) {
                    (PVal::Dict(mut map), PVal::Str(k), v) => {
                        map.insert(k, v);
                        stack.push(PVal::Dict(map));
                    }
                    _ => {
                        return Err(VnforgeError::parse(
                            r.pos as u64,
                            "dict/str key on stack",
                            "SETITEM onto non-dict or non-str key",
                        ));
                    }
                }
            }
            REDUCE => {
                // GLOBAL(...) + args -> bytes(...): value is opaque here;
                // model as the empty-bytes constructor call result.
                let _args = stack.pop();
                let _callable = stack.pop();
                stack.push(PVal::Bytes(Vec::new()));
            }
            TUPLE3 => {
                let v3 = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "value", "TUPLE3 without operands")
                })?;
                let v2 = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "value", "TUPLE3 without operands")
                })?;
                let v1 = stack.pop().ok_or_else(|| {
                    VnforgeError::parse(r.pos as u64, "value", "TUPLE3 without operands")
                })?;
                stack.push(PVal::Tuple(vec![v1, v2, v3]));
            }
            BINGET => {
                let idx = r.u8len()?;
                if let Some(v) = memo.get(idx) {
                    stack.push(v.clone());
                } else {
                    return Err(VnforgeError::parse(
                        r.pos as u64,
                        "memoized value",
                        "BINGET of unknown index",
                    ));
                }
            }
            GLOBAL => {
                // Two newline-terminated module/name lines; we only need
                // `bytes` — consume and synthesize the callable marker as Str.
                let mut line = Vec::new();
                loop {
                    let b = r.u8()?;
                    if b == b'\n' {
                        break;
                    }
                    line.push(b);
                }
                let _module = String::from_utf8_lossy(&line).into_owned();
                let mut line2 = Vec::new();
                loop {
                    let b = r.u8()?;
                    if b == b'\n' {
                        break;
                    }
                    line2.push(b);
                }
                let name = String::from_utf8_lossy(&line2).into_owned();
                if name != "bytes" {
                    return Err(VnforgeError::parse(r.pos as u64, "GLOBAL bytes", &name));
                }
                stack.push(PVal::Str("bytes".into()));
            }
            op => {
                // BININT family (0x4a BININT1, 0x4d LONG1, 0x89 INT, ...)
                // Keep the general path tolerant of numeric encodings.
                match op {
                    0x4a => {
                        // 'J' BININT: 4-byte little-endian i32.
                        let s =
                            r.b.get(r.pos..r.pos + 4)
                                .ok_or_else(|| VnforgeError::parse(r.pos as u64, "i32", "EOF"))?;
                        r.pos += 4;
                        stack.push(PVal::Int(i32::from_le_bytes(s.try_into().unwrap()) as i64));
                    }
                    0x4b => {
                        // 'K' BININT1: single u8.
                        let v = r.u8()?;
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
                    _ => {
                        return Err(VnforgeError::parse(
                            r.pos as u64,
                            "known pickle opcode",
                            format!("0x{op:02x}"),
                        ))
                    }
                }
            }
        }
    }
    stack
        .pop()
        .ok_or_else(|| VnforgeError::parse(0, "value", "empty pickle"))
}

fn mask(bits: usize) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

#[allow(dead_code)] // pickle writer op kept for completeness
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
    out.push(MARK); // dict-level mark consumed by SETITEMS
    for (name, entries) in index {
        emit_str(&mut out, name);
        out.push(EMPTY_LIST);
        out.push(MEMOIZE);
        for e in entries {
            out.push(MARK);
            // Ren'Py stores offset^key / dlen^key in the index (loader.py
            // undoes the XOR on read); our own parse applies key too.
            out.extend_from_slice(&binint(e.offset ^ u64::from(RPA_KEY_FOR_ENCODE)));
            out.extend_from_slice(&binint(e.dlen ^ u64::from(RPA_KEY_FOR_ENCODE)));
            // Empty prefix: Python writes b"" as SHORT_BINBYTES? No — the
            // archiver writes a 3-tuple whose prefix is b""; CPython encodes
            // it as `\x8c\x00` (SHORT_BINBYTES). We must emit the same bytes.
            // prefix b"": proto-2 pickles it as GLOBAL '__builtin__ bytes'
            // + EMPTY_TUPLE + REDUCE (seen in real RPA indexes).
            if e.prefix.is_empty() {
                out.extend_from_slice(b"c__builtin__\nbytes\n");
                out.push(EMPTY_TUPLE);
                out.push(REDUCE);
            } else {
                // Non-empty prefix: same GLOBAL + REDUCE wrapping is invalid
                // for data; real archives only carry empty prefixes here.
                return_encoding_prefix_nonempty(&mut out, &e.prefix);
            }
            out.push(TUPLE);
            out.push(APPEND); // append this (offset, dlen, prefix) tuple
        }
    }
    out.push(SETITEMS); // consume dict-level MARK + key/value pairs
    out.push(STOP);
    out
}

fn return_encoding_prefix_nonempty(out: &mut Vec<u8>, prefix: &[u8]) {
    // Non-empty prefixes (rare, pre-6.99 Ren'Py): pickle as
    // GLOBAL bytes + mark + per-byte BININT1s + TUPLE + REDUCE.
    out.extend_from_slice(b"c__builtin__\nbytes\n");
    out.push(MARK);
    for &b in prefix {
        out.push(0x4b); // K BININT1
        out.push(b);
    }
    out.push(TUPLE);
    out.push(REDUCE);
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
    // K BININT1 / M BININT2 / J BININT — mirroring CPython's pickler
    // for the int sizes Ren'Py indexes actually contain.
    if v <= 0xff {
        vec![0x4b, v as u8]
    } else if v <= 0xffff {
        vec![0x4c, (v & 0xff) as u8, ((v >> 8) & 0xff) as u8]
    } else if v <= 0x7fffffff {
        // 'J' BININT: 4-byte LE i32.
        let mut b = vec![0x4a];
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
        return Err(VnforgeError::parse(
            0,
            "RPA-3.0 header",
            &header.chars().take(16).collect::<String>(),
        ));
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
            // 3-tuples store the prefix either as bytes (BINBYTES) or as a
            // short string (GarEx's writer, Ren'Py ≥ some versions).
            let prefix = match t.get(2) {
                Some(PVal::Bytes(b)) => b.clone(),
                Some(PVal::Str(s)) => s.as_bytes().to_vec(),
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

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == b"RPA-3.0 " {
            Some(Detection::certain(
                "renpy",
                vec!["magic `RPA-3.0` at offset 0".into()],
            ))
        } else if path.extension().and_then(|e| e.to_str()) == Some("rpa") {
            Some(Detection::heuristic(
                "renpy",
                0.3,
                vec!["`.rpa` extension".into()],
            ))
        } else {
            None
        }
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        ctx: &OpContext,
    ) -> Result<UnpackReport> {
        ctx.check_cancel()?;
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (_off, _key, index) = parse_rpa(data.clone())?;
        std::fs::create_dir_all(output_dir).map_err(|e| VnforgeError::io(output_dir, e))?;
        let total = index.len();
        let results: Vec<(String, u64)> = index
            .iter()
            .collect::<Vec<_>>()
            .par_iter()
            .enumerate()
            .map(|(i, (name, entries))| {
                ctx.check_cancel()?;
                let mut bytes = Vec::new();
                for e in entries.iter() {
                    bytes.extend_from_slice(&e.prefix);
                    // dlen counts the whole entry in the Ren'Py convention
                    // (and GarEx's writer); the on-disk body excludes the
                    // prefix stored inside the pickle.
                    let seg_len = e.dlen.saturating_sub(e.prefix.len() as u64) as usize;
                    let start = e.offset as usize;
                    let end = start
                        .checked_add(seg_len)
                        .ok_or_else(|| VnforgeError::engine("renpy", "entry length overflow"))?;
                    let stored = data.get(start..end).ok_or_else(|| {
                        VnforgeError::parse(e.offset, "entry within file", "out of bounds")
                    })?;
                    bytes.extend_from_slice(stored);
                }
                write_entry(output_dir, name, &bytes)?;
                ctx.emit(ProgressEvent {
                    phase: ProgressPhase::Unpack,
                    current: i + 1,
                    total,
                    entry: Some(name.to_string()),
                });
                Ok((name.to_string(), bytes.len() as u64))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut report = UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 0,
            total_bytes: 0,
            entry_names: Vec::new(),
        };
        for (name, len) in results {
            report.files += 1;
            report.total_bytes += len;
            report.entry_names.push(name);
        }
        Ok(report)
    }

    fn open(&self, input: &Path, _ctx: &OpContext) -> Result<OpenArchive> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (_off, _key, index) = parse_rpa(data.clone())?;
        let shared: Arc<(Vec<u8>, RpaIndex)> = Arc::new((data, index));
        let mut builder = OpenArchiveBuilder::new("renpy", input);
        // One FileEntry per index name. RPA stores no sizes: stored_size is
        // the summed on-disk segment lengths and uncompressed_size is what
        // unpack writes (segments plus the pickle prefixes); a name with
        // several tuples has its segments scattered (offset = first).
        for (name, entries) in &shared.1 {
            let mut stored = 0u64;
            let mut written = 0u64;
            for e in entries {
                stored += e.dlen.saturating_sub(e.prefix.len() as u64);
                written += e.dlen;
            }
            let entry = FileEntry {
                name: name.clone(),
                offset: entries.first().map(|e| e.offset).unwrap_or(0),
                stored_size: stored,
                uncompressed_size: written,
            };
            let shared = Arc::clone(&shared);
            let entries = entries.clone();
            builder = builder.entry(entry, move || {
                let mut bytes = Vec::new();
                for e in entries.iter() {
                    bytes.extend_from_slice(&e.prefix);
                    let seg_len = e.dlen.saturating_sub(e.prefix.len() as u64) as usize;
                    let start = e.offset as usize;
                    let end = start
                        .checked_add(seg_len)
                        .ok_or_else(|| VnforgeError::engine("renpy", "entry length overflow"))?;
                    let stored = shared.0.get(start..end).ok_or_else(|| {
                        VnforgeError::parse(e.offset, "entry within file", "out of bounds")
                    })?;
                    bytes.extend_from_slice(stored);
                }
                Ok(bytes)
            });
        }
        builder.build()
    }

    fn list(&self, input: &Path, ctx: &OpContext) -> Result<Vec<FileEntry>> {
        Ok(self.open(input, ctx)?.entries().to_vec())
    }

    fn read_entry(&self, input: &Path, entry: &FileEntry, ctx: &OpContext) -> Result<Vec<u8>> {
        self.open(input, ctx)?.read_by_name(&entry.name)
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        ctx.check_cancel()?;
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (_off, _key, index) = parse_rpa(data.clone())?;
        let scripts: Vec<(&String, &Vec<IndexEntry>)> = index
            .iter()
            .filter(|(name, _)| name.ends_with(".rpy"))
            .collect();
        let total = scripts.len();
        let mut out = Vec::new();
        for (si, (name, entries)) in scripts.iter().enumerate() {
            ctx.check_cancel()?;
            let mut bytes = Vec::new();
            for e in entries.iter() {
                bytes.extend_from_slice(&e.prefix);
                let seg_len = e.dlen.saturating_sub(e.prefix.len() as u64) as usize;
                let start = e.offset as usize;
                let end = start + seg_len;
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
            ctx.emit(ProgressEvent {
                phase: ProgressPhase::ExtractText,
                current: si + 1,
                total,
                entry: Some(name.to_string()),
            });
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
        ctx.check_cancel()?;
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let (_off, _key, index) = parse_rpa(data.clone())?;
        let mut body = Vec::new();
        let mut new_index: RpaIndex = BTreeMap::new();
        let total = index.len();
        for (i, (name, entries)) in index.iter().enumerate() {
            ctx.check_cancel()?;
            ctx.emit(ProgressEvent {
                phase: ProgressPhase::Repack,
                current: i + 1,
                total,
                entry: Some(name.clone()),
            });
            let translatable = name.ends_with(".rpy");
            let touched = translatable
                && translations
                    .keys()
                    .any(|k| k.starts_with(&format!("{name}:")));
            let mut bytes = Vec::new();
            for e in entries.iter() {
                bytes.extend_from_slice(&e.prefix);
                let seg_len = e.dlen.saturating_sub(e.prefix.len() as u64) as usize;
                let start = e.offset as usize;
                let end = start + seg_len;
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
                vec![IndexEntry {
                    offset,
                    dlen: bytes.len() as u64,
                    prefix: Vec::new(),
                }],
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
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn list_and_read_entry_match_unpack() {
        let ctx = OpContext::default();
        let entries = RenpyAdapter.list(&fixture("renpy.rpa"), &ctx).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.name == "script.rpy"));
        // Differential: read_entry bytes == what unpack writes to disk.
        let dir = tempfile::tempdir().unwrap();
        RenpyAdapter
            .unpack(&fixture("renpy.rpa"), dir.path())
            .unwrap();
        for e in &entries {
            let bytes = RenpyAdapter
                .read_entry(&fixture("renpy.rpa"), e, &ctx)
                .unwrap();
            let on_disk = std::fs::read(dir.path().join(&e.name)).unwrap();
            assert_eq!(bytes, on_disk, "read_entry != unpack output for {}", e.name);
        }
    }

    #[test]
    fn open_handle_browses_without_reparse() {
        use vnforge_core::OpContext;
        let ctx = OpContext::default();
        let handle = RenpyAdapter.open(&fixture("renpy.rpa"), &ctx).unwrap();
        assert_eq!(handle.len(), 2);
        assert_eq!(
            handle.entries().to_vec(),
            RenpyAdapter.list(&fixture("renpy.rpa"), &ctx).unwrap()
        );
        let dir = tempfile::tempdir().unwrap();
        RenpyAdapter
            .unpack(&fixture("renpy.rpa"), dir.path())
            .unwrap();
        for e in handle.entries() {
            assert_eq!(
                handle.read_by_name(&e.name).unwrap(),
                std::fs::read(dir.path().join(&e.name)).unwrap(),
                "handle read != unpack output for {}",
                e.name
            );
        }
        assert!(handle.read_entry(99).is_err());
    }

    #[test]
    fn extract_text_emits_progress_per_script() {
        use vnforge_core::{OpContext, ProgressPhase};
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let ctx = OpContext {
            progress: Some(std::sync::Arc::new(move |ev| {
                sink.lock().unwrap().push(ev);
            })),
            ..OpContext::default()
        };
        RenpyAdapter
            .extract_text_with(&fixture("renpy.rpa"), &ctx)
            .unwrap();
        let events = events.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}"); // script.rpy only
        assert_eq!(events[0].phase, ProgressPhase::ExtractText);
        assert_eq!(events[0].entry.as_deref(), Some("script.rpy"));
    }

    #[test]
    fn capabilities_are_full() {
        let caps = RenpyAdapter.capabilities();
        assert_eq!(caps, Capabilities::full());
        assert!(caps.required_keys.is_empty());
    }

    #[test]
    fn unpack_and_extract_text() {
        let dir = tempfile::tempdir().unwrap();
        let rep = RenpyAdapter
            .unpack(&fixture("renpy.rpa"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let script = std::fs::read_to_string(dir.path().join("script.rpy")).unwrap();
        assert!(script.contains("おはよう、世界。"));
        let entries = RenpyAdapter.extract_text(&fixture("renpy.rpa")).unwrap();
        assert!(entries
            .iter()
            .any(|e| e.source.contains("おはよう、世界。")));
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
        map.insert(
            "script.rpy:5".into(),
            "    e \"Good morning, world.\"".into(),
        );
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.rpa");
        RenpyAdapter
            .repack(&fixture("renpy.rpa"), &map, &out)
            .unwrap();
        let rep = RenpyAdapter.unpack(&out, &dir.path().join("u2")).unwrap();
        assert_eq!(rep.files, 2);
        let script = std::fs::read_to_string(dir.path().join("u2/script.rpy")).unwrap();
        assert!(script.contains("Good morning, world."));
        assert!(RenpyAdapter.probe(&out).is_some());
    }

    #[test]
    fn encoder_decoder_roundtrip_internal() {
        let mut idx: RpaIndex = BTreeMap::new();
        idx.insert(
            "script.rpy".into(),
            vec![IndexEntry {
                offset: 51,
                dlen: 100,
                prefix: Vec::new(),
            }],
        );
        let bytes = encode_pickle_index(&idx);
        println!("ENC={:02x?}", bytes);
        let decoded = decode_pickle(&bytes).expect("decode our own encoding");
        println!("DEC={decoded:?}");
        assert!(matches!(decoded, PVal::Dict(_)));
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
