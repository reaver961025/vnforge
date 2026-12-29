//! Kirikiri (KiriKiri2 / KirikiriZ) XP3 adapter.
//!
//! Format reference: kirikiri2 engine source `core/base/XP3Archive.cpp`
//! (https://github.com/krkrz/krkr2); Rust reference implementation:
//! storycraft/xp3-tool, which is a CLI over the `xp3` crate
//! (https://github.com/storycraft/xp3-rs) — its symmetric
//! read/write via `binrw`-style structs and its writer layout
//! (info, time, adlr, segm sub-chunks per File chunk; patched-back index
//! offset) are what this adapter follows.
//!
//! Compression is zlib only (segment flag 1) or raw (0) — verified against
//! krkr2, GARbro and arc_unpacker; there is no "rle" mode. Per-game entry
//! encryption (the `0x80000000` protect bit in the `info` chunk) is
//! handled through the GARbro `ICrypt` port in `kirikiri_crypto.rs`:
//! the scheme is the `VNFORGE_KIRIKIRI_CRYPT` option (read from
//! `OpContext`; the CLI snapshots it from the environment); a missing
//! scheme surfaces as a typed `MissingKey` error. GARbro's per-title
//! auto-detection
//! (`KnownSchemes` game database) is not reproduced — users name the
//! scheme explicitly instead.

use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;

use rayon::prelude::*;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, FileEntry, KeyFormat, KeySpec, OpContext,
    OpenArchive, OpenArchiveBuilder, ProgressEvent, ProgressPhase, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

use crate::kirikiri_crypto::{decrypt_entry, EntryKey};

/// 11 bytes, per krkr2 `XP3Mark1` + `XP3Mark2`.
const XP3_MAGIC: [u8; 11] = [
    0x58, 0x50, 0x33, 0x0D, 0x0A, 0x20, 0x0A, 0x1A, 0x8B, 0x67, 0x01,
];
/// `File` chunk id (LE u32 of "File").
const CHUNK_FILE: u32 = 0x656C6946;
/// `info` / `time` / `adlr` / `segm` sub-chunk ids.
const CHUNK_INFO: u32 = 0x6F666E69;
const CHUNK_TIME: u32 = 0x656D6974;
const CHUNK_ADLR: u32 = 0x726C6461;
const CHUNK_SEGM: u32 = 0x6D676573;
/// Current-version marker (u64 at 0x0b).
const XP3_CURRENT: u64 = 0x17;

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn u8(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| bad(self.pos as u64, "u8", "EOF"))?;
        self.pos += 1;
        Ok(b)
    }
    fn u16(&mut self) -> Result<u16> {
        let p = self.pos;
        let s = self
            .buf
            .get(p..p + 2)
            .ok_or_else(|| bad(p as u64, "u16", "EOF"))?;
        self.pos += 2;
        Ok(u16::from_le_bytes(s.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        let p = self.pos;
        let s = self
            .buf
            .get(p..p + 4)
            .ok_or_else(|| bad(p as u64, "u32", "EOF"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        let p = self.pos;
        let s = self
            .buf
            .get(p..p + 8)
            .ok_or_else(|| bad(p as u64, "u64", "EOF"))?;
        self.pos += 8;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let p = self.pos;
        let s = self
            .buf
            .get(p..p + n)
            .ok_or_else(|| bad(p as u64, "bytes", "EOF"))?;
        self.pos += n;
        Ok(s)
    }
    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }
}

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

#[derive(Debug, Clone)]
struct Segment {
    compressed: bool,
    offset: u64,
    uncompressed: u64,
    stored: u64,
}

#[derive(Debug, Clone)]
struct Xp3File {
    name: String,
    protect: u32,
    uncompressed_size: u64,
    archive_size: u64,
    checksum: u32,
    timestamp: Option<u64>,
    segments: Vec<Segment>,
}

#[derive(Debug, Clone)]
enum VersionBlock {
    /// magic + u64 index offset (XP3 v1).
    Old { index_offset: u64 },
    /// magic + 0x17 + minor u32 + 0x80 + extra u64(0) + index offset u64.
    Current { minor: u32, index_offset: u64 },
}

#[derive(Debug)]
struct Xp3Archive {
    version: VersionBlock,
    index_compressed: bool,
    files: Vec<Xp3File>,
    data: Vec<u8>,
}

fn adler32_slice(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a = (a + x as u32) % 65521;
            b = (b + a) % 65521;
        }
    }
    b << 16 | a
}

fn inflate(data: &[u8], engine: &'static str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| VnforgeError::engine(engine, format!("zlib: {e}")))?;
    Ok(out)
}

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    use std::io::Write as _;
    enc.write_all(data).expect("Vec writer cannot fail");
    enc.finish().expect("Vec writer cannot fail")
}

fn match_version_get(v: &VersionBlock) -> u64 {
    match v {
        VersionBlock::Old { index_offset } => *index_offset,
        VersionBlock::Current { index_offset, .. } => *index_offset,
    }
}

fn parse_xp3(data: Vec<u8>) -> Result<Xp3Archive> {
    const E: &str = "kirikiri";
    if data.len() < 11 || data[..11] != XP3_MAGIC[..] {
        return Err(bad(0, "XP3 magic", "other bytes"));
    }
    let v0 = u64::from_le_bytes(data[0x0b..0x13].try_into().unwrap());
    let version = if v0 == XP3_CURRENT {
        let minor = u32::from_le_bytes(data[0x13..0x17].try_into().unwrap());
        let flag = data[0x17];
        if flag != 0x80 {
            return Err(bad(0x17, "0x80 version flag", &format!("{flag:#x}")));
        }
        let extra = u64::from_le_bytes(data[0x18..0x20].try_into().unwrap());
        if extra != 0 {
            // Additional header chunk exists: index offset lives at `extra`.
            let off = extra as usize;
            let flag2 = *data
                .get(off)
                .ok_or_else(|| bad(off as u64, "0x80", "EOF"))?;
            if flag2 != 0x80 {
                return Err(bad(off as u64, "0x80 header flag", &format!("{flag2:#x}")));
            }
            let idx = u64::from_le_bytes(data[off + 9..off + 17].try_into().unwrap());
            VersionBlock::Current {
                minor,
                index_offset: idx,
            }
        } else {
            let idx = u64::from_le_bytes(data[0x20..0x28].try_into().unwrap());
            VersionBlock::Current {
                minor,
                index_offset: idx,
            }
        }
    } else {
        VersionBlock::Old { index_offset: v0 }
    };
    let index_offset = match_version_get(&version) as usize;
    if index_offset >= data.len() {
        return Err(bad(
            index_offset as u64,
            "index offset within file",
            "out of bounds",
        ));
    }

    // Index block(s): flag byte; zlib (1) or raw (0); 0x80 = continuation.
    let mut cur = Cursor::new(&data[index_offset..]);
    let mut raw_index = Vec::new();
    let mut compressed = false;
    loop {
        let flag = cur.u8()?;
        let chunk_compressed = flag & 0x07 == 1;
        let block = if chunk_compressed {
            let _csize = cur.u64()?;
            let rsize = cur.u64()? as usize;
            let comp = cur.bytes(cur.buf.len() - cur.pos)?.to_vec();
            if comp.len() > 1 << 26 || rsize > 1 << 30 {
                return Err(bad(index_offset as u64, "sane index size", "absurd"));
            }
            inflate(&comp, E)?
        } else {
            let rsize = cur.u64()? as usize;
            cur.bytes(rsize)?.to_vec()
        };
        compressed = compressed || chunk_compressed;
        raw_index.extend_from_slice(&block);
        if flag & 0x80 == 0 {
            break;
        }
    }

    let mut files = Vec::new();
    let mut ic = Cursor::new(&raw_index);
    while !ic.done() {
        let id = ic.u32()?;
        let size = ic.u64()? as usize;
        let chunk = ic.bytes(size)?;
        if id != CHUNK_FILE {
            continue; // unknown top-level chunk: skip (xp3-rs does the same)
        }
        files.push(parse_file_chunk(chunk)?);
    }
    Ok(Xp3Archive {
        version,
        index_compressed: compressed,
        files,
        data,
    })
}

fn parse_file_chunk(chunk: &[u8]) -> Result<Xp3File> {
    let mut f = Xp3File {
        name: String::new(),
        protect: 0,
        uncompressed_size: 0,
        archive_size: 0,
        checksum: 0,
        timestamp: None,
        segments: Vec::new(),
    };
    let mut c = Cursor::new(chunk);
    while !c.done() {
        let id = c.u32()?;
        let size = c.u64()? as usize;
        let body = c.bytes(size)?;
        let mut b = Cursor::new(body);
        match id {
            CHUNK_INFO => {
                f.protect = b.u32()?;
                f.uncompressed_size = b.u64()?;
                f.archive_size = b.u64()?;
                let nchars = b.u16()? as usize; // krkr2: tjs_uint16 name length (XP3Archive.cpp)
                                                // String::from_utf16le_lossy is stable since 1.98 (MSRV here
                                                // is 1.75): decode LE pairs via from_utf16_lossy instead.
                let raw = b.bytes(nchars * 2)?;
                let units: Vec<u16> = raw
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect();
                let name = String::from_utf16_lossy(&units);
                f.name = name;
            }
            CHUNK_TIME => f.timestamp = Some(b.u64()?),
            CHUNK_ADLR => f.checksum = b.u32()?,
            CHUNK_SEGM => {
                while !b.done() {
                    let flags = b.u32()?;
                    let offset = b.u64()?;
                    let uncompressed = b.u64()?;
                    let stored = b.u64()?;
                    f.segments.push(Segment {
                        compressed: flags & 0x07 == 1,
                        offset,
                        uncompressed,
                        stored,
                    });
                }
            }
            _ => {} // unknown sub-chunk: skipped on read, lost on rewrite (documented)
        }
    }
    if f.segments.is_empty() {
        return Err(VnforgeError::engine(
            "kirikiri",
            format!("`{}` has no segm chunk", f.name),
        ));
    }
    Ok(f)
}

/// Bytes for one entry: segments decompressed in order, then the per-game
/// scheme (GARbro ICrypt semantics) applied for protected entries.
/// `crypt` is the raw `VNFORGE_KIRIKIRI_CRYPT` option value (already
/// resolved from the OpContext — the crypto helpers stay pure).
fn file_bytes(arch: &Xp3Archive, file: &Xp3File, crypt: Option<&str>) -> Result<Vec<u8>> {
    // Multi-segment files: concatenate decompressed segments in order
    // (krkr2 uses this for shared Vorbis codebooks).
    let mut out = Vec::with_capacity(file.uncompressed_size as usize);
    for seg in &file.segments {
        let start = seg.offset as usize;
        let end = start
            .checked_add(seg.stored as usize)
            .ok_or_else(|| VnforgeError::engine("kirikiri", "segment size overflow"))?;
        let stored = arch
            .data
            .get(start..end)
            .ok_or_else(|| bad(seg.offset, "segment within file bounds", "out of bounds"))?;
        if seg.compressed {
            out.extend_from_slice(&inflate(stored, "kirikiri")?);
        } else {
            out.extend_from_slice(stored);
        }
    }
    // Protected entries: apply the per-game scheme (decrypt the
    // decompressed stream).
    if file.protect & 0x8000_0000 != 0 {
        let scheme = match crate::kirikiri_crypto::scheme_from_option(crypt) {
            Some(s) if crate::kirikiri_crypto::scheme_is_supported(&s) => s,
            Some(s) => {
                return Err(VnforgeError::engine(
                    "kirikiri",
                    format!(
                        "unknown XP3 crypt scheme `{s}` (set \
                         VNFORGE_KIRIKIRI_CRYPT to a supported name, see README)"
                    ),
                ));
            }
            None => return Err(crate::kirikiri_crypto::missing_scheme_error()),
        };
        let key = EntryKey {
            hash: file.checksum,
            name: file.name.clone(),
        };
        decrypt_entry(&scheme, &key, 0, &mut out)?;
        // CzCrypt entry filter: some Cx-family games wrap the decrypted
        // stream in a cZ container (AES-CBC + zlib). GARbro applies this
        // after the byte cipher; non-cZ streams pass through untouched.
        if let Some(decoded) = crate::kirikiri_cz::cz_filter(&out, file.uncompressed_size) {
            out = decoded;
        }
    }
    Ok(out)
}

fn build_index(files: &[Xp3File]) -> Vec<u8> {
    let mut index = Vec::new();
    for f in files {
        let name16: Vec<u16> = f.name.encode_utf16().collect();
        let mut info = Vec::with_capacity(22 + name16.len() * 2);
        info.extend_from_slice(&f.protect.to_le_bytes());
        info.extend_from_slice(&f.uncompressed_size.to_le_bytes());
        info.extend_from_slice(&f.archive_size.to_le_bytes());
        info.extend_from_slice(&(name16.len() as u16).to_le_bytes());
        for u in &name16 {
            info.extend_from_slice(&u.to_le_bytes());
        }
        let mut segm = Vec::new();
        for s in &f.segments {
            segm.extend_from_slice(&((s.compressed as u32) & 1).to_le_bytes());
            segm.extend_from_slice(&s.offset.to_le_bytes());
            segm.extend_from_slice(&s.uncompressed.to_le_bytes());
            segm.extend_from_slice(&s.stored.to_le_bytes());
        }
        let sub = |id: u32, body: &[u8]| -> Vec<u8> {
            let mut v = id.to_le_bytes().to_vec();
            v.extend_from_slice(&(body.len() as u64).to_le_bytes());
            v.extend_from_slice(body);
            v
        };
        index.extend_from_slice(&sub(CHUNK_FILE, &{
            let mut v = sub(CHUNK_INFO, &info);
            if let Some(t) = f.timestamp {
                v.extend_from_slice(&sub(CHUNK_TIME, &t.to_le_bytes()));
            }
            v.extend_from_slice(&sub(CHUNK_ADLR, &f.checksum.to_le_bytes()));
            v.extend_from_slice(&sub(CHUNK_SEGM, &segm));
            v
        }));
    }
    index
}

/// Is this line user-visible dialogue text in a .ks script?
fn is_text_line(line: &str) -> bool {
    line.chars().any(|c| {
        ('\u{3040}'..='\u{309F}').contains(&c) // hiragana
            || ('\u{30A0}'..='\u{30FF}').contains(&c) // katakana
            || ('\u{4E00}'..='\u{9FFF}').contains(&c) // CJK unified
    })
}

/// Kirikiri scripts are Shift-JIS (the engine's own encoding); decode with
/// encoding_rs, never UTF-8 (the "Shift-JIS is a trap" rule from the spec).
fn ks_lines(bytes: &[u8]) -> Vec<String> {
    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(bytes);
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect()
}

fn patch_ks(bytes: &[u8], translations: &TranslationMap, id_prefix: &str) -> (Vec<u8>, usize) {
    let lines = ks_lines(bytes);
    let mut replaced = 0;
    let mut out = String::new();
    for (i, line) in lines.iter().enumerate() {
        let id = format!("{id_prefix}:{}", i + 1);
        if let Some(t) = translations.get(&id) {
            out.push_str(t);
            replaced += 1;
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    (TextEncoding::ShiftJis.encode(&out), replaced)
}

pub struct KirikiriAdapter;

impl EngineAdapter for KirikiriAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "kirikiri"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![KeySpec {
                name: "VNFORGE_KIRIKIRI_CRYPT",
                description: "per-title crypt scheme, needed only for entries with the \
protect flag 0x80000000 (plain scheme name, `name@Title` or `name:params`; \
see README \"Encrypted archives & external keys\")",
                format: KeyFormat::Text,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 11);
        if head.len() == 11 && head[..11] == XP3_MAGIC[..] {
            Some(Detection::certain(
                "kirikiri",
                vec!["magic `XP3\\r\\n \\n\\x1a\\x8b\\x67\\x01` at offset 0".into()],
            ))
        } else if path.extension().and_then(|e| e.to_str()) == Some("xp3") {
            Some(Detection::heuristic(
                "kirikiri",
                0.3,
                vec!["`.xp3` extension, magic mismatch".into()],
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
        let arch = parse_xp3(data)?;
        std::fs::create_dir_all(output_dir).map_err(|e| VnforgeError::io(output_dir, e))?;
        let crypt = ctx.options.get("VNFORGE_KIRIKIRI_CRYPT");
        let total = arch.files.len();
        // akaibu-style parallel extraction (rayon `par_iter` over entries).
        // Cancellation: the `Result` collection stops scheduling work after
        // the first `Err(Cancelled)` (best-effort — in-flight items may
        // still write out, see `VnforgeError::Cancelled`).
        let results: Vec<(String, u64)> = arch
            .files
            .par_iter()
            .enumerate()
            .map(|(i, f)| {
                ctx.check_cancel()?;
                let bytes = file_bytes(&arch, f, crypt)?;
                let sum = adler32_slice(&bytes);
                if sum != f.checksum {
                    // Corrupt/modified entry: warn, keep going (no panic).
                    tracing::warn!(entry = %f.name, "adler32 mismatch: index {:#x} != computed {sum:#x}", f.checksum);
                }
                write_entry(output_dir, &f.name, &bytes)?;
                ctx.emit(ProgressEvent {
                    phase: ProgressPhase::Unpack,
                    current: i + 1,
                    total,
                    entry: Some(f.name.clone()),
                });
                Ok((f.name.clone(), bytes.len() as u64))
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

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        ctx.check_cancel()?;
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arch = parse_xp3(data)?;
        let crypt = ctx.options.get("VNFORGE_KIRIKIRI_CRYPT");
        let scripts: Vec<&Xp3File> = arch
            .files
            .iter()
            .filter(|f| f.name.to_lowercase().ends_with(".ks"))
            .collect();
        let total = scripts.len();
        let mut entries = Vec::new();
        for (si, f) in scripts.iter().enumerate() {
            ctx.check_cancel()?;
            let bytes = file_bytes(&arch, f, crypt)?;
            for (i, line) in ks_lines(&bytes).iter().enumerate() {
                if is_text_line(line) {
                    entries.push(TextEntry {
                        id: format!("{}:{}", f.name, i + 1),
                        source: line.clone(),
                        context: Some(format!("kirikiri .ks line {} (tags inline)", i + 1)),
                        encoding: TextEncoding::ShiftJis,
                    });
                }
            }
            ctx.emit(ProgressEvent {
                phase: ProgressPhase::ExtractText,
                current: si + 1,
                total,
                entry: Some(f.name.clone()),
            });
        }
        Ok(entries)
    }

    fn open(&self, input: &Path, ctx: &OpContext) -> Result<OpenArchive> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arch = Arc::new(parse_xp3(data)?);
        let crypt = ctx.options.get("VNFORGE_KIRIKIRI_CRYPT").map(str::to_owned);
        let mut builder = OpenArchiveBuilder::new("kirikiri", input);
        for f in &arch.files {
            let entry = FileEntry {
                name: f.name.clone(),
                // First segment's offset; multi-segment files store the
                // rest at their own segment offsets (sums below).
                offset: f.segments.first().map(|s| s.offset).unwrap_or(0),
                stored_size: f.segments.iter().map(|s| s.stored).sum(),
                uncompressed_size: f.uncompressed_size,
            };
            let arch = Arc::clone(&arch);
            let f = f.clone();
            let crypt = crypt.clone();
            builder = builder.entry(entry, move || file_bytes(&arch, &f, crypt.as_deref()));
        }
        builder.build()
    }

    fn list(&self, input: &Path, ctx: &OpContext) -> Result<Vec<FileEntry>> {
        Ok(self.open(input, ctx)?.entries().to_vec())
    }

    fn read_entry(&self, input: &Path, entry: &FileEntry, ctx: &OpContext) -> Result<Vec<u8>> {
        self.open(input, ctx)?.read_by_name(&entry.name)
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        ctx: &OpContext,
    ) -> Result<()> {
        ctx.check_cancel()?;
        let raw_src = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            // Acceptance criterion: byte-identical round-trip with no
            // translations. Our rewritten index would re-zlib the index
            // stream (compressor differences), so we short-circuit to a
            // verbatim copy; the rebuild path below is exercised whenever
            // translations exist (tests cover it with a dummy entry).
            std::fs::write(output, &raw_src).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let mut arch = parse_xp3(raw_src.clone())?;
        let crypt = ctx.options.get("VNFORGE_KIRIKIRI_CRYPT");
        let mut body: Vec<u8> = Vec::new();
        let header_len = match arch.version {
            VersionBlock::Old { .. } => 0x0b,
            VersionBlock::Current { .. } => 0x28,
        };
        let total = arch.files.len();
        for idx in 0..arch.files.len() {
            ctx.check_cancel()?;
            ctx.emit(ProgressEvent {
                phase: ProgressPhase::Repack,
                current: idx + 1,
                total,
                entry: Some(arch.files[idx].name.clone()),
            });
            let f = &arch.files[idx];
            let name = f.name.clone();
            let translatable = name.to_lowercase().ends_with(".ks");
            let touched = translatable
                && translations
                    .keys()
                    .any(|k| k.starts_with(&format!("{name}:")));
            if touched {
                let raw = file_bytes(&arch, &arch.files[idx], crypt)?;
                let (new_bytes, replaced) = patch_ks(&raw, translations, &f.name);
                if replaced == 0 {
                    let f = &mut arch.files[idx];
                    for seg in f.segments.iter_mut() {
                        let start = seg.offset as usize;
                        let end = start + seg.stored as usize;
                        let stored = raw_src.get(start..end).ok_or_else(|| {
                            bad(seg.offset, "segment within file bounds", "out of bounds")
                        })?;
                        let new_offset = header_len as u64 + body.len() as u64;
                        body.extend_from_slice(stored);
                        seg.offset = new_offset;
                    }
                } else {
                    // Protected entry: re-encrypt the patched plaintext
                    // before deflating, so the rebuilt stream stays a valid
                    // protected XP3 for the same game (the checksum field
                    // keeps the plaintext's adler32, matching unpack).
                    let payload = if f.protect & 0x8000_0000 != 0 {
                        let scheme = crate::kirikiri_crypto::scheme_from_option(crypt)
                            .ok_or_else(crate::kirikiri_crypto::missing_scheme_error)?;
                        if !crate::kirikiri_crypto::scheme_is_supported(&scheme) {
                            return Err(VnforgeError::engine(
                                "kirikiri",
                                format!("unknown XP3 crypt scheme `{scheme}`"),
                            ));
                        }
                        let key = EntryKey {
                            hash: f.checksum,
                            name: f.name.clone(),
                        };
                        let mut enc = new_bytes.clone();
                        crate::kirikiri_crypto::encrypt_entry(&scheme, &key, 0, &mut enc)?;
                        enc
                    } else {
                        new_bytes.clone()
                    };
                    let stored = deflate(&payload);
                    let fm = &mut arch.files[idx];
                    fm.uncompressed_size = new_bytes.len() as u64;
                    fm.archive_size = stored.len() as u64;
                    fm.checksum = adler32_slice(&new_bytes);
                    fm.segments = vec![Segment {
                        compressed: true,
                        offset: header_len as u64 + body.len() as u64,
                        uncompressed: new_bytes.len() as u64,
                        stored: stored.len() as u64,
                    }];
                    body.extend_from_slice(&stored);
                    continue;
                }
            }
            // Untranslated entry: copy stored segment bytes verbatim
            // (preserves the original zlib streams and multi-segment layout).
            let f = &mut arch.files[idx];
            for seg in f.segments.iter_mut() {
                let start = seg.offset as usize;
                let end = start + seg.stored as usize;
                let stored = raw_src.get(start..end).ok_or_else(|| {
                    bad(seg.offset, "segment within file bounds", "out of bounds")
                })?;
                let new_offset = header_len as u64 + body.len() as u64;
                body.extend_from_slice(stored);
                seg.offset = new_offset;
            }
        }
        let index = build_index(&arch.files);
        let index_block = if arch.index_compressed {
            let comp = deflate(&index);
            let mut b = vec![1u8];
            b.extend_from_slice(&(comp.len() as u64).to_le_bytes());
            b.extend_from_slice(&(index.len() as u64).to_le_bytes());
            b.extend_from_slice(&comp);
            b
        } else {
            let mut b = vec![0u8];
            b.extend_from_slice(&(index.len() as u64).to_le_bytes());
            b.extend_from_slice(&index);
            b
        };
        let index_offset = header_len as u64 + body.len() as u64;
        let mut out = Vec::with_capacity(header_len + body.len() + index_block.len());
        out.extend_from_slice(&XP3_MAGIC);
        match arch.version {
            VersionBlock::Old { .. } => out.extend_from_slice(&index_offset.to_le_bytes()),
            VersionBlock::Current { minor, .. } => {
                out.extend_from_slice(&XP3_CURRENT.to_le_bytes());
                out.extend_from_slice(&minor.to_le_bytes());
                out.push(0x80);
                out.extend_from_slice(&0u64.to_le_bytes());
                out.extend_from_slice(&index_offset.to_le_bytes());
            }
        }
        out.extend_from_slice(&body);
        out.extend_from_slice(&index_block);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vnforge_core::{CancelToken, EngineOptions};

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = KirikiriAdapter
            .unpack(&fixture("kirikiri.xp3"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let raw = std::fs::read(dir.path().join("first.ks")).unwrap();
        // Shift-JIS on disk; decode in the test (files stay byte-faithful).
        let (ks, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(ks.contains("こんにちは"));
        assert!(std::fs::read(dir.path().join("data/bg.png")).unwrap().len() == 128);
    }

    #[test]
    fn old_version_header_supported() {
        let dir = tempfile::tempdir().unwrap();
        let rep = KirikiriAdapter
            .unpack(&fixture("kirikiri_old.xp3"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.xp3");
        KirikiriAdapter
            .repack(&fixture("kirikiri.xp3"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("kirikiri.xp3")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b, "empty-translation repack must be byte-identical");
    }

    #[test]
    fn rebuild_path_is_loadable_and_translated() {
        let mut map = TranslationMap::new();
        // first.ks line 2 in the fixture is こんにちは。[voice vo001]
        map.insert("first.ks:2".into(), "Hola mundo[voice vo001]".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.xp3");
        KirikiriAdapter
            .repack(&fixture("kirikiri.xp3"), &map, &out)
            .unwrap();
        // Reload through our own parser: same structure, translated text.
        let rep = KirikiriAdapter
            .unpack(&out, &dir.path().join("u2"))
            .unwrap();
        assert_eq!(rep.files, 3);
        let raw = std::fs::read(dir.path().join("u2/first.ks")).unwrap();
        let (ks, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(ks.contains("Hola mundo"));
        assert!(!ks.contains("こんにちは。[voice vo001]"));
        // And re-detection still works.
        assert!(KirikiriAdapter.probe(&out).is_some());
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = KirikiriAdapter
            .extract_text(&fixture("kirikiri.xp3"))
            .unwrap();
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains(&"first.ks:2"));
        assert!(ids.contains(&"first.ks:4"));
        assert!(entries.iter().all(|e| e.encoding == TextEncoding::ShiftJis));
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("bad.xp3");
        std::fs::write(&p, [0u8; 64]).unwrap();
        let err = KirikiriAdapter.unpack(&p, dir.path()).unwrap_err();
        assert!(
            err.to_string().contains("offset 0"),
            "error should name the offset: {err}"
        );
    }

    // ----- protected entries (GARbro ICrypt port) -----
    // env-var mutation is serialized into one test (cargo runs tests in
    // parallel inside a binary; set/remove would race).

    // ----- OpContext: cancellation, progress, list/read_entry -------------

    #[test]
    fn cancelled_token_aborts_unpack_and_repack() {
        let ctx = OpContext {
            cancel: CancelToken::new(),
            ..OpContext::default()
        };
        ctx.cancel.cancel();
        let dir = tempfile::tempdir().unwrap();
        let err = KirikiriAdapter
            .unpack_with(&fixture("kirikiri.xp3"), dir.path(), &ctx)
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Cancelled), "got {err:?}");
        let err = KirikiriAdapter
            .repack_with(
                &fixture("kirikiri.xp3"),
                &TranslationMap::new(),
                &dir.path().join("out.xp3"),
                &ctx,
            )
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Cancelled), "got {err:?}");
    }

    #[test]
    fn unpack_emits_one_progress_event_per_entry() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let ctx = OpContext {
            progress: Some(std::sync::Arc::new(move |ev: ProgressEvent| {
                sink.lock().unwrap().push(ev);
            })),
            ..OpContext::default()
        };
        let rep = KirikiriAdapter
            .unpack_with(
                &fixture("kirikiri.xp3"),
                tempfile::tempdir().unwrap().path(),
                &ctx,
            )
            .unwrap();
        assert_eq!(rep.files, 3);
        let events = events.lock().unwrap();
        assert_eq!(events.len(), rep.files, "one event per entry");
        assert!(events
            .iter()
            .all(|e| e.phase == ProgressPhase::Unpack && e.total == 3));
        // rayon may deliver out of order — compare as sorted sets.
        let mut names: Vec<String> = events.iter().filter_map(|e| e.entry.clone()).collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "data/bg.png".to_string(),
                "first.ks".to_string(),
                "readme.txt".to_string()
            ]
        );
        let mut currents: Vec<usize> = events.iter().map(|e| e.current).collect();
        currents.sort_unstable();
        assert_eq!(currents, vec![1, 2, 3]);
    }

    #[test]
    fn list_matches_index_and_read_entry_matches_unpack() {
        let ctx = OpContext::default();
        let entries = KirikiriAdapter
            .list(&fixture("kirikiri.xp3"), &ctx)
            .unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["first.ks", "data/bg.png", "readme.txt"]);
        // first.ks is zlib-compressed in the fixture; bg.png is stored raw.
        assert!(entries[0].uncompressed_size < entries[0].stored_size);
        assert_eq!(entries[1].stored_size, 128);
        assert_eq!(entries[1].uncompressed_size, entries[1].stored_size);
        // Differential: read_entry bytes == what unpack writes to disk.
        let dir = tempfile::tempdir().unwrap();
        KirikiriAdapter
            .unpack(&fixture("kirikiri.xp3"), dir.path())
            .unwrap();
        for e in &entries {
            let bytes = KirikiriAdapter
                .read_entry(&fixture("kirikiri.xp3"), e, &ctx)
                .unwrap();
            let on_disk = std::fs::read(dir.path().join(&e.name)).unwrap();
            assert_eq!(bytes, on_disk, "read_entry != unpack output for {}", e.name);
        }
        // Unknown entry name → typed error, not a panic.
        let ghost = FileEntry {
            name: "nope.ks".into(),
            offset: 0,
            stored_size: 0,
            uncompressed_size: 0,
        };
        assert!(KirikiriAdapter
            .read_entry(&fixture("kirikiri.xp3"), &ghost, &ctx)
            .is_err());
    }

    #[test]
    fn protected_entry_decrypts_with_explicit_options() {
        // The GUI path: keys via EngineOptions, no environment involved
        // (the parallel env-mutating test cannot break this one).
        let ctx = OpContext {
            options: EngineOptions::new().with("VNFORGE_KIRIKIRI_CRYPT", "hash"),
            ..OpContext::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let rep = KirikiriAdapter
            .unpack_with(&fixture("kirikiri_protected.xp3"), dir.path(), &ctx)
            .unwrap();
        assert_eq!(rep.files, 2);
        let raw = std::fs::read(dir.path().join("first.ks")).unwrap();
        let (ks, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(ks.contains("こんにちは"), "decrypted script text: {ks:?}");
    }

    #[test]
    fn open_handle_browses_without_reparse() {
        let ctx = OpContext::default();
        let handle = KirikiriAdapter
            .open(&fixture("kirikiri.xp3"), &ctx)
            .unwrap();
        assert_eq!(handle.engine(), "kirikiri");
        assert_eq!(handle.len(), 3);
        // handle entries == list() (the delegated one-shot path)
        assert_eq!(
            handle.entries().to_vec(),
            KirikiriAdapter
                .list(&fixture("kirikiri.xp3"), &ctx)
                .unwrap()
        );
        // handle reads == unpack output, by index and by name
        let dir = tempfile::tempdir().unwrap();
        KirikiriAdapter
            .unpack(&fixture("kirikiri.xp3"), dir.path())
            .unwrap();
        for i in 0..handle.len() {
            let bytes = handle.read_entry(i).unwrap();
            let on_disk = std::fs::read(dir.path().join(&handle.entry(i).unwrap().name)).unwrap();
            assert_eq!(bytes, on_disk, "handle read {i} != unpack output");
        }
        assert_eq!(handle.find("first.ks"), Some(0));
        assert_eq!(
            handle.read_by_name("first.ks").unwrap(),
            std::fs::read(dir.path().join("first.ks")).unwrap()
        );
        // typed errors, never panics
        assert!(handle.read_entry(99).is_err());
        assert!(handle.read_by_name("ghost.ks").is_err());
    }

    #[test]
    fn extract_text_emits_progress_and_honors_cancel() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = events.clone();
        let ctx = OpContext {
            progress: Some(std::sync::Arc::new(move |ev: ProgressEvent| {
                sink.lock().unwrap().push(ev);
            })),
            ..OpContext::default()
        };
        let entries = KirikiriAdapter
            .extract_text_with(&fixture("kirikiri.xp3"), &ctx)
            .unwrap();
        assert!(!entries.is_empty());
        let events = events.lock().unwrap();
        // fixture has exactly one .ks script
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].phase, ProgressPhase::ExtractText);
        assert_eq!(events[0].total, 1);
        assert_eq!(events[0].entry.as_deref(), Some("first.ks"));
        // cancelled token → typed Cancelled before any work
        let cancelled = OpContext {
            cancel: {
                let t = CancelToken::new();
                t.cancel();
                t
            },
            ..OpContext::default()
        };
        let err = KirikiriAdapter
            .extract_text_with(&fixture("kirikiri.xp3"), &cancelled)
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Cancelled), "got {err:?}");
    }

    #[test]
    fn capabilities_report_the_conditional_crypt_key() {
        let caps = KirikiriAdapter.capabilities();
        assert_eq!(caps.unpack, Support::Full);
        assert_eq!(caps.repack, Support::Full);
        assert_eq!(caps.extract_text, Support::Full);
        assert_eq!(caps.required_keys.len(), 1);
        let key = &caps.required_keys[0];
        assert_eq!(key.name, "VNFORGE_KIRIKIRI_CRYPT");
        assert_eq!(key.format, KeyFormat::Text);
        assert!(key.description.contains("protect"), "{}", key.description);
    }

    #[test]
    fn protected_env_flow_all_states() {
        // 1. missing scheme → typed MissingKey error naming the variable.
        std::env::remove_var("VNFORGE_KIRIKIRI_CRYPT");
        let err = KirikiriAdapter
            .unpack(
                &fixture("kirikiri_protected.xp3"),
                tempfile::tempdir().unwrap().path(),
            )
            .unwrap_err();
        match &err {
            VnforgeError::MissingKey {
                engine, variable, ..
            } => {
                assert_eq!(*engine, "kirikiri");
                assert_eq!(*variable, "VNFORGE_KIRIKIRI_CRYPT");
                assert!(
                    err.to_string().contains("VNFORGE_KIRIKIRI_CRYPT"),
                    "{}",
                    err
                );
            }
            other => panic!("expected MissingKey error, got {other:?}"),
        }
        // 2. unknown scheme name → typed Engine error.
        std::env::set_var("VNFORGE_KIRIKIRI_CRYPT", "not-a-scheme");
        let err = KirikiriAdapter
            .unpack(
                &fixture("kirikiri_protected.xp3"),
                tempfile::tempdir().unwrap().path(),
            )
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Engine { .. }), "got {err:?}");
        // 3. correct scheme → decrypts and unpacks.
        std::env::set_var("VNFORGE_KIRIKIRI_CRYPT", "hash");
        let dir = tempfile::tempdir().unwrap();
        let rep = KirikiriAdapter
            .unpack(&fixture("kirikiri_protected.xp3"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let raw = std::fs::read(dir.path().join("first.ks")).unwrap();
        let (ks, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(ks.contains("こんにちは"), "decrypted script text: {ks:?}");
        assert!(std::fs::read(dir.path().join("data/bg.png")).unwrap().len() == 128);
        // 4. extract_text with the scheme set.
        let entries = KirikiriAdapter
            .extract_text(&fixture("kirikiri_protected.xp3"))
            .unwrap();
        assert!(entries.iter().any(|e| e.id == "first.ks:2"));
        // 5. plain fixtures are unaffected by the env var.
        let dir2 = tempfile::tempdir().unwrap();
        let rep2 = KirikiriAdapter
            .unpack(&fixture("kirikiri.xp3"), dir2.path())
            .unwrap();
        assert_eq!(rep2.files, 3);
        std::env::remove_var("VNFORGE_KIRIKIRI_CRYPT");
    }
}
