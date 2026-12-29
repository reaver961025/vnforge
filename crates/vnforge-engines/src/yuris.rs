//! YU-RIS (Yatohime / YPF) adapter — unpack, plain-text extraction, repack.
//!
//! Format facts taken from akaibu's `scheme/ypf.rs`
//! (https://github.com/Forlos/akaibu) and its embedded
//! `resources/ypf/decrypt_name_tables.json`: header `YPF\0` + version +
//! entry count + entry table size + padding; entry names are bitwise-NOT
//! Shift-JIS (version 500 additionally XOR 0x36); the stored `name_size`
//! byte S satisfies `table[!S] == real_length` where `table` is the
//! per-version decrypt table (we ship v481's table as data).
//!
//! Entry record: `unk0 u32 · name_size u8 · name · unk1 u8 · flags u8 ·
//! file_size u32 · stored_size u32 · offset u64 · unk2 u32` (akaibu field
//! names; the three unk values are copied verbatim on repack). Repack
//! rebuilds the entry table with recomputed absolute offsets; unmodified
//! entries keep their stored blob + flags verbatim and only translated
//! plain-text entries are re-stored uncompressed (flags 0).
//!
//! YBN script text extraction is NOT implemented — documented as a
//! limitation; the spec explicitly forbids inventing formats without a
//! fixture/reference, and YBN script semantics (string pools, opcodes) are
//! not public. Plain `.txt`/`.s` entries go through the generic line
//! heuristic (same policy as the majiro/livemaker adapters).

use std::path::Path;
use std::sync::Arc;

use rayon::prelude::*;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, FileEntry, OpContext, OpenArchive,
    OpenArchiveBuilder, ProgressEvent, ProgressPhase, Result, Support, TextEncoding, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

/// Decrypt-name table for archive_version 481 (from akaibu's
/// `ypf/decrypt_name_tables.json`; 256-byte position maps, not creative
/// content). `real_len = TABLE_481[!stored]`.
mod table {
    include!("ypf_table_481.rs");
}
pub(crate) use table::TABLE_481;

/// The stored name-length byte: `TABLE_481[!S] == real_len` (the exact
/// inverse of the parse-time lookup; None for lengths the v481 table
/// cannot encode, which then fail with a typed engine error).
fn name_length_byte(real_len: usize) -> Option<u8> {
    (0u8..=255).find(|&s| TABLE_481[(!s) as usize] as usize == real_len)
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
}

impl<'a> Cursor<'a> {
    fn u32(&mut self) -> Result<u32> {
        let s = self
            .b
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| VnforgeError::parse(self.pos as u64, "u32", "EOF"))?;
        self.pos += 4;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u8> {
        let v = *self
            .b
            .get(self.pos)
            .ok_or_else(|| VnforgeError::parse(self.pos as u64, "u8", "EOF"))?;
        self.pos += 1;
        Ok(v)
    }
    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let s = self
            .b
            .get(self.pos..self.pos + n)
            .ok_or_else(|| VnforgeError::parse(self.pos as u64, "bytes", "EOF"))?;
        self.pos += n;
        Ok(s)
    }
}

#[derive(Debug, Clone)]
struct YpfEntry {
    name: String,
    compressed: bool,
    file_size: u32,
    stored_size: u32,
    offset: u64,
    /// Verbatim unknown fields (akaibu `unk0`, `unk1`, `unk2`).
    unk0: u32,
    unk1: u8,
    unk2: u32,
}

fn inflate(data: &[u8]) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let mut out = Vec::new();
    flate2::read::ZlibDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| VnforgeError::engine("yu-ris", format!("zlib: {e}")))?;
    Ok(out)
}

fn parse_ypf(data: Vec<u8>) -> Result<(u32, usize, Vec<YpfEntry>)> {
    if data.len() < 32 || &data[..4] != b"YPF\x00" {
        return Err(VnforgeError::parse(0, "YPF\\0 magic", "other bytes"));
    }
    let version = u32::from_le_bytes(data[4..8].try_into().unwrap());
    if version != 481 {
        // Only v481's name table is embedded; others are planned.
        return Err(VnforgeError::engine(
            "yu-ris",
            format!("unsupported YPF version {version} (only 481 implemented)"),
        ));
    }
    let entry_count = u32::from_le_bytes(data[8..12].try_into().unwrap()) as usize;
    let entry_table_size = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    if 32 + entry_table_size > data.len() {
        return Err(VnforgeError::parse(
            12,
            "entry table within file",
            "out of bounds",
        ));
    }
    let mut c = Cursor::new(&data[32..32 + entry_table_size]);
    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let unk0 = c.u32()?;
        let stored_size_byte = c.u8()?;
        let real_len = TABLE_481[(!stored_size_byte) as usize] as usize;
        let enc_name = c.bytes(real_len)?.to_vec();
        let unk1 = c.u8()?;
        let flags = c.u8()?;
        let file_size = c.u32()?;
        let stored = c.u32()?;
        let offset = u64::from_le_bytes(c.bytes(8)?.try_into().unwrap());
        let unk2 = c.u32()?;
        let name = decode_name(&enc_name, version);
        entries.push(YpfEntry {
            name,
            compressed: flags == 1,
            file_size,
            stored_size: stored,
            offset,
            unk0,
            unk1,
            unk2,
        });
    }
    Ok((version, entry_table_size, entries))
}

fn decode_name(enc: &[u8], version: u32) -> String {
    let mut raw: Vec<u8> = enc.iter().map(|b| !b).collect();
    if version == 500 {
        for b in raw.iter_mut() {
            *b ^= 0x36;
        }
    }
    if let Some(z) = raw.iter().position(|&b| b == 0) {
        raw.truncate(z);
    }
    let (cow, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
    cow.replace('\\', "/")
}

/// Encodes an entry name back to its stored form (bitwise-NOT Shift-JIS).
fn encode_name(name: &str) -> Vec<u8> {
    let backslashed = name.replace('/', "\\");
    let nb = encoding_rs::SHIFT_JIS.encode(&backslashed).0;
    nb.iter().map(|b| !b).collect()
}

fn is_plain_text(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.ends_with(".txt") || lower.ends_with(".s")
}

fn text_entries(data: &[u8], entries: &[YpfEntry], ctx: &OpContext) -> Result<Vec<TextEntry>> {
    let scanned: Vec<&YpfEntry> = entries.iter().filter(|e| is_plain_text(&e.name)).collect();
    let total = scanned.len();
    let mut out = Vec::new();
    for (si, e) in scanned.iter().enumerate() {
        ctx.check_cancel()?;
        let stored = stored_bytes(data, e)?;
        let bytes = if e.compressed {
            inflate(stored)?
        } else {
            stored.to_vec()
        };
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
        ctx.emit(ProgressEvent {
            phase: ProgressPhase::ExtractText,
            current: si + 1,
            total,
            entry: Some(e.name.clone()),
        });
    }
    Ok(out)
}

fn stored_bytes<'a>(data: &'a [u8], e: &YpfEntry) -> Result<&'a [u8]> {
    let start = e.offset as usize;
    let end = start
        .checked_add(e.stored_size as usize)
        .ok_or_else(|| VnforgeError::engine("yu-ris", "entry size overflow"))?;
    data.get(start..end)
        .ok_or_else(|| VnforgeError::parse(e.offset, "entry within file", "out of bounds"))
}

pub struct YurisAdapter;

impl EngineAdapter for YurisAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "yu-ris"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Partial(
                "plain .txt/.s entries only; .ybn string pools are undocumented \
(not guessed)",
            ),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == b"YPF\x00" {
            Some(Detection::certain(
                "yu-ris",
                vec!["magic `YPF\\0` at offset 0".into()],
            ))
        } else if path.extension().and_then(|e| e.to_str()) == Some("ypf") {
            Some(Detection::heuristic(
                "yu-ris",
                0.3,
                vec!["`.ypf` extension".into()],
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
        let (_v, _t, entries) = parse_ypf(data.clone())?;
        std::fs::create_dir_all(output_dir).map_err(|e| VnforgeError::io(output_dir, e))?;
        let total = entries.len();
        let results: Vec<(String, u64)> = entries
            .par_iter()
            .enumerate()
            .map(|(i, e)| {
                ctx.check_cancel()?;
                let stored = stored_bytes(&data, e)?;
                let bytes = if e.compressed { inflate(stored)? } else { stored.to_vec() };
                if bytes.len() != e.file_size as usize {
                    tracing::warn!(entry = %e.name, "size mismatch: index {} != decompressed {}", e.file_size, bytes.len());
                }
                write_entry(output_dir, &e.name, &bytes)?;
                ctx.emit(ProgressEvent {
                    phase: ProgressPhase::Unpack,
                    current: i + 1,
                    total,
                    entry: Some(e.name.clone()),
                });
                Ok((e.name.clone(), bytes.len() as u64))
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
        let (_v, _t, entries) = parse_ypf(data.clone())?;
        let shared: Arc<(Vec<u8>, Vec<YpfEntry>)> = Arc::new((data, entries));
        let mut builder = OpenArchiveBuilder::new("yu-ris", input);
        for e in &shared.1 {
            let entry = FileEntry {
                name: e.name.clone(),
                offset: e.offset,
                stored_size: e.stored_size as u64,
                uncompressed_size: e.file_size as u64,
            };
            let shared = Arc::clone(&shared);
            let e = e.clone();
            builder = builder.entry(entry, move || {
                let stored = stored_bytes(&shared.0, &e)?;
                if e.compressed {
                    inflate(stored)
                } else {
                    Ok(stored.to_vec())
                }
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
        let (_v, _t, entries) = parse_ypf(data.clone())?;
        // YBN script string pools are not publicly documented; per the
        // "do not invent formats" rule only plain-text entries are scanned.
        text_entries(&data, &entries, ctx)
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
        let (version, _table_size, entries) = parse_ypf(data.clone())?;
        // Per entry: stored payload + compressed flag + logical size.
        // Unmodified entries keep their stored blob verbatim (unk fields
        // copied); translated plain-text entries are re-stored uncompressed.
        let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        let mut flags: Vec<bool> = Vec::with_capacity(entries.len());
        let mut file_sizes: Vec<u32> = Vec::with_capacity(entries.len());
        let total = entries.len();
        for (i, e) in entries.iter().enumerate() {
            ctx.check_cancel()?;
            ctx.emit(ProgressEvent {
                phase: ProgressPhase::Repack,
                current: i + 1,
                total,
                entry: Some(e.name.clone()),
            });
            let mut blob = stored_bytes(&data, e)?.to_vec();
            let mut compressed = e.compressed;
            let mut file_size = e.file_size;
            if is_plain_text(&e.name) {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let stored = stored_bytes(&data, e)?;
                    let plain = if e.compressed {
                        inflate(stored)?
                    } else {
                        stored.to_vec()
                    };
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
                        compressed = false;
                        file_size = blob.len() as u32;
                    }
                }
            }
            blobs.push(blob);
            flags.push(compressed);
            file_sizes.push(file_size);
        }
        // Records are `4 + 1 + name + 1 + 1 + 4 + 4 + 8 + 4` bytes (27 +
        // name length); the
        // first payload starts right after header (32) + entry table.
        let names: Vec<Vec<u8>> = entries.iter().map(|e| encode_name(&e.name)).collect();
        let s_bytes: Vec<Option<u8>> = names.iter().map(|n| name_length_byte(n.len())).collect();
        for (i, s) in s_bytes.iter().enumerate() {
            if s.is_none() {
                return Err(VnforgeError::engine(
                    "yu-ris",
                    format!(
                        "name {} not encodable with the v481 length table",
                        entries[i].name
                    ),
                ));
            }
        }
        let table_size: usize = names.iter().map(|n| 27 + n.len()).sum();
        let mut cur = 32u64 + table_size as u64;
        let mut records: Vec<Vec<u8>> = Vec::with_capacity(entries.len());
        for (i, e) in entries.iter().enumerate() {
            let off = cur;
            cur = cur
                .checked_add(blobs[i].len() as u64)
                .ok_or_else(|| VnforgeError::engine("yu-ris", "archive size overflow"))?;
            let mut rec = Vec::with_capacity(27 + names[i].len());
            rec.extend_from_slice(&e.unk0.to_le_bytes());
            rec.push(s_bytes[i].unwrap());
            rec.extend_from_slice(&names[i]);
            rec.push(e.unk1);
            rec.push(u8::from(flags[i]));
            rec.extend_from_slice(&file_sizes[i].to_le_bytes());
            rec.extend_from_slice(&(blobs[i].len() as u32).to_le_bytes());
            rec.extend_from_slice(&off.to_le_bytes());
            rec.extend_from_slice(&e.unk2.to_le_bytes());
            records.push(rec);
        }
        let mut out = Vec::with_capacity(cur as usize);
        out.extend_from_slice(b"YPF\x00");
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        out.extend_from_slice(&(table_size as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 12]);
        debug_assert_eq!(out.len(), 32);
        for rec in &records {
            out.extend_from_slice(rec);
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

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn list_and_read_entry_match_unpack() {
        let ctx = OpContext::default();
        let entries = YurisAdapter.list(&fixture("yuris.ypf"), &ctx).unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["scenario/first.ybn", "data/title.png", "readme.txt"]
        );
        // Differential: read_entry bytes == what unpack writes to disk.
        let dir = tempfile::tempdir().unwrap();
        YurisAdapter
            .unpack(&fixture("yuris.ypf"), dir.path())
            .unwrap();
        for e in &entries {
            let bytes = YurisAdapter
                .read_entry(&fixture("yuris.ypf"), e, &ctx)
                .unwrap();
            let on_disk = std::fs::read(dir.path().join(&e.name)).unwrap();
            assert_eq!(bytes, on_disk, "read_entry != unpack output for {}", e.name);
        }
    }

    #[test]
    fn open_handle_browses_without_reparse() {
        let ctx = OpContext::default();
        let handle = YurisAdapter.open(&fixture("yuris.ypf"), &ctx).unwrap();
        assert_eq!(handle.len(), 3);
        assert_eq!(
            handle.entries().to_vec(),
            YurisAdapter.list(&fixture("yuris.ypf"), &ctx).unwrap()
        );
        let dir = tempfile::tempdir().unwrap();
        YurisAdapter
            .unpack(&fixture("yuris.ypf"), dir.path())
            .unwrap();
        for i in 0..handle.len() {
            let bytes = handle.read_entry(i).unwrap();
            let on_disk = std::fs::read(dir.path().join(&handle.entry(i).unwrap().name)).unwrap();
            assert_eq!(bytes, on_disk, "handle read {i} != unpack output");
        }
        assert!(handle.read_by_name("nope.txt").is_err());
    }

    #[test]
    fn capabilities_report_text_limitation() {
        let caps = YurisAdapter.capabilities();
        assert_eq!(caps.unpack, Support::Full);
        assert_eq!(caps.repack, Support::Full);
        assert_eq!(
            caps.extract_text,
            Support::Partial(
                "plain .txt/.s entries only; .ybn string pools are undocumented (not guessed)"
            )
        );
        assert!(caps.required_keys.is_empty());
    }

    #[test]
    fn unpack_ypf_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let rep = YurisAdapter
            .unpack(&fixture("yuris.ypf"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let raw = std::fs::read(dir.path().join("scenario/first.ybn")).unwrap();
        let (ybn, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(ybn.contains("こんにちは、世界。"));
        let txt = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert!(txt.starts_with(&TextEncoding::ShiftJis.encode("「ゆーりす」の説明。")));
    }

    #[test]
    fn plain_text_extraction_covers_txt_entries() {
        let entries = YurisAdapter.extract_text(&fixture("yuris.ypf")).unwrap();
        assert!(
            entries.iter().any(|e| e.source.contains("ゆーりす")),
            "got {:?}",
            entries.iter().map(|e| e.source.clone()).collect::<Vec<_>>()
        );
        assert!(entries.iter().any(|e| e.source.contains("二行目")));
        // YBN opcodes stay out (undocumented — no guessed entries)
        assert!(entries.iter().all(|e| e.id.starts_with("readme.txt")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.ypf");
        YurisAdapter
            .repack(&fixture("yuris.ypf"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("yuris.ypf")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_repack_rebuilds_and_reparses() {
        // Translate the .txt line; the compressed .ybn and the raw .png keep
        // their stored blobs verbatim and the archive must re-parse with the
        // translation applied.
        let entries = YurisAdapter.extract_text(&fixture("yuris.ypf")).unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.source.contains("ゆーりす") {
                map.insert(e.id.clone(), "「YU-RIS」 translated.".into());
            }
        }
        assert!(!map.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.ypf");
        YurisAdapter
            .repack(&fixture("yuris.ypf"), &map, &out)
            .unwrap();
        let reparsed = YurisAdapter.extract_text(&out).unwrap();
        assert!(reparsed.iter().any(|e| e.source.contains("YU-RIS")));
        assert!(reparsed.iter().any(|e| e.source.contains("二行目")));
        // the .ybn payload survives byte-identically
        let old = std::fs::read(fixture("yuris.ypf")).unwrap();
        let new = std::fs::read(&out).unwrap();
        let old_ybn = {
            let (_, _, es) = parse_ypf(old.clone()).unwrap();
            let e = es.iter().find(|e| e.name == "scenario/first.ybn").unwrap();
            stored_bytes(&old, e).unwrap().to_vec()
        };
        assert!(
            new.windows(old_ybn.len()).any(|w| w == old_ybn),
            "compressed .ybn blob not preserved verbatim"
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("yuris.ypf")).unwrap();
        let mut bad = data.clone();
        bad[0] = b'X';
        assert!(matches!(
            parse_ypf(bad).unwrap_err(),
            VnforgeError::Parse { .. }
        ));
    }
}
