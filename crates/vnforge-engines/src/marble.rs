//! Marble engine `.mbl` archive adapter.
//!
//! Port of GARbro `ArcFormats/Marble/ArcMBL.cs` (morkt, MIT) cross-checked
//! with HOKORISAMA/MARBLE-ENGINE-TOOL-KIT `UnpackMbl.cs`/`PackMbl.cs`
//! (per-game keys in its `Keys.cs`).
//!
//! ```text
//! v3 : count i32 · filename_len u32 (0 < len <= 0xFF) · index at 8
//! v1 : count i32 · index at 4, fixed filename_len 0x10
//! v2 : count i32 · index at 4, fixed filename_len 0x38
//! mg_gra.mbl : filename_len u32 · count i32 · index at 8 (zlib BMP entries)
//! index entry : name[filename_len] (cp932 C-string, optional extension
//!               after the first NUL -> Path.ChangeExtension merge) ·
//!               offset u32 · size u32
//! ```
//! Script entries (archive stem ends with `_data`, or name ends with `.s`)
//! are encrypted: XOR with the cp932 bytes of the per-game passphrase —
//! supplied here via `VNFORGE_MARBLE_KEY` — or, without a key, GARbro's
//! fallback of per-byte two's-complement negation. A missing key only warns:
//! the negation fallback matches GARbro, and `VNFORGE_MARBLE_KEY` restores
//! the keyed decode.
//!
//! The `.s` script bytecode itself has no public documentation (neither
//! GARbro nor the toolkit parses it), so text is a documented limitation.
//! Repack rebuilds the archive in the variant it was parsed as; unmodified
//! payloads are stored verbatim, scripts re-encrypted symmetrically.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEntry, TranslationMap, UnpackReport, VnforgeError,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Variant {
    V3(u32),
    V1,
    V2,
    MgGra(u32),
}

#[derive(Debug, Clone)]
struct MblEntry {
    /// Merged display name (stem + extension).
    name: String,
    /// Raw name region bytes (verbatim for repack).
    raw_name: Vec<u8>,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct MblArc {
    variant: Variant,
    entries: Vec<MblEntry>,
}

/// cp932 C-string of at most `len` bytes.
fn read_cstr(data: &[u8], off: usize, len: usize) -> Result<(Vec<u8>, String)> {
    let region = data
        .get(off..off + len)
        .ok_or_else(|| bad(off as u64, "name region", "truncated"))?;
    let nul = region.iter().position(|&b| b == 0).unwrap_or(region.len());
    let name_bytes = &region[..nul];
    let text = vnforge_core::TextEncoding::ShiftJis.decode(name_bytes);
    Ok((region.to_vec(), text))
}

/// GARbro: name + optional extension stored after the first NUL, merged with
/// Path.ChangeExtension semantics (extension REPLACES any existing one).
fn merge_name(region: &[u8], name: &str) -> String {
    let nul = region.iter().position(|&b| b == 0).unwrap_or(region.len());
    if region.len() > nul + 1 {
        let ext_bytes = &region[nul + 1..];
        let ext_nul = ext_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(ext_bytes.len());
        let ext = vnforge_core::TextEncoding::ShiftJis.decode(&ext_bytes[..ext_nul]);
        if !ext.is_empty() {
            let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
            return format!("{stem}.{ext}");
        }
    }
    name.to_string()
}

fn parse_index(
    data: &[u8],
    count: usize,
    filename_len: u32,
    index_offset: usize,
    mg_gra: bool,
) -> Option<Vec<MblEntry>> {
    let index_size = (8u64 + filename_len as u64) * count as u64;
    let flen = filename_len as usize;
    let mut entries = Vec::new();
    let mut pos = index_offset;
    for _ in 0..count {
        let (raw, base) = read_cstr(data, pos, flen).ok()?;
        if base.is_empty() {
            break;
        }
        let name = if mg_gra {
            format!(
                "{}.bmp",
                base.rsplit_once('.').map_or(base.as_str(), |(s, _)| s)
            )
        } else {
            merge_name(&raw, &base)
        };
        let offset = le32(data, pos + flen).ok()? as u64;
        let size = le32(data, pos + flen + 4).ok()? as u64;
        if offset < index_size {
            return None;
        }
        let end = offset.checked_add(size)?;
        if end > data.len() as u64 {
            return None;
        }
        entries.push(MblEntry {
            name,
            raw_name: raw,
            offset,
            size,
        });
        pos += flen + 8;
    }
    if entries.is_empty() || (entries.len() == 1 && count > 1) {
        return None;
    }
    Some(entries)
}

fn parse_mbl(path: &Path, data: &[u8]) -> Result<MblArc> {
    if data.len() < 8 {
        return Err(bad(0, "MBL header", "short file"));
    }
    let count = le32(data, 0)? as usize;
    if count == 0 || count > 0x00FF_FFFF {
        return Err(bad(0, "sane entry count", &count.to_string()));
    }
    let is_mg_gra = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("mg_gra"))
        .unwrap_or(false);

    if is_mg_gra {
        let filename_len = le32(data, 0)?;
        let cnt = le32(data, 4)? as usize;
        if !(8..=0x40).contains(&filename_len) || cnt == 0 || cnt > 0x00FF_FFFF {
            return Err(bad(0, "mg_gra header (len 8..0x40, sane count)", "invalid"));
        }
        let entries = parse_index(data, cnt, filename_len, 8, true)
            .ok_or_else(|| bad(8, "mg_gra index", "invalid entries"))?;
        return Ok(MblArc {
            variant: Variant::MgGra(filename_len),
            entries,
        });
    }

    // Try v3 (variable length), then v1 (0x10), then v2 (0x38) — GARbro order.
    let filename_len = le32(data, 4)?;
    if filename_len > 0 && filename_len <= 0xFF {
        if let Some(entries) = parse_index(data, count, filename_len, 8, false) {
            return Ok(MblArc {
                variant: Variant::V3(filename_len),
                entries,
            });
        }
    }
    for (len, variant) in [(0x10u32, Variant::V1), (0x38, Variant::V2)] {
        if let Some(entries) = parse_index(data, count, len, 4, false) {
            return Ok(MblArc { variant, entries });
        }
    }
    Err(bad(
        4,
        "a valid MBL index variant (v3/v1/v2)",
        "no variant parsed",
    ))
}

fn key_from_option(value: Option<&str>) -> Option<Vec<u8>> {
    value
        .filter(|s| !s.is_empty())
        .map(|s| vnforge_core::TextEncoding::ShiftJis.encode(s))
}

/// XOR with the key, or GARbro's keyless per-byte negation fallback.
fn crypt(data: &[u8], key: Option<&[u8]>) -> Vec<u8> {
    match key {
        Some(k) if !k.is_empty() => data
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ k[i % k.len()])
            .collect(),
        _ => data.iter().map(|&b| b.wrapping_neg()).collect(),
    }
}

fn is_script(archive_is_data: bool, name: &str) -> bool {
    archive_is_data || name.to_lowercase().ends_with(".s")
}

/// Decode an entry's stored bytes for extraction.
fn decode_entry(
    data: &[u8],
    arc: &MblArc,
    path: &Path,
    e: &MblEntry,
    key: Option<&str>,
) -> Result<Vec<u8>> {
    let stored = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    let archive_is_data = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase().ends_with("_data"))
        .unwrap_or(false);
    if matches!(arc.variant, Variant::MgGra(_)) {
        // mg_gra: zlib-compressed BMP when the first byte is 0x78.
        if stored.first() == Some(&0x78) {
            let mut out = Vec::new();
            use std::io::Read;
            flate2::read::ZlibDecoder::new(stored)
                .read_to_end(&mut out)
                .map_err(|err| bad(e.offset, "zlib entry", &err.to_string()))?;
            return Ok(out);
        }
        return Ok(stored.to_vec());
    }
    if is_script(archive_is_data, &e.name) {
        let key = key_from_option(key);
        if key.is_none() {
            tracing::warn!(
                "marble: script `{}` decoded with the keyless negation fallback; set VNFORGE_MARBLE_KEY for keyed games",
                e.name
            );
        }
        return Ok(crypt(stored, key.as_deref()));
    }
    Ok(stored.to_vec())
}

/// Re-encode a decoded entry back to its stored form (scripts re-encrypt,
/// mg_gra payloads that were compressed get re-deflated).
fn encode_entry(
    blob: &[u8],
    arc: &MblArc,
    path: &Path,
    e: &MblEntry,
    stored_first: u8,
    key: Option<&str>,
) -> Result<Vec<u8>> {
    let archive_is_data = path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(|s| s.to_lowercase().ends_with("_data"))
        .unwrap_or(false);
    if matches!(arc.variant, Variant::MgGra(_)) {
        if stored_first == 0x78 {
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            use std::io::Write;
            z.write_all(blob)
                .map_err(|err| VnforgeError::engine("marble", err.to_string()))?;
            return z
                .finish()
                .map_err(|err| VnforgeError::engine("marble", err.to_string()));
        }
        return Ok(blob.to_vec());
    }
    if is_script(archive_is_data, &e.name) {
        return Ok(crypt(blob, key_from_option(key).as_deref()));
    }
    Ok(blob.to_vec())
}

pub struct MarbleAdapter;

impl EngineAdapter for MarbleAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "marble"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Unsupported,
            required_keys: vec![KeySpec {
                name: "VNFORGE_MARBLE_KEY",
                description: "per-game XOR key (a Shift-JIS string), needed only \
for encrypted variants; keyless entries fall back to GARbro's per-byte \
negation",
                format: KeyFormat::Text,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let ext = path.extension().and_then(|e| e.to_str())?.to_lowercase();
        if ext != "mbl" && ext != "dns" {
            return None;
        }
        // Structural check on the first entries (GARbro probes by trying the
        // three variants; there is no magic).
        let data = vnforge_core::probe_prefix(path, 4096);
        if data.len() < 12 {
            return None;
        }
        let count = u32::from_le_bytes(data[0..4].try_into().unwrap()) as usize;
        if count == 0 || count > 0x00FF_FFFF {
            return None;
        }
        let len_at_4 = u32::from_le_bytes(data[4..8].try_into().unwrap());
        let ok = (len_at_4 > 0
            && len_at_4 <= 0xFF
            && parse_index(&data, count.min(64), len_at_4, 8, false).is_some())
            || parse_index(&data, count.min(64), 0x10, 4, false).is_some()
            || parse_index(&data, count.min(64), 0x38, 4, false).is_some();
        if ok {
            // Full index-variant validation (three layouts, bounds, names)
            // is stronger than a generic structural walk; ties with other
            // 0.45 heuristics surface as the registry's ambiguity error.
            return Some(Detection::heuristic(
                "marble",
                0.45,
                vec![format!(
                    "`.`{ext}` archive with a valid Marble index variant"
                )],
            ));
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
        let arc = parse_mbl(input, &data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = decode_entry(&data, &arc, input, e, ctx.options.get("VNFORGE_MARBLE_KEY"))?;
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

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // The .s script bytecode is not publicly documented (GARbro and the
        // toolkit decrypt but never parse it) — documented limitation.
        Err(VnforgeError::Unsupported {
            engine: "marble",
            op: "extract_text",
        })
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
        let arc = parse_mbl(input, &data)?;
        // No text ids are ever produced, so this only exercises the rebuild
        // path (same discipline as the edoire adapter).
        let (filename_len, index_at) = match arc.variant {
            Variant::V3(len) => (len, 8usize),
            Variant::V1 => (0x10, 4),
            Variant::V2 => (0x38, 4),
            Variant::MgGra(len) => (len, 8),
        };
        let mut blobs = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let stored_first = data
                .get(e.offset as usize)
                .copied()
                .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
            let decoded =
                decode_entry(&data, &arc, input, e, ctx.options.get("VNFORGE_MARBLE_KEY"))?;
            blobs.push(encode_entry(
                &decoded,
                &arc,
                input,
                e,
                stored_first,
                ctx.options.get("VNFORGE_MARBLE_KEY"),
            )?);
        }
        let index_size = (8u64 + filename_len as u64) * arc.entries.len() as u64;
        let mut out = Vec::with_capacity(data.len());
        // Header: v3 stores count + filename_len, mg_gra filename_len + count,
        // v1/v2 only the count.
        if matches!(arc.variant, Variant::V3(_)) {
            out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
            out.extend_from_slice(&filename_len.to_le_bytes());
        } else if matches!(arc.variant, Variant::MgGra(_)) {
            out.extend_from_slice(&filename_len.to_le_bytes());
            out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        } else {
            out.extend_from_slice(&(arc.entries.len() as u32).to_le_bytes());
        }
        // Index first, then the data region (offsets are absolute).
        let data_base = index_at as u64 + index_size;
        let mut running = 0u64;
        let mut offsets = Vec::with_capacity(arc.entries.len());
        for blob in &blobs {
            offsets.push(data_base + running);
            running += blob.len() as u64;
        }
        for ((e, blob), off) in arc.entries.iter().zip(blobs.iter()).zip(offsets.iter()) {
            out.extend_from_slice(&e.raw_name);
            out.extend_from_slice(&(*off as u32).to_le_bytes());
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        }
        for blob in &blobs {
            out.extend_from_slice(blob);
        }
        debug_assert_eq!(
            out.len(),
            index_at + index_size as usize + blobs.iter().map(|b| b.len()).sum::<usize>()
        );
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

    /// Tests touching VNFORGE_MARBLE_KEY run in parallel by default; keep
    /// them from racing on the environment.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn parse_and_unpack_v1_negate_fallback() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // No VNFORGE_MARBLE_KEY -> GARbro's negation fallback decodes .s.
        std::env::remove_var("VNFORGE_MARBLE_KEY");
        let dir = tempfile::tempdir().unwrap();
        let rep = MarbleAdapter
            .unpack(&fixture("marble.mbl"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let script = std::fs::read(dir.path().join("s01.s")).unwrap();
        let sjis = vnforge_core::TextEncoding::ShiftJis.encode("キーなしスクリプトのテスト。");
        assert_eq!(script, sjis.repeat(5));
    }

    #[test]
    fn parse_and_unpack_v3_with_key() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_MARBLE_KEY", "marble_test_key");
        let dir = tempfile::tempdir().unwrap();
        let rep = MarbleAdapter
            .unpack(&fixture("marble_data.mbl"), dir.path())
            .unwrap();
        std::env::remove_var("VNFORGE_MARBLE_KEY");
        assert_eq!(rep.files, 5);
        // ext-split name merge: ev01 + bmp
        let bmp = std::fs::read(dir.path().join("ev01.bmp")).unwrap();
        assert_eq!(bmp, b"BM\x36\x00\x00\x00fake-bitmap-payload");
        // script XOR-decoded with the env key
        let script = std::fs::read(dir.path().join("init.s")).unwrap();
        let sjis = vnforge_core::TextEncoding::ShiftJis.encode("；マーブル初期化スクリプト；\r\n");
        assert_eq!(script, sjis.repeat(4));
        let plain = std::fs::read(dir.path().join("readme")).unwrap();
        assert_eq!(plain, b"plain resource - free content");
    }

    #[test]
    fn corrupt_index_errors_typed() {
        let data = std::fs::read(fixture("marble.mbl")).unwrap();
        // Entry offset pointing inside the index -> no variant parses.
        let mut bad_data = data.clone();
        bad_data[4 + 0x10..4 + 0x10 + 4].copy_from_slice(&1u32.to_le_bytes());
        let err = parse_mbl(Path::new("marble.mbl"), &bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
        // nonsense header
        let mut short = data.clone();
        short.truncate(4);
        assert!(matches!(
            parse_mbl(Path::new("marble.mbl"), &short),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        // A valid Marble index is claimed at 0.45; if another structural
        // heuristic ties (the magic-less-format hazard), the registry must
        // error loudly with marble among the candidates — never silently
        // misroute. Forcing resolves it either way.
        match reg.detect(&fixture("marble_data.mbl")) {
            Ok(det) => assert_eq!(det.engine, "marble"),
            Err(vnforge_core::VnforgeError::AmbiguousDetection { candidates }) => {
                assert!(candidates.contains("marble"), "{candidates}");
            }
            Err(other) => panic!("unexpected error: {other}"),
        }
        let adapter = reg
            .resolve(&fixture("marble_data.mbl"), Some("marble"))
            .unwrap();
        assert_eq!(adapter.id(), "marble");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["marble.mbl", "marble_data.mbl"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.mbl");
            MarbleAdapter
                .repack(&fixture(name), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(name)).unwrap(),
                std::fs::read(out).unwrap()
            );
        }
    }

    #[test]
    fn rebuild_reparses_and_scripts_reencrypt() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_MARBLE_KEY", "marble_test_key");
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("re.mbl");
        MarbleAdapter
            .repack(&fixture("marble_data.mbl"), &map, &out)
            .unwrap();
        std::env::remove_var("VNFORGE_MARBLE_KEY");
        // Re-parse: same names, payloads re-encrypted to identical bytes.
        let rebuilt = std::fs::read(&out).unwrap();
        let arc2 = parse_mbl(Path::new("marble_data.mbl"), &rebuilt).unwrap();
        assert_eq!(arc2.entries.len(), 5);
        assert_eq!(arc2.entries[0].name, "ev01.bmp");
        let original = std::fs::read(fixture("marble_data.mbl")).unwrap();
        let arc1 = parse_mbl(Path::new("marble_data.mbl"), &original).unwrap();
        std::env::set_var("VNFORGE_MARBLE_KEY", "marble_test_key");
        for (e1, e2) in arc1.entries.iter().zip(arc2.entries.iter()) {
            assert_eq!(e1.name, e2.name);
            let b1 =
                decode_entry(&original, &arc1, Path::new("marble_data.mbl"), e1, None).unwrap();
            let b2 = decode_entry(&rebuilt, &arc2, Path::new("marble_data.mbl"), e2, None).unwrap();
            assert_eq!(b1, b2, "entry {}", e1.name);
        }
        std::env::remove_var("VNFORGE_MARBLE_KEY");
    }
}
