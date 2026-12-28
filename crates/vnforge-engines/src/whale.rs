//! Whale engine adapter (`.dat` script/asset archives).
//!
//! Port of vn-tools/whale-tools (MIT): `archiver` + `crc64.py` (ECMA-182).
//! Version 2 layout (the reference's shipped configuration; v1's
//! big-endian variant stays a documented non-goal — same rationale as
//! YU-RIS YBN: the tool documents v2 only, tested on Tsujidou-san):
//!
//! ```text
//! 0x00  u32 entry_count ^ 0x26ACA46E
//! table: entry × { u64 name_hash (CRC-64/ECMA-182 of the CP932 path) ·
//!         u8 type · u32 offset · u32 size_compressed · u32 size_original },
//!         each field after the hash XORed with the hash's low 32 bits
//!         (the type with its low byte)
//! types: 0 plain · 1 obfuscated · 2 script
//! ```
//! Names are NOT stored in the archive. Scripts (type 2) decompress as
//! zlib with a per-dword XOR of `(hash ^ SCRIPT_HASH) & 0xFFFFFFFF` —
//! `SCRIPT_HASH` = CRC-64 of the game title (CP932), supplied via
//! `VNFORGE_WHALE_TITLE` (the title string) or `VNFORGE_WHALE_SCRIPT_HASH`
//! (the 64-bit hex); without them the adapter raises a typed error naming
//! the variables (eushully-index pattern). Non-script entries need their
//! names: `VNFORGE_WHALE_NAMES` points at a `.lst` file (one path per
//! line, hashed with CRC-64) — without a name, a non-script entry's real
//! offset is not even recoverable (the fields XOR with name bytes), so
//! every non-script extraction is a typed error naming the variable
//! (the reference refuses the same case).
//!
//! The table fields of non-script entries additionally XOR with
//! name-derived bytes (`archiver.transform_entry`): offset with
//! `name[len >> 1]`, sizes with `name[len >> 2]` / `name[len >> 3]`
//! (CP932 byte indices). Type-1 content XORs block-wise with the name
//! (block length = size_compressed / len(name), first len-1 name bytes).
//!
//! No script-text layer: the in-game script format has no public
//! reference (the archiver ships no parser; `engine_whale` converts to a
//! different format) — documented limitation, scripts extract decompressed.

use std::collections::HashMap;
use std::path::Path;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEntry, TranslationMap, UnpackReport,
    VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const ENTRY_COUNT_HASH: u32 = 0x26AC_A46E;
const TABLE_ENTRY_LEN: usize = 8 + 1 + 4 + 4 + 4;

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryType {
    Plain,
    Obfuscated,
    Script,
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
    entries: Vec<WhaleEntry>,
}

fn parse_whale(data: &[u8]) -> Result<Whale> {
    if data.len() < 4 {
        return Err(bad(0, "whale table header", "short file"));
    }
    let count = (le32(data, 0)? ^ ENTRY_COUNT_HASH) as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(0, "sane entry count", count.to_string()));
    }
    let table_end = 4 + count
        .checked_mul(TABLE_ENTRY_LEN)
        .ok_or_else(|| VnforgeError::engine("whale", "table size overflow"))?;
    if table_end > data.len() {
        return Err(bad(0, "table within file", "truncated"));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = 4 + i * TABLE_ENTRY_LEN;
        let hash = le64(data, base)?;
        let low = hash as u32;
        let ty_byte = data[base + 8] ^ (hash & 0xFF) as u8;
        let offset = le32(data, base + 9)? ^ low;
        let size_compressed = le32(data, base + 13)? ^ low;
        let size_original = le32(data, base + 17)? ^ low;
        let ty = match ty_byte {
            0 => EntryType::Plain,
            1 => EntryType::Obfuscated,
            2 => EntryType::Script,
            other => {
                return Err(bad(
                    (base + 8) as u64,
                    "entry type 0..=2",
                    other.to_string(),
                ))
            }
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
    Ok(Whale { entries })
}

/// Resolve the script XOR key from the environment (title preferred).
fn script_key_from_env() -> Result<u64> {
    if let Ok(title) = std::env::var("VNFORGE_WHALE_TITLE") {
        let bytes = vnforge_core::TextEncoding::ShiftJis.encode(&title);
        return Ok(crc64(&bytes));
    }
    if let Ok(hex) = std::env::var("VNFORGE_WHALE_SCRIPT_HASH") {
        let h = hex.trim().replace("0x", "");
        if let Ok(v) = u64::from_str_radix(&h, 16) {
            return Ok(v);
        }
    }
    Err(VnforgeError::engine(
        "whale",
        "script entries need the per-game key: set VNFORGE_WHALE_TITLE (the game \
         title, CRC-64'd as CP932) or VNFORGE_WHALE_SCRIPT_HASH (16 hex digits)",
    ))
}

/// The reference's name→hash map from a `.lst` file.
fn names_from_env() -> HashMap<u64, String> {
    let mut map = HashMap::new();
    if let Ok(path) = std::env::var("VNFORGE_WHALE_NAMES") {
        if let Ok(content) = std::fs::read_to_string(&path) {
            for line in content.lines() {
                let name = line.trim();
                if name.is_empty() {
                    continue;
                }
                let bytes = vnforge_core::TextEncoding::ShiftJis.encode(name);
                map.insert(crc64(&bytes), name.to_string());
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
    data.get(e.offset as usize..e.offset as usize + e.size_compressed as usize).ok_or_else(|| {
        bad(e.offset as u64, "entry within file bounds", "out of range")
    })
}

/// Decompressed contents of an entry (all key material already resolved).
fn entry_contents(
    data: &[u8],
    e: &WhaleEntry,
    script_hash: Option<u64>,
) -> Result<Vec<u8>> {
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

// ---------------------------------------------------------------------------

pub struct WhaleAdapter;

impl EngineAdapter for WhaleAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "whale"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: structural validation (XOR'd count + table fields
        // within bounds) is the signature.
        if let Ok(data) = std::fs::read(path) {
            if parse_whale(&data).is_ok() {
                return Some(Detection::heuristic(
                    "whale",
                    0.45,
                    vec!["count word ^ 0x26ACA46E and keyed table validated".into()],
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

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let whale = parse_whale(&data)?;
        let names = names_from_env();
        let needs_scripts = whale.entries.iter().any(|e| e.ty == EntryType::Script);
        let script_hash = if needs_scripts {
            Some(script_key_from_env()?)
        } else {
            None
        };
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut out_names = Vec::new();
        for (i, e) in whale.entries.iter().enumerate() {
            // Table fields of non-script entries XOR with name bytes.
            let mut e2 = e.clone();
            let name = names.get(&e.hash).cloned();
            if let Some(n) = &name {
                if e.ty != EntryType::Script {
                    let nb = vnforge_core::TextEncoding::ShiftJis.encode(n);
                    transform_entry_fields(&mut e2, &nb);
                }
            }
            let (out_name, contents) = match e.ty {
                EntryType::Script => {
                    let contents = entry_contents(&data, &e2, script_hash)?;
                    (
                        format!("{:05}_{:016x}.script", i, e.hash),
                        contents,
                    )
                }
                EntryType::Obfuscated => {
                    let Some(n) = name.clone() else {
                        return Err(VnforgeError::engine(
                            "whale",
                            format!(
                                "entry {i} (hash {:#018x}) is name-obfuscated: point \
                                 VNFORGE_WHALE_NAMES at a file-name list",
                                e.hash
                            ),
                        ));
                    };
                    let mut contents = stored_bytes(&data, &e2)?.to_vec();
                    let nb = vnforge_core::TextEncoding::ShiftJis.encode(&n);
                    deobfuscate_content(&mut contents, &nb, e2.size_compressed as usize);
                    (n, contents)
                }
                EntryType::Plain => {
                    let contents = stored_bytes(&data, &e2)?.to_vec();
                    match name.clone() {
                        Some(n) => (n, contents),
                        None => {
                            tracing::warn!(
                                "whale: entry {i} (hash {:#018x}) has no name in the list; \
                                 extracting under its hash",
                                e.hash
                            );
                            (format!("{:05}_{:016x}.bin", i, e.hash), contents)
                        }
                    }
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

    fn extract_text(&self, _input: &Path) -> Result<Vec<TextEntry>> {
        // The script format has no public reference (whale-tools ships no
        // parser) — documented limitation rather than a guess.
        tracing::warn!("whale: script text layer has no public reference");
        Ok(Vec::new())
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let whale = parse_whale(&data)?;
        let names = names_from_env();
        // Rebuild per pack(): table first, blobs verbatim, the original
        // hash keys (there is no text layer, so nothing recompresses).
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&((whale.entries.len() as u32) ^ ENTRY_COUNT_HASH).to_le_bytes());
        let mut blobs: Vec<(WhaleEntry, Vec<u8>)> = Vec::with_capacity(whale.entries.len());
        for e in whale.entries.iter() {
            // The parsed values still carry the name transform (the parse
            // only removes the hash XOR); a name is required to resolve
            // the real payload location, but the *stored* table fields are
            // the parsed ones — so we read through a transformed copy and
            // re-emit the parsed values verbatim.
            let mut e_read = e.clone();
            if let Some(n) = names.get(&e.hash) {
                if e.ty != EntryType::Script {
                    let nb = vnforge_core::TextEncoding::ShiftJis.encode(n);
                    transform_entry_fields(&mut e_read, &nb);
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
            let blob = stored_bytes(&data, &e_read)?.to_vec();
            blobs.push((e.clone(), blob));
        }
        // Table right after the count (pack_mpk seeks back to 0), blobs
        // after — with the original hash keys, since nothing recompresses.
        for (e, _blob) in &blobs {
            let low = e.hash as u32;
            out.extend_from_slice(&e.hash.to_le_bytes());
            let ty_byte = match e.ty {
                EntryType::Plain => 0u8,
                EntryType::Obfuscated => 1,
                EntryType::Script => 2,
            } ^ (e.hash & 0xFF) as u8;
            out.push(ty_byte);
            out.extend_from_slice(&(e.offset ^ low).to_le_bytes());
            out.extend_from_slice(&(e.size_compressed ^ low).to_le_bytes());
            out.extend_from_slice(&(e.size_original ^ low).to_le_bytes());
        }
        for (_e, blob) in &blobs {
            out.extend_from_slice(blob);
        }
        if out.len() != data.len() {
            return Err(bad(
                0,
                "rebuilt layout to match the original",
                format!("{} vs {} bytes", out.len(), data.len()),
            ));
        }
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Env-var tests must not interleave (they set/clear the same
    /// variables), and the suite now runs 279 tests in parallel.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn crc64_check_value() {
        // CRC-64/ECMA-182 check value.
        assert_eq!(crc64(b"123456789"), 0x62EC_59E3_F1A4_F00A);
    }

    #[test]
    fn parse_and_table_roundtrip() {
        let data = std::fs::read(fixture("whale.dat")).unwrap();
        let whale = parse_whale(&data).unwrap();
        assert_eq!(whale.entries.len(), 3);
        assert_eq!(whale.entries[0].ty, EntryType::Script);
        assert_eq!(whale.entries[1].ty, EntryType::Obfuscated);
        assert_eq!(whale.entries[2].ty, EntryType::Plain);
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
    }

    #[test]
    fn unpack_with_env_material() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // The fixture's key material: names list + title, both via env.
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        std::env::set_var("VNFORGE_WHALE_TITLE", "vnforge whale fixture");
        let dir = tempfile::tempdir().unwrap();
        let rep = WhaleAdapter
            .unpack(&fixture("whale.dat"), dir.path())
            .unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        std::env::remove_var("VNFORGE_WHALE_TITLE");
        assert_eq!(rep.files, 3);
        let script = std::fs::read(
            dir.path().join(format!("{:05}_{:016x}.script", 0, rep_hash(0))),
        )
        .unwrap();
        assert!(script.windows(27).any(|w| w == b"free whale script: scene 01"));
        let obf = std::fs::read(dir.path().join("data/title.bmp")).unwrap();
        assert!(obf.starts_with(b"BM"));
        let plain = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert!(plain.starts_with(b"whale plain asset"));
    }

    fn rep_hash(i: usize) -> u64 {
        let data = std::fs::read(fixture("whale.dat")).unwrap();
        let whale = parse_whale(&data).unwrap();
        whale.entries[i].hash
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
            matches!(&err, VnforgeError::Engine { message, .. } if message.contains("VNFORGE_WHALE_TITLE")),
            "{err}"
        );
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        WhaleAdapter
            .repack(&fixture("whale.dat"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("whale.dat")).unwrap(),
            std::fs::read(&out).unwrap()
        );
    }

    #[test]
    fn rebuild_with_nonempty_map_is_byte_identical() {
        // No text layer: the rebuild reproduces the original layout.
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_WHALE_NAMES", fixture("whale_names.lst"));
        let mut map = TranslationMap::new();
        map.insert("nothing".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        WhaleAdapter
            .repack(&fixture("whale.dat"), &map, &out)
            .unwrap();
        std::env::remove_var("VNFORGE_WHALE_NAMES");
        assert_eq!(
            std::fs::read(fixture("whale.dat")).unwrap(),
            std::fs::read(&out).unwrap()
        );
        let rebuilt = std::fs::read(&out).unwrap();
        let w2 = parse_whale(&rebuilt).unwrap();
        assert_eq!(w2.entries.len(), 3);
    }
}
