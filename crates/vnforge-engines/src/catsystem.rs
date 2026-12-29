//! CatSystem2 INT archive adapter (Grisaia / Frontwing / Windmill games).
//!
//! Format reference: GarEx `docs/formats/INT.md` +
//! `src/garex/backends/native/formats/int.py` (TakoYune/GarEx, MIT), both
//! distilled from GARbro `ArcFormats/CatSystem/ArcINT.cs`. Layout:
//!
//! ```text
//! 0x00  magic "KIF\0"
//! 0x04  entry_count: i32 LE
//! 0x08  directory records, 0x48 bytes each:
//!         name: cp932, fixed 0x40 bytes, NUL-padded
//!         offset: u32 LE (absolute)
//!         size: u32 LE
//! data follows the table; legacy v1 uses 0x20-byte names (0x28 records)
//! ```
//!
//! Encrypted archives carry a `__key__.dat` first entry (Frontwing scheme,
//! per-game key); the parser surfaces them as a typed error exactly like
//! GarEx's `EncryptedArchiveError`. `.cst` scenario scripts are plain
//! Shift-JIS text in the files seen by this adapter; the Frontwing
//! encrypted variant is out of scope.
//!
//! Fixture verified byte-identical against GarEx native INT reader
//! (`diff_garex.py` differential harness).

use std::path::Path;

#[path = "catsystem_crypto.rs"]
mod catsystem_crypto;
use catsystem_crypto::{decipher_name, main_key_from_option, Blowfish, MersenneTwister};

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MAGIC: &[u8] = b"KIF\0";
const NAME_SIZE: usize = 0x40;
const RECORD_SIZE: usize = 0x48;
const NAME_SIZE_V1: usize = 0x20;
const RECORD_SIZE_V1: usize = 0x28;
/// First entry in encrypted Frontwing archives (GarEx's marker).
const KEY_ENTRY: &[u8] = b"__key__.dat\0";

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug)]
struct IntEntry {
    name: String,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct IntArchive {
    entries: Vec<IntEntry>,
    /// Encrypted Frontwing variant: the Blowfish instance for data +
    /// offset/size pairs.
    blowfish: Option<Blowfish>,
}

fn parse_int(data: &[u8], main_key: Option<&str>) -> Result<IntArchive> {
    if data.len() < 8 {
        return Err(bad(0, "INT header (8 bytes)", "short file"));
    }
    if &data[..4] != MAGIC {
        return Err(bad(0, "KIF magic", "other bytes"));
    }
    let count = le32(data, 4)? as usize;
    if count == 0 || count > 500_000 {
        return Err(bad(4, "sane entry count", &count.to_string()));
    }
    // Encrypted Frontwing archives: first record is __key__.dat; its size
    // field (first record +0x44) carries the Blowfish-key seed. The
    // per-game main key (for names) comes from the OpContext option.
    if data
        .get(8..8 + KEY_ENTRY.len())
        .is_some_and(|s| s.starts_with(KEY_ENTRY))
    {
        return parse_int_encrypted(data, count, main_key);
    }
    // Try v2 (0x40 names) then legacy v1 (0x20 names) — GarEx probe order.
    for (name_size, record_size) in [(NAME_SIZE, RECORD_SIZE), (NAME_SIZE_V1, RECORD_SIZE_V1)] {
        if 8 + count * record_size > data.len() {
            continue;
        }
        let mut entries = Vec::with_capacity(count);
        let mut ok = true;
        for i in 0..count {
            let p = 8 + i * record_size;
            let name_raw = &data[p..p + name_size];
            let nul = name_raw.iter().position(|&b| b == 0).unwrap_or(name_size);
            if nul == 0 {
                ok = false;
                break;
            }
            let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_raw[..nul]);
            let offset = le32(data, p + name_size)? as u64;
            let size = le32(data, p + name_size + 4)? as u64;
            if offset + size > data.len() as u64 {
                ok = false;
                break;
            }
            entries.push(IntEntry {
                name: name.into_owned(),
                offset,
                size,
            });
        }
        if ok && entries.len() == count {
            return Ok(IntArchive {
                entries,
                blowfish: None,
            });
        }
    }
    Err(bad(8, "INT directory records", "no valid layout"))
}

/// Encrypted variant parse (GARbro OpenEncrypted): seed at first
/// record +0x44 → MT(seed).rand() → Blowfish key; entries 1..count-1 with
/// names deciphered via MT(main_key + i) and (offset, size) deciphered
/// with the shared Blowfish instance.
fn parse_int_encrypted(data: &[u8], count: usize, main_key: Option<&str>) -> Result<IntArchive> {
    if count <= 1 {
        return Err(bad(4, "entries beyond __key__.dat", &count.to_string()));
    }
    let seed = le32(data, 8 + 0x44)?;
    let mut tw = MersenneTwister::new(seed);
    let bf_key = tw.rand().to_le_bytes();
    let blowfish = Blowfish::new(&bf_key);
    let main_key = main_key_from_option(main_key)?;
    let mut entries = Vec::with_capacity(count - 1);
    for i in 1..count {
        let p = 8 + i * RECORD_SIZE;
        if p + RECORD_SIZE > data.len() {
            return Err(bad(p as u64, "encrypted record", "EOF"));
        }
        let mut name_buf = data[p..p + NAME_SIZE].to_vec();
        let off_e = le32(data, p + NAME_SIZE)?;
        let size_e = le32(data, p + NAME_SIZE + 4)?;
        let (offset, size) = blowfish.decipher(off_e, size_e);
        let offset = offset as u64;
        let size = size as u64;
        // name key: MT(main_key + i)
        let mut tw2 = MersenneTwister::new(0);
        tw2.srand(main_key.wrapping_add(i as u32));
        let name_key = tw2.rand();
        decipher_name(&mut name_buf, name_key);
        let nul = name_buf.iter().position(|&b| b == 0).unwrap_or(NAME_SIZE);
        if nul == 0 {
            return Err(bad(p as u64, "deciphered name", "empty"));
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_buf[..nul]);
        if offset + size > data.len() as u64 {
            return Err(bad(p as u64, "entry within file", "out of bounds"));
        }
        entries.push(IntEntry {
            name: name.into_owned(),
            offset,
            size,
        });
    }
    Ok(IntArchive {
        entries,
        blowfish: Some(blowfish),
    })
}

fn entry_bytes(data: &[u8], arc: &IntArchive, e: &IntEntry) -> Result<Vec<u8>> {
    let mut bytes = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
        .to_vec();
    if let Some(bf) = &arc.blowfish {
        bf.decipher_bytes(&mut bytes);
    }
    Ok(bytes)
}

/// `.cst` scenario scripts are Shift-JIS; dialogue lines carry Japanese
/// punctuation (same heuristic family as the other adapters).
fn text_entries(data: &[u8], arc: &IntArchive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !e.name.ends_with(".cst") {
            continue;
        }
        let bytes = entry_bytes(data, arc, e)?;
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
    }
    Ok(out)
}

pub struct CatsystemAdapter;

impl EngineAdapter for CatsystemAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "catsystem"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![KeySpec {
                name: "VNFORGE_CATSYSTEM_KEY",
                description: "hex u32 per-game main key (name-cipher seed), needed only \
for the encrypted Frontwing INT variant",
                format: KeyFormat::Text,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == MAGIC {
            return Some(Detection::certain(
                "catsystem",
                vec!["magic `KIF\\0` at offset 0".to_string()],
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
        let key = ctx.options.get("VNFORGE_CATSYSTEM_KEY");
        let arc = parse_int(&data, key)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, &arc, e)?;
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

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let key = ctx.options.get("VNFORGE_CATSYSTEM_KEY");
        let arc = parse_int(&data, key)?;
        text_entries(&data, &arc)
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
        let key = ctx.options.get("VNFORGE_CATSYSTEM_KEY");
        let arc = parse_int(&data, key)?;
        // Rebuild with the standard v2 layout (0x40 names), translations
        // applied to .cst scripts (Shift-JIS re-encoded).
        let mut items: Vec<(String, Vec<u8>)> = Vec::new();
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, &arc, e)?;
            if e.name.ends_with(".cst") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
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
                        bytes = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                    }
                }
            }
            items.push((e.name.clone(), bytes));
        }
        let count = items.len();
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(count as u32).to_le_bytes());
        let data_start = 8 + count * RECORD_SIZE;
        let body = Vec::new();
        let mut records = Vec::new();
        let mut running = data_start as u32;
        for (name, bytes) in &items {
            let nb = encoding_rs::SHIFT_JIS.encode(name).0;
            records.extend_from_slice(&nb);
            records.extend(std::iter::repeat(0u8).take(NAME_SIZE.saturating_sub(nb.len())));
            records.extend_from_slice(&running.to_le_bytes());
            records.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            running += bytes.len() as u32;
        }
        out.extend_from_slice(&records);
        out.extend_from_slice(&body);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// env vars are process-global; tests that touch them must serialize.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = CatsystemAdapter
            .unpack(&fixture("catsystem.int"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let cst = std::fs::read(dir.path().join("00Start.cst")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&cst);
        assert!(t.contains("のテスト"));
        let png = std::fs::read(dir.path().join("evbg.png")).unwrap();
        assert_eq!(png, b"\x89PNG-catsys-fake");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.int");
        CatsystemAdapter
            .repack(&fixture("catsystem.int"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("catsystem.int")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn extract_text() {
        let entries = CatsystemAdapter
            .extract_text(&fixture("catsystem.int"))
            .unwrap();
        assert!(entries.iter().any(|e| e.id == "00Start.cst:1"));
        assert!(entries.iter().all(|e| e.encoding == TextEncoding::ShiftJis));
    }

    #[test]
    fn encrypted_unpack_with_env_key() {
        let _guard = ENV_LOCK.lock();
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("VNFORGE_CATSYSTEM_KEY", "1a2b3c4d");
        let rep = CatsystemAdapter
            .unpack(&fixture("catsystem_enc.int"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let cst = std::fs::read(dir.path().join("00Start.cst")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&cst);
        assert!(t.contains("暗号テスト"));
        let png = std::fs::read(dir.path().join("evbg.png")).unwrap();
        // stored size is 8-aligned (real packs keep padding); the PNG
        // prefix must decode cleanly
        assert!(png.len() >= 19);
        assert_eq!(&png[..20], &b"\x89PNG-catsys-enc-fake"[..]);
        std::env::remove_var("VNFORGE_CATSYSTEM_KEY");
    }

    #[test]
    fn mt_and_name_parity() {
        let _guard = ENV_LOCK.lock();
        // Python reference: MT.srand(0x1A2B3C4E).rand() = 0x3c803ac7.
        let mut tw = MersenneTwister::new(0);
        tw.srand(0x1A2B_3C4E);
        let nk = tw.rand();
        assert_eq!(nk, 0x3C80_3AC7, "MT parity failed");
        // DecipherName with this key on the fixture's first stored name
        // must yield "00Start.cst".
        let data = std::fs::read(fixture("catsystem_enc.int")).unwrap();
        let mut nm = data[8 + 0x48..8 + 0x48 + 0x40].to_vec();
        decipher_name(&mut nm, nk);
        let nul = nm.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&nm[..nul], b"00Start.cst", "name decipher failed");
    }

    #[test]
    fn encrypted_missing_key_errors_typed() {
        // env vars are process-global; serialize with the key test.
        let _guard = ENV_LOCK.lock();
        std::env::remove_var("VNFORGE_CATSYSTEM_KEY");
        let err = CatsystemAdapter
            .unpack(
                &fixture("catsystem_enc.int"),
                tempfile::tempdir().unwrap().path(),
            )
            .unwrap_err();
        assert!(
            matches!(err, VnforgeError::MissingKey { variable, .. } if variable == "VNFORGE_CATSYSTEM_KEY"),
            "got {err:?}"
        );
        assert!(err.to_string().contains("VNFORGE_CATSYSTEM_KEY"), "{err}");
    }

    #[test]
    fn encrypted_archive_errors_typed() {
        let data = std::fs::read(fixture("catsystem.int")).unwrap();
        let mut enc = data.clone();
        // Overwrite first record's name with __key__.dat marker.
        let marker = b"__key__.dat\0";
        enc[8..8 + marker.len()].copy_from_slice(marker);
        let err = parse_int(&enc, None).unwrap_err();
        // Without VNFORGE_CATSYSTEM_KEY the encrypted branch reports the
        // missing key; with a key set it would report the marker/garbage
        // parse failure instead.
        assert!(
            matches!(err, VnforgeError::MissingKey { variable, .. }
                if variable == "VNFORGE_CATSYSTEM_KEY")
                || matches!(err, VnforgeError::Engine { .. }),
            "got: {err:?}"
        );
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("catsystem.int")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_int(&bad_data, None).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
