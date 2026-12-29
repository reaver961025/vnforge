//! AbogadoPowers engine adapter: `.DSK`+`.PFT` pairs and encrypted `.PAK`.
//!
//! Port of GARbro `ArcFormats/Abogado/ArcDSK.cs` + `ArcPAK.cs` (morkt, MIT).
//!
//! ```text
//! DSK/PFT pair: the .DSK holds the data, the sibling .PFT the index:
//!   PFT: header_size u16 + cluster_size u16 + count i32 + (at header_size)
//!        count x {name[8] cstr, cluster u32, size u32}; the entry offset is
//!        cluster_size * cluster inside the DSK. The DSK basename selects an
//!        extension map (SCENE->SCF, SOUND->ADP, BACK->KG, ...) exactly like
//!        GARbro's ExtensionMap.
//!   Resolution: VNFORGE_ABOGADO_INDEX (path to the PFT) overrides the
//!   same-directory sibling (eushully-style).
//! PAK: count i16 + encryption i16 (0/1) + entries {name[0x40] cstr,
//!   offset u32, size u32}. Encrypted archives store an i32 key index right
//!   after each entry's data and decrypt via a 256-byte substitution table
//!   (GARbro's keytable.dat, embedded in `abogado_keytable.rs`).
//! ```
//! GARbro marks both formats `CanWrite = false` and no public writer exists:
//! repack is verbatim-only. The SCF scenario format has no public reference,
//! so text is a documented gap.

use std::path::{Path, PathBuf};

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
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

#[path = "abogado_keytable.rs"]
mod keytable;

/// GARbro ExtensionMap: DSK basename -> entry extension.
fn extension_for(stem: &str) -> Option<&'static str> {
    Some(match stem.to_ascii_uppercase().as_str() {
        "BACK" | "BUST" | "EVENT" | "SYSTEM" | "VISUAL" | "SETTEI" | "THUMB" | "GRAPHIC"
        | "GRPFILE" => "KG",
        "SCENE" | "SCENARIO" => "SCF",
        "SOUND" | "PCM1" | "PCM2" | "PCM" | "ADPCM" | "EFCFILE" | "PCMFILE" => "ADP",
        _ => return None,
    })
}

#[derive(Debug, Clone)]
struct DskEntry {
    name: String,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct Pair {
    dsk: Vec<u8>,
    entries: Vec<DskEntry>,
}

/// Resolve the PFT index path: the `VNFORGE_ABOGADO_INDEX` option
/// (already resolved from the OpContext), else the sibling.
fn resolve_pft(dsk: &Path, override_path: Option<&str>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(VnforgeError::engine(
            "abogado",
            "VNFORGE_ABOGADO_INDEX points to a non-existent file",
        ));
    }
    let sibling = dsk.with_extension("pft");
    if sibling.is_file() {
        return Ok(sibling);
    }
    Err(VnforgeError::missing_key(
        "abogado",
        "VNFORGE_ABOGADO_INDEX",
        "DSK archives need their sibling .pft index (or an explicit path \
         to the PFT)",
    ))
}

fn parse_pair(dsk_path: &Path, dsk: &[u8], index_override: Option<&str>) -> Result<Pair> {
    let pft_path = resolve_pft(dsk_path, index_override)?;
    let pft = std::fs::read(&pft_path).map_err(|e| VnforgeError::io(&pft_path, e))?;
    if pft.len() < 10 {
        return Err(bad(0, "PFT header", "short file"));
    }
    let header_size = le16(&pft, 0)? as usize;
    let cluster_size = le16(&pft, 2)? as u64;
    let count = le32(&pft, 4)? as i64;
    if cluster_size == 0 {
        return Err(bad(2, "non-zero cluster size", "0"));
    }
    if count <= 0 || count > 100_000 {
        return Err(bad(4, "sane entry count", &count.to_string()));
    }
    if header_size < 10 || header_size as usize + 16 * count as usize > pft.len() {
        return Err(bad(0, "index within PFT", "out of bounds"));
    }
    let stem = dsk_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let ext = extension_for(stem);
    let mut entries = Vec::new();
    for i in 0..count as usize {
        let at = header_size + 16 * i;
        let region = pft
            .get(at..at + 8)
            .ok_or_else(|| bad(at as u64, "name field", "truncated"))?;
        let nul = region.iter().position(|&b| b == 0).unwrap_or(8);
        let base = String::from_utf8_lossy(&region[..nul]).into_owned();
        if base.is_empty() {
            continue; // GARbro skips empty names
        }
        let name = match ext {
            // lowercased for vnforge's naming convention (GARbro keeps the
            // map's case, e.g. `scn001.SCF`)
            Some(e) => format!(
                "{}.{}",
                base.rsplit_once('.').map_or(base.as_str(), |(s, _)| s),
                e.to_ascii_lowercase()
            ),
            None => base,
        };
        let cluster = le32(&pft, at + 8)? as u64;
        let size = le32(&pft, at + 12)? as u64;
        let offset = cluster_size * cluster;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("abogado", "entry size overflow"))?;
        if end > dsk.len() as u64 {
            return Err(bad(at as u64, "entry within DSK", "out of bounds"));
        }
        entries.push(DskEntry { name, offset, size });
    }
    Ok(Pair {
        dsk: dsk.to_vec(),
        entries,
    })
}

// ---------------------------------------------------------------------- PAK

#[derive(Debug, Clone)]
struct PakEntry {
    name: String,
    offset: u64,
    size: u64,
    /// Some(key index) for encrypted entries (read after the entry data).
    key_index: Option<usize>,
}

fn parse_pak(data: &[u8]) -> Result<(bool, Vec<PakEntry>)> {
    if data.len() < 4 {
        return Err(bad(0, "PAK header", "short file"));
    }
    let count = le16(data, 0)? as usize;
    let encryption = le16(data, 2)? as i32;
    if encryption != 0 && encryption != 1 {
        return Err(bad(2, "encryption flag 0/1", &encryption.to_string()));
    }
    let encrypted = encryption == 1;
    if count == 0 || count > 100_000 {
        return Err(bad(0, "sane entry count", &count.to_string()));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = 4 + 0x48 * i;
        let region = data
            .get(at..at + 0x40)
            .ok_or_else(|| bad(at as u64, "name field", "truncated"))?;
        let nul = region.iter().position(|&b| b == 0).unwrap_or(0x40);
        let name = String::from_utf8_lossy(&region[..nul]).into_owned();
        if name.trim().is_empty() {
            return Err(bad(at as u64, "non-empty entry name", "empty"));
        }
        let offset = le32(data, at + 0x40)? as u64;
        let size = le32(data, at + 0x44)? as u64;
        let end = offset
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("abogado", "entry size overflow"))?;
        if end > data.len() as u64 {
            return Err(bad(at as u64, "entry within file", "out of bounds"));
        }
        let key_index = if encrypted {
            let ki = le32(data, (offset + size) as usize)? as i64;
            if ki < 0 || ki as usize >= keytable::KEYTABLE.len() {
                None // GARbro returns the stream undecrypted
            } else {
                Some(ki as usize)
            }
        } else {
            None
        };
        entries.push(PakEntry {
            name,
            offset,
            size,
            key_index,
        });
    }
    Ok((encrypted, entries))
}

fn pak_entry_bytes(data: &[u8], e: &PakEntry) -> Result<Vec<u8>> {
    let stored = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    match e.key_index {
        // GARbro FsDecrypt: plain = key[cipher] (byte substitution).
        Some(ki) => Ok(stored
            .iter()
            .map(|&b| keytable::KEYTABLE[ki][b as usize])
            .collect()),
        None => Ok(stored.to_vec()),
    }
}

fn looks_like_pft(path: &Path) -> Option<Detection> {
    let head = vnforge_core::probe_prefix(path, 26);
    if head.len() < 10 {
        return None;
    }
    let header_size = u16::from_le_bytes(head[0..2].try_into().ok()?);
    let cluster_size = u16::from_le_bytes(head[2..4].try_into().ok()?);
    let count = i32::from_le_bytes(head[4..8].try_into().ok()?);
    if cluster_size == 0 || count <= 0 || count > 100_000 || header_size < 10 {
        return None;
    }
    // A first entry name must exist within the prefix.
    let idx = header_size as usize;
    let name = head.get(idx..idx + 8)?;
    if name.first() == Some(&0) {
        return None;
    }
    Some(Detection::heuristic(
        "abogado",
        0.4,
        vec![format!(
            "PFT index structure (cluster {cluster_size}, {count} entries)"
        )],
    ))
}

pub struct AbogadoAdapter;

impl EngineAdapter for AbogadoAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "abogado"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("verbatim-only: GARbro CanWrite=false"),
            extract_text: Support::Unsupported,
            required_keys: vec![KeySpec {
                name: "VNFORGE_ABOGADO_INDEX",
                description: "path to the .pft index, needed only when the \
sibling .pft is absent",
                format: KeyFormat::FilePath,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "dsk" {
            // Only claim the pair when the sibling PFT parses.
            let pft = path.with_extension("pft");
            if pft.is_file() {
                let probe = looks_like_pft(&pft)?;
                return Some(Detection::heuristic("abogado", 0.4, probe.evidence));
            }
            return None;
        }
        if ext == "pft" {
            return looks_like_pft(path);
        }
        if ext == "pak" {
            let head = vnforge_core::probe_prefix(path, 4 + 0x48 + 8);
            if head.len() < 4 {
                return None;
            }
            let count = i16::from_le_bytes(head[0..2].try_into().ok()?) as i32;
            let encryption = i16::from_le_bytes(head[2..4].try_into().ok()?) as i32;
            if count <= 0 || count > 100_000 || !(0..=1).contains(&encryption) {
                return None;
            }
            if head.get(4).is_some_and(|b| *b == 0) {
                return None; // name must be non-empty
            }
            // Stronger than the loose ai6win obfuscated-name heuristic:
            // this validates the actual PAK index header fields.
            return Some(Detection::heuristic(
                "abogado",
                0.45,
                vec![format!(
                    "Abogado PAK index (count {count}, encryption flag {encryption})"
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
        let ext = input
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "dsk" || ext == "pft" {
            let dsk_path = if ext == "dsk" {
                input.to_path_buf()
            } else {
                input.with_extension("dsk")
            };
            let dsk = std::fs::read(&dsk_path).map_err(|e| VnforgeError::io(&dsk_path, e))?;
            let pair = parse_pair(&dsk_path, &dsk, ctx.options.get("VNFORGE_ABOGADO_INDEX"))?;
            let mut files = 0usize;
            let mut total_bytes = 0u64;
            for e in &pair.entries {
                let blob = pair
                    .dsk
                    .get(e.offset as usize..(e.offset + e.size) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
                write_entry(output_dir, &e.name, blob)?;
                files += 1;
                total_bytes += blob.len() as u64;
            }
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files,
                total_bytes,
                entry_names: pair.entries.iter().map(|e| e.name.clone()).collect(),
            });
        }
        if ext == "pak" {
            let (_encrypted, entries) = parse_pak(&data)?;
            let mut files = 0usize;
            let mut total_bytes = 0u64;
            for e in &entries {
                let blob = pak_entry_bytes(&data, e)?;
                write_entry(output_dir, &e.name, &blob)?;
                files += 1;
                total_bytes += blob.len() as u64;
            }
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files,
                total_bytes,
                entry_names: entries.iter().map(|e| e.name.clone()).collect(),
            });
        }
        Err(bad(0, ".dsk/.pft/.pak", "unsupported extension"))
    }

    fn extract_text_with(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        // The SCF scenario format has no public reference (GARbro maps the
        // extension but ships no reader).
        Err(VnforgeError::Unsupported {
            engine: "abogado",
            op: "extract_text (SCF script format not documented)",
        })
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
        // GARbro: CanWrite = false for both DSK and PAK; no public writer.
        Err(VnforgeError::Unsupported {
            engine: "abogado",
            op: "repack with translations (no public writer for DSK/PFT/PAK)",
        })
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
    fn parse_and_unpack_dsk_pair() {
        std::env::remove_var("VNFORGE_ABOGADO_INDEX");
        let dir = tempfile::tempdir().unwrap();
        let rep = AbogadoAdapter
            .unpack(&fixture("scene.dsk"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        // SCENE basename -> .scf extension (GARbro ExtensionMap)
        assert_eq!(rep.entry_names[0], "scn001.scf");
        let scf = std::fs::read(dir.path().join("scn001.scf")).unwrap();
        assert_eq!(
            scf,
            b"AbogadoPowers SCF scenario blob - free content".repeat(4)
        );
        // unpack routed through the PFT directly also works
        let dir2 = tempfile::tempdir().unwrap();
        let rep2 = AbogadoAdapter
            .unpack(&fixture("scene.pft"), dir2.path())
            .unwrap();
        assert_eq!(rep2.files, 3);
        assert_eq!(rep2.entry_names[2], "scn003.scf");
    }

    #[test]
    fn parse_and_unpack_pak() {
        let dir = tempfile::tempdir().unwrap();
        let rep = AbogadoAdapter
            .unpack(&fixture("abogado.pak"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let plain = std::fs::read(dir.path().join("readme.txt")).unwrap();
        assert_eq!(plain, b"AbogadoPowers plain resource - free content");
        // key-substituted entry round-trips through key #5
        let secret = std::fs::read(dir.path().join("secret.bin")).unwrap();
        assert_eq!(secret, (0..=255u8).collect::<Vec<u8>>().repeat(2));
    }

    #[test]
    fn corrupt_structure_errors_typed() {
        let dsk = std::fs::read(fixture("scene.dsk")).unwrap();
        let pft = std::fs::read(fixture("scene.pft")).unwrap();
        // cluster size zero
        let mut bad_pft = pft.clone();
        bad_pft[2..4].copy_from_slice(&0u16.to_le_bytes());
        let err = parse_pair_inner(&dsk, &bad_pft);
        assert!(matches!(err, Err(VnforgeError::Parse { .. })));
        // entry beyond the DSK
        let mut far_pft = pft.clone();
        far_pft[10 + 8..10 + 12].copy_from_slice(&9999u32.to_le_bytes());
        assert!(matches!(
            parse_pair_inner(&dsk, &far_pft),
            Err(VnforgeError::Parse { .. })
        ));
        // bad PAK encryption flag
        let pak = std::fs::read(fixture("abogado.pak")).unwrap();
        let mut bad_pak = pak.clone();
        bad_pak[2..4].copy_from_slice(&7i16.to_le_bytes());
        assert!(matches!(
            parse_pak(&bad_pak),
            Err(VnforgeError::Parse { .. })
        ));
    }

    /// parse_pair with an explicit PFT buffer (test helper).
    fn parse_pair_inner(dsk: &[u8], pft: &[u8]) -> Result<Pair> {
        let header_size = le16(&pft, 0)? as usize;
        let cluster_size = le16(&pft, 2)? as u64;
        let count = le32(&pft, 4)? as i64;
        if cluster_size == 0 {
            return Err(bad(2, "non-zero cluster size", "0"));
        }
        if count <= 0 || count > 100_000 {
            return Err(bad(4, "sane entry count", &count.to_string()));
        }
        if header_size < 10 || header_size as usize + 16 * count as usize > pft.len() {
            return Err(bad(0, "index within PFT", "out of bounds"));
        }
        let mut entries = Vec::new();
        for i in 0..count as usize {
            let at = header_size + 16 * i;
            let region = pft
                .get(at..at + 8)
                .ok_or_else(|| bad(at as u64, "name field", "truncated"))?;
            let nul = region.iter().position(|&b| b == 0).unwrap_or(8);
            let base = String::from_utf8_lossy(&region[..nul]).into_owned();
            if base.is_empty() {
                continue;
            }
            let cluster = le32(&pft, at + 8)? as u64;
            let size = le32(&pft, at + 12)? as u64;
            let offset = cluster_size * cluster;
            let end = offset
                .checked_add(size)
                .ok_or_else(|| VnforgeError::engine("abogado", "entry size overflow"))?;
            if end > dsk.len() as u64 {
                return Err(bad(at as u64, "entry within DSK", "out of bounds"));
            }
            entries.push(DskEntry {
                name: base,
                offset,
                size,
            });
        }
        Ok(Pair {
            dsk: dsk.to_vec(),
            entries,
        })
    }

    #[test]
    fn detection_via_registry() {
        std::env::remove_var("VNFORGE_ABOGADO_INDEX");
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("scene.dsk")).unwrap();
        assert_eq!(det.engine, "abogado");
        let det2 = reg.detect(&fixture("scene.pft")).unwrap();
        assert_eq!(det2.engine, "abogado");
        let det3 = reg.detect(&fixture("abogado.pak")).unwrap();
        assert_eq!(det3.engine, "abogado");
    }

    #[test]
    fn roundtrip_empty_and_typed_unsupported() {
        std::env::remove_var("VNFORGE_ABOGADO_INDEX");
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pak");
        AbogadoAdapter
            .repack(&fixture("abogado.pak"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("abogado.pak")).unwrap(),
            std::fs::read(&out).unwrap()
        );
        let mut map = TranslationMap::new();
        map.insert("x".into(), "y".into());
        let err = AbogadoAdapter
            .repack(&fixture("abogado.pak"), &map, &out)
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
        let err = AbogadoAdapter
            .extract_text(&fixture("scene.dsk"))
            .unwrap_err();
        assert!(matches!(err, VnforgeError::Unsupported { .. }));
    }
}
