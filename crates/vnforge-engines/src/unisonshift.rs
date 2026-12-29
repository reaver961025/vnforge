//! Unison Shift engine adapter (`PAC`/`DAT` archives, Ley-line series).
//!
//! Port of marcussacana/UnisonShiftManager (MIT): `PAC.cs`, `DAT.cs`,
//! `StructStream.cs`. Layout:
//!
//! ```text
//! PAC: "PAC " · u32 unk · u32 file_count · 0x7F8-byte dummy region (an
//!      opaque blob the reference re-emits verbatim; it exposes it as a
//!      `~PACINFO~` pseudo-file). Header total = 4+4+4+0x7F8 = 0x804. Then per entry:
//!        name[0x20] (NUL-padded; ASCII per the reference) · u32 length ·
//!        u32 absolute offset. Entry stride 0x28, data after the index.
//!
//! DAT script (Ley-line): "$TEXT_LIST__" (12 bytes) + 4 opaque bytes; the
//!      0x10-byte header is never encrypted. A file whose FIRST BODY
//!      DWORD (bytes 0x10..0x14) is zero is plain; anything else is
//!      encrypted (aluigi's leyline_dat.bms scheme — the reference's
//!      `EqualsAt(Content, 0, {0,0,0,0}, 0x10)` check).
//!      Body: per u32 word (skipping the last len%4 bytes): rotate the
//!      FIRST byte left by (4+k)%8 bits, then XOR the word with
//!      0x084DF873 ^ 0xFF987DEE. Decoded body = records of
//!      u32 id + NUL-terminated CP932 string, while more than 4 bytes
//!      remain (the encryption is fully reversible; the reference reads
//!      the whole region that way).
//! ```
//!
//! Text: the DAT record strings (dialogue), CP932 per the reference (one
//! English localized title uses UTF-8 — the reference exposes an encoding
//! switch; we follow the CP932 default and document it).
//!
//! Repack: empty map ⇒ byte-identical copy. Rebuild rewrites the PAC
//! index with recomputed offsets (dummy region and entry names verbatim)
//! and rebuilds translated DAT entries (fixed record count, original
//! record ids, re-encrypted with the original header).

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const PAC_MAGIC: &[u8; 4] = b"PAC ";
const DAT_MAGIC: &[u8; 12] = b"$TEXT_LIST__";
const PAC_HEADER_LEN: usize = 0x804;
const PAC_ENTRY_LEN: usize = 0x28;
const DAT_HEADER_LEN: usize = 0x10;
const DAT_XOR_KEY: u32 = 0x084D_F873 ^ 0xFF98_7DEE;

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn rotl8(v: u8, n: u32) -> u8 {
    if n == 0 {
        return v;
    }
    v.rotate_left(n % 8)
}

fn rotr8(v: u8, n: u32) -> u8 {
    if n == 0 {
        return v;
    }
    v.rotate_right(n % 8)
}

/// DAT body transform (self-inverse per word: rotate + XOR). `content` is
/// the file body after the 0x10-byte header. The last `len % 4` bytes stay
/// plain (aluigi scheme detail ported from DAT.cs `Decrypt`/`Encrypt`).
fn dat_xor(content: &[u8], encrypt: bool) -> Vec<u8> {
    let mut out = content.to_vec();
    let missing = out.len() % 4;
    let dwords = (out.len() - missing) / 4;
    for k in 0..dwords {
        let i = k * 4;
        if encrypt {
            let dw = u32::from_le_bytes(out[i..i + 4].try_into().unwrap()) ^ DAT_XOR_KEY;
            out[i..i + 4].copy_from_slice(&dw.to_le_bytes());
            out[i] = rotr8(out[i], (4 + k as u32) % 8);
        } else {
            out[i] = rotl8(out[i], (4 + k as u32) % 8);
            let dw = u32::from_le_bytes(out[i..i + 4].try_into().unwrap()) ^ DAT_XOR_KEY;
            out[i..i + 4].copy_from_slice(&dw.to_le_bytes());
        }
    }
    out
}

#[derive(Debug, Clone)]
struct DatRecord {
    id: u32,
    text: String,
}

/// Parse a decrypted DAT body into records (id + CP932 string).
fn parse_dat_records(body: &[u8]) -> Result<Vec<DatRecord>> {
    let mut pos = 0usize;
    let mut records = Vec::new();
    while body.len().saturating_sub(pos) > 4 {
        let id = le32(body, pos)?;
        pos += 4;
        let mut end = pos;
        while end < body.len() && body[end] != 0 {
            end += 1;
        }
        let text = TextEncoding::ShiftJis.decode(&body[pos..end]);
        records.push(DatRecord { id, text });
        pos = end + 1;
    }
    Ok(records)
}

/// Re-emit records (translated texts, original ids) as a DAT body.
fn build_dat_records(records: &[DatRecord], texts: &dyn Fn(usize) -> Option<String>) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, r) in records.iter().enumerate() {
        out.extend_from_slice(&r.id.to_le_bytes());
        let bytes = texts(i)
            .map(|t| TextEncoding::ShiftJis.encode(&t))
            .unwrap_or_else(|| TextEncoding::ShiftJis.encode(&r.text));
        out.extend_from_slice(&bytes);
        out.push(0);
    }
    out
}

#[derive(Debug)]
struct DatFile {
    /// Original 0x10-byte header (signature + opaque bytes), verbatim.
    header: Vec<u8>,
    records: Vec<DatRecord>,
    /// The first body dword of the original was non-zero (encrypted).
    encrypted: bool,
}

fn parse_dat(data: &[u8]) -> Result<DatFile> {
    if data.len() < DAT_HEADER_LEN {
        return Err(bad(0, "$TEXT_LIST__ header", "short file"));
    }
    if &data[..12] != DAT_MAGIC {
        return Err(bad(0, "$TEXT_LIST__", "other bytes"));
    }
    let header = data[..DAT_HEADER_LEN].to_vec();
    // The reference decides "encrypted" by the FIRST BODY DWORD being
    // non-zero (bytes 0x10..0x14 of the file).
    let encrypted = data.len() >= DAT_HEADER_LEN + 4 && le32(data, DAT_HEADER_LEN)? != 0;
    let body_raw = &data[DAT_HEADER_LEN..];
    let body = if encrypted {
        dat_xor(body_raw, false)
    } else {
        body_raw.to_vec()
    };
    let records = parse_dat_records(&body)?;
    Ok(DatFile {
        header,
        records,
        encrypted,
    })
}

fn rebuild_dat(dat: &DatFile, texts: &dyn Fn(usize) -> Option<String>) -> Vec<u8> {
    let body = build_dat_records(&dat.records, texts);
    let body = if dat.encrypted {
        dat_xor(&body, true)
    } else {
        body
    };
    let mut out = dat.header.clone();
    out.extend_from_slice(&body);
    out
}

#[derive(Debug, Clone)]
struct PacEntry {
    name: String,
    name_bytes: Vec<u8>,
    offset: u64,
    length: u64,
}

#[derive(Debug)]
struct Pac {
    entries: Vec<PacEntry>,
    /// Verbatim 0x800-byte header (signature, unk, count, dummy).
    header: Vec<u8>,
}

fn parse_pac(data: &[u8]) -> Result<Pac> {
    if data.len() < PAC_HEADER_LEN {
        return Err(bad(0, "0x804-byte PAC header", "short file"));
    }
    if &data[..4] != PAC_MAGIC {
        return Err(bad(0, "PAC magic", "other bytes"));
    }
    let count = le32(data, 8)? as usize;
    if count > 100_000 {
        return Err(bad(8, "sane entry count", count.to_string()));
    }
    let index_len = count
        .checked_mul(PAC_ENTRY_LEN)
        .ok_or_else(|| VnforgeError::engine("unisonshift", "index size overflow"))?;
    if PAC_HEADER_LEN + index_len > data.len() {
        return Err(bad(PAC_HEADER_LEN as u64, "index within file", "truncated"));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = PAC_HEADER_LEN + i * PAC_ENTRY_LEN;
        let name_field = &data[base..base + 0x20];
        let name_len = name_field.iter().position(|&b| b == 0).unwrap_or(0x20);
        let name_bytes = name_field[..name_len].to_vec();
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        let length = le32(data, base + 0x20)? as u64;
        let offset = le32(data, base + 0x24)? as u64;
        if offset + length > data.len() as u64 {
            return Err(bad(
                (base + 0x24) as u64,
                "entry within file",
                format!("offset {offset}, length {length}"),
            ));
        }
        entries.push(PacEntry {
            name,
            name_bytes,
            offset,
            length,
        });
    }
    Ok(Pac {
        entries,
        header: data[..PAC_HEADER_LEN].to_vec(),
    })
}

fn entry_bytes<'a>(data: &'a [u8], e: &PacEntry) -> Result<&'a [u8]> {
    let start = e.offset as usize;
    let end = start
        .checked_add(e.length as usize)
        .ok_or_else(|| VnforgeError::engine("unisonshift", "entry size overflow"))?;
    data.get(start..end).ok_or_else(|| {
        bad(
            e.offset,
            "entry within file bounds",
            format!("end {end} beyond file length {}", data.len()),
        )
    })
}

// ---------------------------------------------------------------------------

pub struct UnisonShiftAdapter;

impl EngineAdapter for UnisonShiftAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "unisonshift"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 12);
        if head.len() >= 4 && &head[..4] == PAC_MAGIC {
            return Some(Detection::certain(
                "unisonshift",
                vec!["magic `PAC ` at offset 0".into()],
            ));
        }
        if head.as_slice() == DAT_MAGIC {
            return Some(Detection::certain(
                "unisonshift",
                vec!["magic `$TEXT_LIST__` at offset 0".into()],
            ));
        }
        match path.extension().and_then(|e| e.to_str())? {
            "pac" => Some(Detection::heuristic(
                "unisonshift",
                0.2,
                vec!["`.pac` extension (validated on parse)".into()],
            )),
            "dat" => Some(Detection::heuristic(
                "unisonshift",
                0.1,
                vec!["`.dat` script naming (validated on parse)".into()],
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
        let pac = parse_pac(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &pac.entries {
            let bytes = entry_bytes(&data, e)?;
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

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let mut out = Vec::new();
        if data.len() >= 12 && &data[..12] == DAT_MAGIC {
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script.dat");
            let dat = parse_dat(&data)?;
            push_dat(&mut out, name, &dat);
        } else {
            let pac = parse_pac(&data)?;
            for e in &pac.entries {
                if e.name.ends_with(".dat") {
                    let dat = parse_dat(entry_bytes(&data, e)?)?;
                    push_dat(&mut out, &e.name, &dat);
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
        _ctx: &OpContext,
    ) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        if data.len() >= 12 && &data[..12] == DAT_MAGIC {
            // Stand-alone DAT script.
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script.dat");
            let dat = parse_dat(&data)?;
            let rebuilt = rebuild_dat(&dat, &|i| translations.get(&format!("{name}:{i}")).cloned());
            std::fs::write(output, rebuilt).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let pac = parse_pac(&data)?;
        // Rebuild: header verbatim (dummy region included), entries in the
        // original order with recomputed offsets, blobs verbatim except
        // translated DAT scripts.
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&pac.header);
        let mut records: Vec<(PacEntry, Vec<u8>)> = Vec::with_capacity(pac.entries.len());
        for e in &pac.entries {
            let blob = if e.name.ends_with(".dat") {
                let dat = parse_dat(entry_bytes(&data, e)?)?;
                let rebuilt = rebuild_dat(&dat, &|i| {
                    translations.get(&format!("{}:{i}", e.name)).cloned()
                });
                if rebuilt == entry_bytes(&data, e)? {
                    entry_bytes(&data, e)?.to_vec()
                } else {
                    rebuilt
                }
            } else {
                entry_bytes(&data, e)?.to_vec()
            };
            records.push((e.clone(), blob));
        }
        // Offsets are computed ahead of writing (PAC.cs `TotalHeaderLen`),
        // like the reference: header + full index, then data back to back.
        let mut cursor = (PAC_HEADER_LEN + PAC_ENTRY_LEN * records.len()) as u64;
        for (e, blob) in &records {
            let mut name = e.name_bytes.clone();
            name.resize(0x20, 0);
            out.extend_from_slice(&name);
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            out.extend_from_slice(&(cursor as u32).to_le_bytes());
            cursor += blob.len() as u64;
        }
        for (_, blob) in &records {
            out.extend_from_slice(blob);
        }
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

fn push_dat(out: &mut Vec<TextEntry>, file: &str, dat: &DatFile) {
    for (i, r) in dat.records.iter().enumerate() {
        if r.text.is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{file}:{i}"),
            source: r.text.clone(),
            context: Some(format!("record {i} (id {})", r.id)),
            encoding: TextEncoding::ShiftJis,
        });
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
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = UnisonShiftAdapter
            .unpack(&fixture("unisonshift.pac"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let ev = std::fs::read(dir.path().join("ev01.dat")).unwrap();
        assert_eq!(&ev[..12], DAT_MAGIC);
        let sys = std::fs::read(dir.path().join("sys.dat")).unwrap();
        assert_eq!(&sys[..12], DAT_MAGIC);
        let grp = std::fs::read(dir.path().join("ui.grp")).unwrap();
        assert!(grp.starts_with(b"\x89PNGfake"));
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("unisonshift.pac")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_pac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        let mut bad_dat = std::fs::read(fixture("unisonshift.dat")).unwrap();
        bad_dat[0] = b'X';
        let err = parse_dat(&bad_dat).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("unisonshift.pac")).unwrap();
        assert_eq!(det.engine, "unisonshift");
        assert_eq!(det.confidence, 1.0);
        let det = registry.detect(&fixture("unisonshift.dat")).unwrap();
        assert_eq!(det.engine, "unisonshift");
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = UnisonShiftAdapter
            .extract_text(&fixture("unisonshift.pac"))
            .unwrap();
        assert!(entries.iter().any(|e| e.source.contains("封鎖された学園")));
        assert!(entries.iter().any(|e| e.source.contains("出口を探そう")));
        // plain (unencrypted) sys.dat strings are found too
        assert!(entries.iter().any(|e| e.source.contains("システム")));
        assert!(entries.iter().all(|e| e.id.contains(".dat:")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["unisonshift.pac", "unisonshift.dat"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            UnisonShiftAdapter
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
    fn translated_dat_roundtrip() {
        // Stand-alone encrypted DAT: translate, re-read.
        let entries = UnisonShiftAdapter
            .extract_text(&fixture("unisonshift.dat"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            map.insert(e.id.clone(), format!("【{}】", e.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        UnisonShiftAdapter
            .repack(&fixture("unisonshift.dat"), &map, &out)
            .unwrap();
        let rebuilt = parse_dat(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(rebuilt.records.len(), entries.len());
        for (i, r) in rebuilt.records.iter().enumerate() {
            assert!(r.text.starts_with("【"), "{}", r.text);
            let _ = i;
        }
        // Header (incl. the encryption marker) is preserved verbatim.
        assert_eq!(
            &std::fs::read(&out).unwrap()[..DAT_HEADER_LEN],
            &std::fs::read(fixture("unisonshift.dat")).unwrap()[..DAT_HEADER_LEN]
        );
    }

    #[test]
    fn translated_pac_rebuild_reparses() {
        let entries = UnisonShiftAdapter
            .extract_text(&fixture("unisonshift.pac"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            map.insert(e.id.clone(), format!("{}!", e.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pac");
        UnisonShiftAdapter
            .repack(&fixture("unisonshift.pac"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let pac2 = parse_pac(&rebuilt).unwrap();
        assert_eq!(pac2.entries.len(), 3);
        assert_eq!(pac2.entries[0].name, "ev01.dat");
        let dat = parse_dat(entry_bytes(&rebuilt, &pac2.entries[0]).unwrap()).unwrap();
        assert!(dat.records.iter().all(|r| r.text.ends_with("!")));
        // the raw asset entry survives verbatim
        let orig = std::fs::read(fixture("unisonshift.pac")).unwrap();
        let orig_pac = parse_pac(&orig).unwrap();
        assert_eq!(
            entry_bytes(&rebuilt, &pac2.entries[2]).unwrap(),
            entry_bytes(&orig, &orig_pac.entries[2]).unwrap()
        );
    }
}
