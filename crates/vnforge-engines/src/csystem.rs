//! Cyberworks "C,system" engine adapter (`Arc00`–`Arc09.dat`).
//!
//! Port of arcusmaximus/CSystemTools (MIT) — `ArchiveReader.cs`,
//! `ArchiveWriter.cs`, `ArchiveEntry.cs`, `Bcd.cs`, `BcdCompression.cs`,
//! `LzssStream.cs` (Okumura LZSS, LSB-first flags, window 0x1000, fill
//! 0x00, threshold 2 ⇒ count = len + 3) — plus the ShSystem script text
//! extraction from arcusmaximus/VNTranslationTools
//! (`Scripts/ShSystem/ShSystemDisassembler.cs`): text strings are the 5th
//! argument of script-call 0x33 string literals (SJIS, `\n`-escaped, with an
//! optional `name\r\n` prefix).
//!
//! Archive layout:
//! ```text
//! INDEX .dat:   BCD(8)-encoded uncompressed size, BCD(8) compressed size,
//!               then LZSS-compressed entry records (see below)
//! CONTENT .dat: raw entry payloads, LZSS-compressed for types b/c/e/n/o/p
//! entry record: version i32 · id i32 · uncompressed size i32 · compressed
//!               size i32 · offset i32 (into the content file) · type u8 ·
//!               subtype u8 · -1 i32 · [u8 content-archive-index when
//!               version > 0x16]
//! BCD: 8 bytes, one decimal digit per byte (value d stored as d ^ 0x7F,
//!       0xFF for an unwritten leading zero — `Bcd.Read` adds 0 for 0xFF)
//! ```
//! The content files for an index `ArcNN.dat` are the sibling
//! `Arc{NN+3}[a-z]?.dat` files in the same directory (README pairing:
//! Arc01→Arc04 scenarios, Arc02→Arc05/05a/05b images, Arc03→Arc06 audio,
//! Arc07→Arc08). Missing content files surface as a typed engine error
//! naming the pairing.
//!
//! Entry naming on unpack: `{id:06}.{type}{subtype}` (the reference's
//! `GetRawFileName`); type-`b` images are extracted raw (the CSystemImage
//! PNG conversion is an asset codec, out of the adapter contract — the
//! reference's own audio OGGs are extracted as-is the same way).
//!
//! Repack: empty translation map ⇒ the index file is copied byte-for-byte.
//! Translated rebuild: `.a0` scripts whose text changed are re-compiled
//! (same-size string splices — see `shsystem.rs`), re-compressed with our
//! greedy LZSS, the index records rebuilt and BCD-re-packed; every other
//! entry's stored bytes are copied verbatim into the rebuilt content file.

use std::path::{Path, PathBuf};

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

use crate::shsystem::{self, ShsScript};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

// ---------------------------------------------------------------------------
// BCD size encoding (Bcd.cs)
// ---------------------------------------------------------------------------

fn bcd_read(data: &[u8], pos: usize) -> Result<i64> {
    let mut value: i64 = 0;
    for i in 0..8 {
        let b = *data
            .get(pos + i)
            .ok_or_else(|| bad(pos as u64, "BCD digits", "EOF"))?;
        value *= 10;
        if b != 0xFF {
            value += i64::from(b ^ 0x7F);
        }
    }
    Ok(value)
}

fn bcd_write(out: &mut Vec<u8>, value: i64) {
    let mut v = value.max(0);
    let mut digits = [0u8; 8];
    for i in (0..8).rev() {
        let rem = v % 10;
        digits[i] = if rem != 0 { (rem as u8) ^ 0x7F } else { 0xFF };
        v /= 10;
    }
    out.extend_from_slice(&digits);
}

// ---------------------------------------------------------------------------
// LZSS (LzssStream.cs: LSB-first flags, N=0x1000, FILL=0, F=18, THRESHOLD=2)
// ---------------------------------------------------------------------------

const LZSS_N: usize = 0x1000;
const LZSS_F: usize = 18;
const LZSS_THRESHOLD: usize = 2;

fn lzss_unpack(input: &[u8], expected: usize) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(expected);
    let mut frame = vec![0u8; LZSS_N];
    let mut r = LZSS_N - LZSS_F;
    let mut pos = 0usize;
    let mut flags = 0u32;
    loop {
        if out.len() >= expected {
            break;
        }
        flags >>= 1;
        if flags & 0x100 == 0 {
            let Some(&c) = input.get(pos) else { break };
            pos += 1;
            flags = u32::from(c) | 0xFF00;
        }
        if flags & 1 != 0 {
            let Some(&c) = input.get(pos) else { break };
            pos += 1;
            out.push(c);
            frame[r] = c;
            r = (r + 1) & (LZSS_N - 1);
        } else {
            let Some(&lo) = input.get(pos) else { break };
            let Some(&hi) = input.get(pos + 1) else { break };
            pos += 2;
            let position = (usize::from(hi & 0xF0) << 4) | usize::from(lo);
            let count = usize::from(hi & 0x0F) + LZSS_THRESHOLD + 1;
            for k in 0..count {
                if out.len() >= expected {
                    break;
                }
                let c = frame[(position + k) & (LZSS_N - 1)];
                out.push(c);
                frame[r] = c;
                r = (r + 1) & (LZSS_N - 1);
            }
        }
    }
    if out.len() != expected {
        return Err(VnforgeError::engine(
            "csystem",
            format!("LZSS decoded {} bytes, expected {expected}", out.len()),
        ));
    }
    Ok(out)
}

/// Greedy LZSS compressor matching the reference decoder (any valid stream
/// decodes — this is the inverse encoder, not a byte-matching port).
fn lzss_pack(data: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(data.len() + data.len() / 8 + 1);
    let mut frame = vec![0u8; LZSS_N];
    let mut r = LZSS_N - LZSS_F;
    let mut i = 0usize;
    let mut flags: u32 = 0;
    let mut flag_count = 0u8;
    let mut flag_pos = out.len();
    out.push(0); // placeholder for the flag byte
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_pos = 0usize;
        if i + LZSS_THRESHOLD + 1 <= data.len() {
            // Search ring positions whose span never touches the write
            // head r: crossing r reads bytes the copy itself writes (the
            // classic LZSS self-overlap trap — the decoder's frame mutates
            // during the copy, so the encoder must not look past r).
            let max_len = (LZSS_F - 1).min(data.len() - i);
            for start in 0..LZSS_N {
                if start == r {
                    continue;
                }
                let dist = (r + LZSS_N - start) % LZSS_N; // forward distance to r
                if dist == 0 {
                    continue;
                }
                let limit = max_len.min(dist).min(LZSS_F - 1);
                let mut l = 0usize;
                while l < limit && frame[(start + l) & (LZSS_N - 1)] == data[i + l] {
                    l += 1;
                }
                if l > best_len + LZSS_THRESHOLD {
                    best_len = l - LZSS_THRESHOLD - 1; // stored nibble
                    best_pos = start;
                }
            }
        }
        if best_len > 0 {
            // match: flag 0, 12-bit absolute ring position + 4-bit len
            let nibble_len = best_len.min(15);
            flags |= 0 << flag_count; // bit already 0
            flag_count += 1;
            let lo = (best_pos & 0xFF) as u8;
            let hi = (((best_pos >> 8) as u8) << 4) | ((nibble_len as u8) & 0x0F);
            out.push(lo);
            out.push(hi);
            // copy the match into the ring
            for _k in 0..(nibble_len as usize + LZSS_THRESHOLD + 1) {
                if i >= data.len() {
                    break;
                }
                frame[r] = data[i];
                i += 1;
                r = (r + 1) & (LZSS_N - 1);
            }
        } else {
            flags |= 1 << flag_count;
            flag_count += 1;
            out.push(data[i]);
            frame[r] = data[i];
            i += 1;
            r = (r + 1) & (LZSS_N - 1);
        }
        if flag_count == 8 {
            out[flag_pos] = flags as u8;
            flag_count = 0;
            flags = 0;
            flag_pos = out.len();
            out.push(0);
        }
    }
    if flag_count > 0 {
        out[flag_pos] = flags as u8;
    } else {
        out.pop(); // unused trailing flag placeholder
    }
    out
}

// ---------------------------------------------------------------------------
// Index archive
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct CsysEntry {
    version: i32,
    id: i32,
    uncompressed_size: u32,
    compressed_size: u32,
    offset: u32,
    kind: u8,    // `type` char
    subtype: u8, // `subType` char
    content_archive_index: u8,
}

impl CsysEntry {
    fn record_len(&self) -> usize {
        // 20 fixed ints + type + subtype + -1 + optional content index.
        if self.version > 0x16 {
            27
        } else {
            26
        }
    }

    /// `{id:06}.{type}{subtype}` — the reference `GetRawFileName`.
    fn name(&self) -> String {
        format!(
            "{:06}.{}{}",
            self.id, self.kind as char, self.subtype as char
        )
    }

    fn is_compressed_type(&self) -> bool {
        matches!(self.kind, b'b' | b'c' | b'e' | b'n' | b'o' | b'p')
    }
}

#[derive(Debug)]
struct CsysIndex {
    entries: Vec<CsysEntry>,
}

fn parse_index(data: &[u8]) -> Result<CsysIndex> {
    if data.len() < 16 {
        return Err(bad(0, "BCD index header", "short file"));
    }
    let uncompressed_size = bcd_read(data, 0)?;
    let compressed_size = bcd_read(data, 8)?;
    if uncompressed_size <= 0 || compressed_size <= 0 {
        return Err(bad(0, "positive BCD sizes", "negative/zero"));
    }
    if 16 + compressed_size as usize > data.len() {
        return Err(bad(8, "compressed index within file", "out of bounds"));
    }
    let index = lzss_unpack(
        &data[16..16 + compressed_size as usize],
        uncompressed_size as usize,
    )?;
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= index.len() {
        let mut e = CsysEntry {
            version: i32::from_le_bytes(index[pos..pos + 4].try_into().unwrap()),
            id: i32::from_le_bytes(index[pos + 4..pos + 8].try_into().unwrap()),
            uncompressed_size: u32::from_le_bytes(index[pos + 8..pos + 12].try_into().unwrap()),
            compressed_size: u32::from_le_bytes(index[pos + 12..pos + 16].try_into().unwrap()),
            offset: u32::from_le_bytes(index[pos + 16..pos + 20].try_into().unwrap()),
            kind: index[pos + 20],
            subtype: index[pos + 21],
            content_archive_index: 0,
        };
        pos += 26;
        if e.version > 0x16 {
            let Some(&cai) = index.get(pos) else {
                return Err(bad(pos as u64, "content archive index", "EOF"));
            };
            e.content_archive_index = cai;
            pos += 1;
        }
        entries.push(e);
    }
    if entries.is_empty() {
        return Err(bad(0, "at least one entry", "empty"));
    }
    Ok(CsysIndex { entries })
}

fn write_index(entries: &[CsysEntry]) -> Vec<u8> {
    let mut raw = Vec::new();
    for e in entries {
        raw.extend_from_slice(&e.version.to_le_bytes());
        raw.extend_from_slice(&e.id.to_le_bytes());
        raw.extend_from_slice(&e.uncompressed_size.to_le_bytes());
        raw.extend_from_slice(&e.compressed_size.to_le_bytes());
        raw.extend_from_slice(&e.offset.to_le_bytes());
        raw.push(e.kind);
        raw.push(e.subtype);
        raw.extend_from_slice(&(-1i32).to_le_bytes());
        if e.version > 0x16 {
            raw.push(e.content_archive_index);
        }
    }
    let compressed = lzss_pack(&raw);
    let mut out = Vec::with_capacity(16 + compressed.len());
    bcd_write(&mut out, raw.len() as i64);
    bcd_write(&mut out, compressed.len() as i64);
    out.extend_from_slice(&compressed);
    out
}

// ---------------------------------------------------------------------------
// Content files
// ---------------------------------------------------------------------------

/// Content files for an index `ArcNN.dat`: sibling `Arc{NN+3}[a-z]?.dat`,
/// sorted (plain name before lettered variants).
fn content_candidates(index_path: &Path) -> Result<Vec<PathBuf>> {
    let stem = index_path
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(|| VnforgeError::engine("csystem", "index file has no name"))?;
    let digits = stem
        .strip_prefix("Arc")
        .ok_or_else(|| VnforgeError::engine("csystem", "index file is not an ArcNN.dat"))?;
    let num: u32 = digits
        .parse()
        .map_err(|_| VnforgeError::engine("csystem", format!("bad Arc number {digits}")))?;
    let content_num = num + 3;
    let dir = index_path.parent().unwrap_or_else(|| Path::new("."));
    let mut out = Vec::new();
    // plain Arc{NN+3}.dat first, then lettered variants a..z in order
    let plain = dir.join(format!("Arc{content_num:02}.dat"));
    if plain.exists() {
        out.push(plain);
    }
    for letter in b'a'..=b'z' {
        let p = dir.join(format!("Arc{content_num:02}{}.dat", letter as char));
        if p.exists() {
            out.push(p);
        }
    }
    Ok(out)
}

fn entry_payload(contents: &[Vec<u8>], e: &CsysEntry) -> Result<Vec<u8>> {
    let file = contents
        .get(e.content_archive_index as usize)
        .ok_or_else(|| {
            VnforgeError::engine(
                "csystem",
                format!(
                    "entry {} references content archive {} ({} available)",
                    e.name(),
                    e.content_archive_index,
                    contents.len()
                ),
            )
        })?;
    let start = e.offset as usize;
    let end = start + e.compressed_size as usize;
    let stored = file.get(start..end).ok_or_else(|| {
        bad(
            e.offset as u64,
            "entry within content file",
            "out of bounds",
        )
    })?;
    if e.compressed_size == e.uncompressed_size {
        Ok(stored.to_vec())
    } else {
        lzss_unpack(stored, e.uncompressed_size as usize)
    }
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

pub struct CsystemAdapter;

impl EngineAdapter for CsystemAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "csystem"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("same-size text splices only"),
            extract_text: Support::Full,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // The index .dat is BCD-headered (first byte 0xFF/0xNN^0x7F); use
        // the ArcNN.dat filename convention like the reference tool.
        let name = path.file_name().and_then(|n| n.to_str())?;
        if name.starts_with("Arc") && name.ends_with(".dat") {
            let stem = &name[3..name.len() - 4];
            if !stem.is_empty() && stem.chars().all(|c| c.is_ascii_digit()) {
                return Some(Detection::heuristic(
                    "csystem",
                    0.4,
                    vec![format!("`{name}` Arc-index naming convention")],
                ));
            }
        }
        None
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let index_data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let index = parse_index(&index_data)?;
        let content_paths = content_candidates(input)?;
        if content_paths.is_empty() {
            return Err(VnforgeError::engine(
                "csystem",
                format!(
                    "no content archives found beside {} (expected Arc{:02}.dat siblings)",
                    input.display(),
                    4
                ),
            ));
        }
        let contents: Vec<Vec<u8>> = content_paths
            .iter()
            .map(|p| std::fs::read(p).map_err(|e| VnforgeError::io(p, e)))
            .collect::<Result<_>>()?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &index.entries {
            let payload = entry_payload(&contents, e)?;
            let name = e.name();
            write_entry(output_dir, &name, &payload)?;
            files += 1;
            total_bytes += payload.len() as u64;
            names.push(name);
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: names,
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let index_data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let index = parse_index(&index_data)?;
        let content_paths = content_candidates(input)?;
        let contents: Vec<Vec<u8>> = content_paths
            .iter()
            .map(|p| std::fs::read(p).map_err(|e| VnforgeError::io(p, e)))
            .collect::<Result<_>>()?;
        let mut out = Vec::new();
        for e in &index.entries {
            let name = e.name();
            if !name.ends_with(".a0") {
                continue;
            }
            let payload = entry_payload(&contents, e)?;
            if let Ok(script) = shsystem::parse(&payload) {
                shsystem::text_entries(&name, &script, &mut out);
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
        let index_data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &index_data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let index = parse_index(&index_data)?;
        let content_paths = content_candidates(input)?;
        let contents: Vec<Vec<u8>> = content_paths
            .iter()
            .map(|p| std::fs::read(p).map_err(|e| VnforgeError::io(p, e)))
            .collect::<Result<_>>()?;
        // Rebuild: one content file (`Arc{NN+3}.dat` beside the OUTPUT index,
        // per the engine pairing); every entry re-pointed at archive 0 —
        // exactly what the reference writer does for normal archive sizes.
        // Unchanged entries keep their stored bytes verbatim; changed `.a0`
        // scripts are re-compiled; compressed types are re-compressed.
        let mut new_entries: Vec<CsysEntry> = Vec::with_capacity(index.entries.len());
        let mut new_content: Vec<u8> = Vec::new();
        let mut any_patched = false;
        for e in &index.entries {
            let payload = entry_payload(&contents, e)?;
            let mut entry = e.clone();
            let name = e.name();
            // `.a0` scripts: patch (errors propagate — same-size
            // limitations are typed), else keep the original stored bytes.
            let (stored, logical) = if name.ends_with(".a0") {
                let patched = match shsystem::parse(&payload) {
                    Ok(script) => shsystem::patch(&payload, &script, &name, translations)?,
                    Err(reason) => {
                        tracing::warn!(entry = %name, reason = %reason, "csystem: script skipped");
                        payload.clone()
                    }
                };
                if patched != payload {
                    any_patched = true;
                    let logical = patched.len() as u32;
                    (re_store(e, &patched), logical)
                } else {
                    (original_stored(e, &contents), e.uncompressed_size)
                }
            } else {
                (original_stored(e, &contents), e.uncompressed_size)
            };
            entry.offset = new_content.len() as u32;
            entry.compressed_size = stored.len() as u32;
            entry.uncompressed_size = logical;
            entry.content_archive_index = 0;
            new_content.extend_from_slice(&stored);
            new_entries.push(entry);
        }
        if !any_patched {
            std::fs::write(output, &index_data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let rebuilt_index = write_index(&new_entries);
        std::fs::write(output, rebuilt_index).map_err(|e| VnforgeError::io(output, e))?;
        // Content file beside the output: `Arc{NN+3}.dat`.
        let out_stem = output
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| VnforgeError::engine("csystem", "output has no Arc name"))?;
        let num: u32 = out_stem
            .strip_prefix("Arc")
            .and_then(|d| d.parse().ok())
            .ok_or_else(|| VnforgeError::engine("csystem", "output is not an ArcNN.dat"))?;
        let content_out = output
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("Arc{:02}.dat", num + 3));
        std::fs::write(&content_out, &new_content)
            .map_err(|e| VnforgeError::io(&content_out, e))?;
        Ok(())
    }
}

/// The entry's original stored bytes (compressed or raw — verbatim copy).
fn original_stored(e: &CsysEntry, contents: &[Vec<u8>]) -> Vec<u8> {
    contents
        .get(e.content_archive_index as usize)
        .and_then(|f| f.get(e.offset as usize..(e.offset + e.compressed_size) as usize))
        .map(|s| s.to_vec())
        .unwrap_or_default()
}

/// Re-store a changed payload: LZSS for compressed types, raw otherwise.
fn re_store(e: &CsysEntry, payload: &[u8]) -> Vec<u8> {
    if e.is_compressed_type() {
        lzss_pack(payload)
    } else {
        payload.to_vec()
    }
}

/// Whether the entry's decoded payload equals the stored bytes — i.e. the
/// entry is stored raw (`compressed == uncompressed`) and untouched.
fn entry_is_verbatim(e: &CsysEntry, payload: &[u8], _contents: &[Vec<u8>]) -> bool {
    e.compressed_size == e.uncompressed_size && e.compressed_size as usize == payload.len()
}

#[allow(dead_code)]
fn parse_shs(payload: &[u8]) -> Result<ShsScript> {
    shsystem::parse(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vnforge_core::TextEncoding;

    fn fixture_dir() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures")
    }

    fn index() -> std::path::PathBuf {
        fixture_dir().join("Arc01.dat")
    }

    #[test]
    fn unpack_entries() {
        let dir = tempfile::tempdir().unwrap();
        let rep = CsystemAdapter.unpack(&index(), dir.path()).unwrap();
        assert_eq!(rep.files, 4);
        let a0 = std::fs::read(dir.path().join("000001.a0")).unwrap();
        assert!(a0.starts_with(b"SHSysSC"));
        let raw = std::fs::read(dir.path().join("000002.e0")).unwrap();
        assert!(raw.starts_with(b"raw-payload-2"));
        let comp = std::fs::read(dir.path().join("000003.c0")).unwrap();
        assert!(comp.starts_with(b"compressed-text\x00"));
        let a0b = std::fs::read(dir.path().join("000004.a0")).unwrap();
        assert!(a0b.starts_with(b"SHSysSC"));
    }

    #[test]
    fn text_extraction_finds_script_strings() {
        let entries = CsystemAdapter.extract_text(&index()).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.source.contains("主人公") || e.source.contains("タイトル")),
            "got {:?}",
            entries.iter().map(|e| e.source.clone()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("Arc01.dat");
        CsystemAdapter
            .repack(&index(), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(std::fs::read(index()).unwrap(), std::fs::read(out).unwrap());
    }

    #[test]
    fn translated_repack_produces_loadable_index() {
        // Same-SJIS-length translations (the patch layer is same-size
        // splices — longer text is a typed error, not a silent skip).
        let swap = "同じ長さの翻訳文です。";
        let entries = CsystemAdapter.extract_text(&index()).unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            let enc_len = TextEncoding::ShiftJis.encode(&e.source).len();
            let mut swap_full =
                swap.repeat(enc_len / TextEncoding::ShiftJis.encode(swap).len() + 1);
            while TextEncoding::ShiftJis.encode(&swap_full).len() > enc_len {
                swap_full.pop();
            }
            while TextEncoding::ShiftJis.encode(&swap_full).len() < enc_len {
                swap_full.push('。');
            }
            map.insert(e.id.clone(), swap_full);
        }
        // Copy the fixture pair into a temp dir so the rebuild can rewrite
        // the sibling content archive.
        let dir = tempfile::tempdir().unwrap();
        std::fs::copy(
            fixture_dir().join("Arc01.dat"),
            dir.path().join("Arc01.dat"),
        )
        .unwrap();
        std::fs::copy(
            fixture_dir().join("Arc04.dat"),
            dir.path().join("Arc04.dat"),
        )
        .unwrap();
        let out = dir.path().join("Arc01.dat");
        CsystemAdapter.repack(&out, &map, &out).unwrap();
        let entries2 = CsystemAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            let expect: String = map.get(&a.id).cloned().unwrap();
            assert_eq!(b.source, expect, "id {}", a.id);
        }
        // the whole archive still unpacks
        let rep = CsystemAdapter
            .unpack(&out, dir.path().join("u").as_path())
            .unwrap();
        assert_eq!(rep.files, 4);
    }

    #[test]
    fn bcd_roundtrip_matches_reference() {
        // Bcd.Write(1234) → digits bcd[8] with 0xFF leading zeros.
        let mut out = Vec::new();
        bcd_write(&mut out, 1234);
        assert_eq!(out.len(), 8);
        assert_eq!(bcd_read(&out, 0).unwrap(), 1234);
        // Reference quirk: digit 0 encodes as 0xFF which reads back as 0.
        let mut big = Vec::new();
        bcd_write(&mut big, 1_000_000);
        assert_eq!(bcd_read(&big, 0).unwrap(), 1_000_000);
    }

    #[test]
    fn lzss_roundtrip() {
        let data =
            b"AAAAAAAAAAAAAAAAAAAAAAAA compressed payload with repetition repetition repetition";
        let packed = lzss_pack(data);
        let unpacked = lzss_unpack(&packed, data.len()).unwrap();
        assert_eq!(unpacked, data);
    }
}
