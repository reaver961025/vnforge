//! GXC engine (GSC; 仁義なき乙女) `.sce` script adapter.
//!
//! Port of Karaik/GXC_engine_tools: `sce_common.py` for the CRPT page
//! cipher and `script/gsce_common.py` + `script/sections/textpool.py`
//! for the decrypted GSCE layout.
//!
//! CRPT container (version 0x00030001):
//! ```text
//! 0x00 "CRPT" · 0x04 version u32 · 0x08 stored_length u32 (of the
//!      decrypted payload; the on-disk payload is zero-padded to a
//!      0x400 page multiple) · 0x0C..0x1F reserved
//! 0x20 encrypted pages of 0x400 bytes:
//!      key = 256 bytes from an MSVC rand LCG (seed 0x915354A9,
//!      state = state*0x41C64E6D + 0x3039), little-endian state bytes
//!      cipher[0x2C]  = plain[0]
//!      cipher[idx]   = plain[pos] ^ plain[pos-1], idx starting at 67
//!                      and stepping +23 mod 0x400 (covers every slot
//!                      except 0x2C — 23 and 1024 are coprime)
//!      plain[0..0x100] ^= key (version 0x00030001 only)
//! ```
//!
//! Decrypted GSCE (trimmed to stored_length):
//! ```text
//! 0x00 "GSCE" · 0x08 encoding_flag u16 (1 = UTF-16LE, 2 = Shift-JIS)
//! 0x0C skip_count · 0x1C text_span u32 (text-pool byte size)
//! 0x100 skip_count × skip block (288 bytes SJIS / 544 UTF-16)
//! …    opaque tables/structs
//! len-text_span … text pool: { id i32 (>=0) | len u32 (>0) | bytes }
//!      where len is BYTES for SJIS and UTF-16 code units ×2 for
//!      UTF-16; an id < 0 or len == 0 marker ends the entry list and
//!      any remaining span bytes are an opaque tail kept verbatim.
//! ```
//! Text ids are the pool entry ids (stable across repacks — they are
//! stored in the file). Repack: decrypt → rebuild translated pool
//! entries (same encoding) → patch `text_span` → keep header, skip
//! blocks, pre-pool body and tail verbatim → pad to pages → re-encrypt
//! → update the CRPT stored length (the reference `encrypt_file`
//! workflow). The opcode/struct semantics are explicitly
//! reverse-engineering-in-progress upstream and are NOT interpreted.

use std::path::Path;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, EngineId, Result, TextEncoding, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MAGIC: &[u8; 4] = b"CRPT";
const PAGE_SIZE: usize = 0x400;
const VERSION_030001: u32 = 0x0003_0001;
const GSCE_MAGIC: &[u8; 4] = b"GSCE";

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

/// The 256-byte LCG keystream (sce_common `_build_key`).
fn lcg_key() -> [u8; 256] {
    let mut state: u32 = 0x9153_54A9;
    let mut out = [0u8; 256];
    for chunk in out.chunks_exact_mut(4) {
        chunk.copy_from_slice(&state.to_le_bytes());
        state = state
            .wrapping_mul(0x41C6_4E6D)
            .wrapping_add(0x3039);
    }
    out
}

/// One page of the CRPT cipher. The reference has two distinct walks
/// (`_encrypt_page` / `_decrypt_page`): encrypt diffuses the keyed
/// plain OUT into the cipher slots, decrypt accumulates the plain back
/// FROM them.
fn page_transform(page: &mut [u8], version: u32, encrypt: bool) {
    debug_assert_eq!(page.len(), PAGE_SIZE);
    let key = lcg_key();
    let mut buf = [0u8; PAGE_SIZE];
    if encrypt {
        // plain -> keyed plain
        buf.copy_from_slice(page);
        if version == VERSION_030001 {
            for (p, k) in buf.iter_mut().take(256).zip(key.iter()) {
                *p ^= k;
            }
        }
        let mut cipher = [0u8; PAGE_SIZE];
        cipher[0x2C] = buf[0];
        let mut idx = 67usize;
        for pos in 1..PAGE_SIZE {
            cipher[idx] = buf[pos] ^ buf[pos - 1];
            idx = (idx + 23) & 0x3FF;
        }
        page.copy_from_slice(&cipher);
    } else {
        buf[0] = page[0x2C];
        let mut idx = 67usize;
        for pos in 1..PAGE_SIZE {
            buf[pos] = buf[pos - 1] ^ page[idx];
            idx = (idx + 23) & 0x3FF;
        }
        if version == VERSION_030001 {
            for (p, k) in buf.iter_mut().take(256).zip(key.iter()) {
                *p ^= k;
            }
        }
        page.copy_from_slice(&buf);
    }
}

#[derive(Debug)]
struct Crpt {
    version: u32,
    /// Decrypted, trimmed payload.
    plain: Vec<u8>,
    header: [u8; 0x20],
}

fn parse_crpt(data: &[u8]) -> Result<Crpt> {
    if data.len() < 0x20 || &data[..4] != MAGIC {
        return Err(bad(0, "CRPT magic", "other bytes"));
    }
    let version = le32(data, 4)?;
    let stored_len = le32(data, 8)? as usize;
    let payload = &data[0x20..];
    if payload.len() % PAGE_SIZE != 0 {
        return Err(bad(
            0x20,
            &format!("payload of {PAGE_SIZE}-byte pages"),
            &format!("{} bytes", payload.len()),
        ));
    }
    let mut plain = payload.to_vec();
    for page in plain.chunks_exact_mut(PAGE_SIZE) {
        page_transform(page, version, false);
    }
    if stored_len == 0 || stored_len > plain.len() {
        return Err(bad(
            8,
            "stored length within the decrypted payload",
            &stored_len.to_string(),
        ));
    }
    plain.truncate(stored_len);
    let mut header = [0u8; 0x20];
    header.copy_from_slice(&data[..0x20]);
    Ok(Crpt {
        version,
        plain,
        header,
    })
}

/// GSCE header view over the decrypted payload.
struct Gsce<'a> {
    data: &'a [u8],
    encoding: u16,
    text_span: usize,
}

fn parse_gsce(data: &[u8]) -> Result<Gsce<'_>> {
    if data.len() < 0x100 || &data[..4] != GSCE_MAGIC {
        return Err(bad(0, "GSCE magic (decrypted payload)", "other bytes"));
    }
    let encoding = le16(data, 8)?;
    if encoding != 1 && encoding != 2 {
        return Err(bad(8, "encoding flag 1 (UTF-16) or 2 (SJIS)", &encoding.to_string()));
    }
    let text_span = le32(data, 0x1C)? as usize;
    if text_span == 0 || text_span > data.len() {
        return Err(bad(0x1C, "text span within the payload", "out of bounds"));
    }
    Ok(Gsce {
        data,
        encoding,
        text_span,
    })
}

#[derive(Debug, Clone)]
struct PoolEntry {
    id: i32,
    /// Byte offset + byte length of the string data.
    str_at: usize,
    str_len: usize,
}

/// Parse the pool; `tail` receives the span bytes after the last valid
/// entry (kept verbatim on repack).
fn parse_pool(g: &Gsce) -> Result<(Vec<PoolEntry>, usize)> {
    let pool_start = g.data.len() - g.text_span;
    let limit = g.data.len();
    let mut entries = Vec::new();
    let mut pos = pool_start;
    while pos + 8 <= limit {
        let id = le32(g.data, pos)? as i32;
        let len = le32(g.data, pos + 4)?;
        if id < 0 || len == 0 {
            break;
        }
        let byte_len = if g.encoding == 1 {
            len as usize * 2
        } else {
            len as usize
        };
        if pos + 8 + byte_len > limit {
            break;
        }
        entries.push(PoolEntry {
            id,
            str_at: pos + 8,
            str_len: byte_len,
        });
        pos += 8 + byte_len;
    }
    let tail_start = entries
        .last()
        .map(|e| e.str_at + e.str_len)
        .unwrap_or(pool_start);
    Ok((entries, tail_start))
}

/// `TextEncoding::Utf16Le::encode` currently produces UTF-8 (an
/// `encoding_rs::Encoding::encode` quirk for the UTF-16 variants that
/// `vnforge-core` delegates to) — encode UTF-16LE locally instead.
/// Reported; core is intentionally not touched from this engine pass.
fn encode_utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn entry_text(g: &Gsce, e: &PoolEntry) -> TextEntry {
    let bytes = &g.data[e.str_at..e.str_at + e.str_len];
    let encoding = if g.encoding == 1 {
        TextEncoding::Utf16Le
    } else {
        TextEncoding::ShiftJis
    };
    TextEntry {
        id: e.id.to_string(),
        source: encoding.decode(bytes),
        context: Some(format!(
            "pool id {} ({} bytes, {})",
            e.id,
            e.str_len,
            if g.encoding == 1 { "UTF-16LE" } else { "Shift-JIS" }
        )),
        encoding,
    }
}

/// Rebuild the payload with translated pool entries.
fn rebuild_gsce(g: &Gsce, entries: &[PoolEntry], tail_start: usize, translations: &TranslationMap) -> Result<Vec<u8>> {
    let encoding = if g.encoding == 1 {
        TextEncoding::Utf16Le
    } else {
        TextEncoding::ShiftJis
    };
    let mut pool = Vec::with_capacity(g.text_span);
    for e in entries {
        let tr = translations.get(&e.id.to_string());
        let bytes = match tr {
            Some(t) => {
                let encoded = if g.encoding == 1 {
                    encode_utf16le(t)
                } else {
                    encoding.encode(t)
                };
                if encoded.len() > 0xFFFF {
                    return Err(VnforgeError::engine(
                        "gxc",
                        format!(
                            "translation for pool id {} needs {} bytes; the \
                             pool length field is u32 but the reference caps \
                             strings far below this",
                            e.id,
                            encoded.len()
                        ),
                    ));
                }
                encoded
            }
            None => g.data[e.str_at..e.str_at + e.str_len].to_vec(),
        };
        let field_len: u32 = if g.encoding == 1 {
            (bytes.len() / 2) as u32
        } else {
            bytes.len() as u32
        };
        pool.extend_from_slice(&(e.id as u32).to_le_bytes());
        pool.extend_from_slice(&field_len.to_le_bytes());
        pool.extend_from_slice(&bytes);
    }
    // Opaque tail (invalid marker + any padding inside the span).
    pool.extend_from_slice(&g.data[tail_start..g.data.len()]);
    // Assemble: everything before the pool verbatim, new pool, patched
    // text_span in the header copy.
    let pool_start = g.data.len() - g.text_span;
    let mut out = Vec::with_capacity(pool_start + pool.len());
    out.extend_from_slice(&g.data[..pool_start]);
    out.extend_from_slice(&pool);
    // header patch: text_span at 0x1C
    let span = pool.len() as u32;
    out[0x1C..0x20].copy_from_slice(&span.to_le_bytes());
    Ok(out)
}

/// CRPT writer (the reference `encrypt_file` layout): header with the
/// new stored length, pages re-encrypted.
fn write_crpt(header: &[u8; 0x20], version: u32, plain: &[u8]) -> Vec<u8> {
    let pages = plain.len().div_ceil(PAGE_SIZE);
    let padded_len = pages * PAGE_SIZE;
    let mut padded = vec![0u8; padded_len];
    padded[..plain.len()].copy_from_slice(plain);
    let mut out = Vec::with_capacity(0x20 + padded_len);
    out.extend_from_slice(header);
    out[4..8].copy_from_slice(&version.to_le_bytes());
    out[8..12].copy_from_slice(&(plain.len() as u32).to_le_bytes());
    for page in padded.chunks_exact_mut(PAGE_SIZE) {
        page_transform(page, version, true);
        out.extend_from_slice(page);
    }
    out
}

pub struct GxcAdapter;

impl EngineAdapter for GxcAdapter {
    fn id(&self) -> EngineId {
        "gxc"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == MAGIC {
            return Some(Detection::certain(
                "gxc",
                vec!["magic `CRPT` at offset 0".into()],
            ));
        }
        if path.extension().and_then(|e| e.to_str()) == Some("sce") {
            return Some(Detection::heuristic(
                "gxc",
                0.2,
                vec!["`.sce` GSC script naming (CRPT layout validated on parse)".into()],
            ));
        }
        None
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let crpt = parse_crpt(&data)?;
        // Validate the decrypted payload is a GSCE script before writing.
        parse_gsce(&crpt.plain)?;
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("script.sce");
        let out_name = format!("{}.dec.bin", name);
        write_entry(output_dir, &out_name, &crpt.plain)?;
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 1,
            total_bytes: crpt.plain.len() as u64,
            entry_names: vec![out_name],
        })
    }

    fn extract_text(&self, input: &Path) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let crpt = parse_crpt(&data)?;
        let g = parse_gsce(&crpt.plain)?;
        let (entries, _) = parse_pool(&g)?;
        Ok(entries.iter().map(|e| entry_text(&g, e)).collect())
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let crpt = parse_crpt(&data)?;
        let g = parse_gsce(&crpt.plain)?;
        let (entries, tail_start) = parse_pool(&g)?;
        let plain = rebuild_gsce(&g, &entries, tail_start, translations)?;
        let out = write_crpt(&crpt.header, crpt.version, &plain);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn fixture(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn parse_and_decrypt() {
        let data = std::fs::read(fixture("gxc.sce")).unwrap();
        let crpt = parse_crpt(&data).unwrap();
        assert_eq!(crpt.version, VERSION_030001);
        let g = parse_gsce(&crpt.plain).unwrap();
        assert_eq!(g.encoding, 2);
        // header survives decryption
        assert!(crpt.plain.starts_with(b"GSCE"));
        assert!(crpt.plain[0xE8..0xEC] == *b"1.00");
        let (entries, tail_start) = parse_pool(&g).unwrap();
        assert_eq!(entries.len(), 4);
        // the invalid marker (-1, 0) + 4-byte tail is kept verbatim
        let pool_start = crpt.plain.len() - g.text_span;
        let consumed: usize = entries.iter().map(|e| 8 + e.str_len).sum();
        assert_eq!(tail_start, pool_start + consumed);
        assert_eq!(&crpt.plain[tail_start..tail_start + 8], &{
            let mut v = vec![(-1i32).to_le_bytes(), 0u32.to_le_bytes()];
            v.concat()
        }[..]);
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("gxc.sce")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_crpt(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { offset: 0, .. }));
    }

    #[test]
    fn bad_page_count_errors_typed() {
        let data = std::fs::read(fixture("gxc.sce")).unwrap();
        let mut bad_data = data.clone();
        bad_data.push(0); // payload no longer page-aligned
        let err = parse_crpt(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err:?}");
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = GxcAdapter.extract_text(&fixture("gxc.sce")).unwrap();
        let sources: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"仁義なき乙女、はじまりの街。"));
        assert!(sources.contains(&"「今日も平和だね」と彼女が笑う。"));
        assert!(sources.contains(&"選択肢：助太刀する"));
        // ids are the stored pool ids
        assert!(entries.iter().any(|e| e.id == "3" && e.source == "選択肢：様子を見る"));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.sce");
        GxcAdapter
            .repack(&fixture("gxc.sce"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("gxc.sce")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn rebuild_translates_and_reloads() {
        let mut map = TranslationMap::new();
        map.insert("0".into(), "はじまりの町で、仁義が燃える。".into());
        map.insert("2".into(), "選択肢：助太刀を申し出る".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.sce");
        GxcAdapter
            .repack(&fixture("gxc.sce"), &map, &out)
            .unwrap();
        // Reload: decrypts and re-parses through the same pipeline.
        let entries = GxcAdapter.extract_text(&out).unwrap();
        let sources: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"はじまりの町で、仁義が燃える。"));
        assert!(sources.contains(&"選択肢：助太刀を申し出る"));
        assert!(sources.contains(&"「今日も平和だね」と彼女が笑う。"));
        assert!(sources.contains(&"選択肢：様子を見る"));
        // untranslated ids keep their pool ids
        assert!(entries.iter().any(|e| e.id == "1"));
        // opaque tail still present after the rebuilt pool
        let data = std::fs::read(&out).unwrap();
        let crpt = parse_crpt(&data).unwrap();
        assert!(crpt.plain.ends_with(b"\xAA\xBB\xCC\xDD"));
        // header bytes other than text_span/stored length are preserved
        assert!(crpt.plain[0xE8..0xEC] == *b"1.00");
    }

    #[test]
    fn utf16_pool_roundtrip() {
        // Synthetic UTF-16 GSCE (encoding flag 1) exercising the second
        // length-unit branch: len is in code units (bytes = len*2).
        let text = "テスト本文。";
        let bytes = encode_utf16le(text);
        let mut pool = Vec::new();
        pool.extend_from_slice(&7i32.to_le_bytes());
        pool.extend_from_slice(&((bytes.len() / 2) as u32).to_le_bytes());
        pool.extend_from_slice(&bytes);
        pool.extend_from_slice(&(-1i32).to_le_bytes());
        pool.extend_from_slice(&0u32.to_le_bytes());
        let mut plain = vec![0u8; 0x100];
        plain[..4].copy_from_slice(b"GSCE");
        plain[8..10].copy_from_slice(&1u16.to_le_bytes()); // utf16
        plain[0x1C..0x20].copy_from_slice(&(pool.len() as u32).to_le_bytes());
        plain.extend_from_slice(&[0u8; 288]); // utf16 skip block
        plain.extend_from_slice(&pool);
        let g = parse_gsce(&plain).unwrap();
        let (entries, tail) = parse_pool(&g).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, 7);
        assert_eq!(entries[0].str_len, bytes.len());
        assert_eq!(entry_text(&g, &entries[0]).source, text);
        let mut map = TranslationMap::new();
        map.insert("7".into(), "翻訳された本文。".into());
        let rebuilt = rebuild_gsce(&g, &entries, tail, &map).unwrap();
        let g2 = parse_gsce(&rebuilt).unwrap();
        let (entries2, _) = parse_pool(&g2).unwrap();
        assert_eq!(entries2.len(), 1);
        assert_eq!(entry_text(&g2, &entries2[0]).source, "翻訳された本文。");
    }

    #[test]
    fn registry_detects_fixture() {
        let registry = vnforge_core::RegistryBuilder::new()
            .register(Arc::new(GxcAdapter))
            .build();
        let det = registry.detect(&fixture("gxc.sce")).unwrap();
        assert_eq!(det.engine, "gxc");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn lcg_key_head_matches_reference() {
        // First states of seed 0x915354A9 under state*0x41C64E6D+0x3039.
        let key = lcg_key();
        assert_eq!(&key[..4], &0x9153_54A9u32.to_le_bytes());
        let s1 = 0x9153_54A9u32
            .wrapping_mul(0x41C6_4E6D)
            .wrapping_add(0x3039);
        assert_eq!(&key[4..8], &s1.to_le_bytes());
    }
}
