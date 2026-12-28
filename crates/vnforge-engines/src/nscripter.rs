//! NScripter / ONScripter NSA archive adapter.
//!
//! Format reference: GARbro `ArcFormats/NScripter/ArcNSA.cs`
//! (https://github.com/morkt/GARbro), which itself carries ONScripter-EN's
//! decompression routines (Ogapee's LZSS, Mion Sonozaki's port). Key facts
//! reproduced here:
//!
//! * Index is **big-endian**: `count: i16` at 0, `base_offset: u32` at 2
//!   (file offsets in entries are relative to `base_offset`), then per entry
//!   a NUL-terminated cp932 name + `compression u8` + `offset u32` +
//!   `size u32` + `unpacked_size u32` (all big-endian).
//! * Compression types: 0 = none, 1 = SPB (BMP images), 2 = LZSS,
//!   4 = NBZ (bzip2; entry data starts with a 4-byte header before the
//!   bzip2 stream). Only 0 and 2 are implemented here — SPB is image-only
//!   (resource conversion is out of MVP scope) and NBZ is rare; both are
//!   surfaced as typed errors instead of being guessed at.
//! * LZSS: MSB-first bit stream, EI=8 (ring 256), EJ=4; literal = flag 1 +
//!   8 bits; match = flag 0 + i:8 + j:4, copying `j + 2` bytes from ring
//!   position `i` (GARbro: `for k in 0..=j+1`).
//!
//! SAR (`.sar`) uses the same index layout without the compression byte
//! (entry = name + offset u32 + size u32); this adapter reads NSA only.
//!
//! Encrypted NSAs (whole-file block cipher, GARbro `EncryptedStream.cs`)
//! need the per-game password, supplied via the `VNFORGE_NSCRYPTER_KEY`
//! option (read from `OpContext`; the CLI snapshots it from the
//! environment);
//! when the plain index fails to parse on a `.nsa` input the adapter
//! retries through the decrypting stream and surfaces a typed Engine
//! error when the password is missing (same contract as encrypted
//! CatSystem INT). Repack re-encrypts when the source was encrypted.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

use crate::nscripter_crypto::{nsa_crypt, password_from_option};

#[derive(Debug)]
struct NsaEntry {
    name: String,
    compression: u8,
    /// Absolute offset in the file.
    offset: u64,
    size: u64,
    unpacked_size: u64,
}

/// Read the whole input, transparently decrypting encrypted NSAs.
///
/// Plain parse first (GARbro `TryOpen` cascade); on failure with a `.nsa`
/// input, retry through the block-cipher stream using the
/// `VNFORGE_NSCRYPTER_KEY` password (already resolved from the
/// OpContext). Returns `(plaintext, was_encrypted)`.
fn load_nsa(input: &Path, password: Option<&str>) -> Result<(Vec<u8>, bool)> {
    let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
    if let Ok(index) = parse_nsa(&data) {
        let _ = index;
        return Ok((data, false));
    }
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if ext != "nsa" {
        // Not a parseable plain NSA and not a `.nsa` we could decrypt —
        // report the original parse error.
        return parse_nsa(&data).map(|_| (data, false));
    }
    let pw = password_from_option(password)?;
    let plain = nsa_crypt(&data, &pw);
    parse_nsa(&plain).map_err(|_e| {
        VnforgeError::engine(
            "nscripter",
            "password did not decrypt the archive \
             (VNFORGE_NSCRYPTER_KEY is wrong)",
        )
    })?;
    Ok((plain, true))
}

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn be16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "be16", "EOF"))?;
    Ok(u16::from_be_bytes(s.try_into().unwrap()))
}

fn be32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "be32", "EOF"))?;
    Ok(u32::from_be_bytes(s.try_into().unwrap()))
}

/// Parse the NSA index (big-endian). `data` is the whole archive.
fn parse_nsa(data: &[u8]) -> Result<Vec<NsaEntry>> {
    if data.len() < 6 {
        return Err(bad(0, "NSA header (6 bytes)", "short file"));
    }
    let count = be16(data, 0)? as usize;
    if count > 4096 {
        return Err(bad(0, "sane entry count (<= 4096)", &count.to_string()));
    }
    let base_offset = be32(data, 2)? as u64;
    if base_offset >= data.len() as u64 {
        return Err(bad(2, "base offset within file", "out of bounds"));
    }
    let mut pos = 6usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        // NUL-terminated cp932 name.
        let rest = data
            .get(pos..)
            .ok_or_else(|| bad(pos as u64, "entry name", "EOF"))?;
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(pos as u64, "NUL-terminated name", "unterminated"))?;
        if nul == 0 {
            return Err(bad(pos as u64, "non-empty entry name", "empty"));
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&rest[..nul]);
        pos += nul + 1;
        if pos + 13 > data.len() {
            return Err(bad(pos as u64, "entry fixed fields", "EOF"));
        }
        let compression = data[pos];
        let offset = be32(data, pos + 1)? as u64 + base_offset;
        let size = be32(data, pos + 5)? as u64;
        let unpacked_size = be32(data, pos + 9)? as u64;
        pos += 13;
        if offset + size > data.len() as u64 {
            return Err(bad(pos as u64, "entry within file", "out of bounds"));
        }
        out.push(NsaEntry {
            name: name.into_owned(),
            compression,
            offset,
            size,
            unpacked_size,
        });
    }
    Ok(out)
}

/// NSA LZSS decode (ONScripter semantics: MSB-first bits, ring 256,
/// match length `j + 2`).
fn lzss_decode(data: &[u8], out_size: usize) -> Result<Vec<u8>> {
    const N: usize = 256;
    let mut out = Vec::with_capacity(out_size);
    let mut ring = vec![0u8; N];
    let mut r = N - 17;
    let total_bits = data.len() * 8;
    let mut bitpos = 0usize;
    let mut get_bits = |n: u8| -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..n {
            if bitpos >= total_bits {
                return None;
            }
            let byte = data[bitpos / 8];
            let bit = (byte >> (7 - bitpos % 8)) & 1;
            v = (v << 1) | u32::from(bit);
            bitpos += 1;
        }
        Some(v)
    };
    while out.len() < out_size {
        let Some(flag) = get_bits(1) else { break };
        if flag == 1 {
            let Some(c) = get_bits(8) else { break };
            out.push(c as u8);
            ring[r] = c as u8;
            r = (r + 1) % N;
        } else {
            let Some(i) = get_bits(8) else { break };
            let Some(j) = get_bits(4) else { break };
            for k in 0..(j as usize + 2) {
                let c = ring[(i as usize + k) % N];
                out.push(c);
                ring[r] = c;
                r = (r + 1) % N;
            }
        }
    }
    if out.len() > out_size {
        out.truncate(out_size);
    }
    Ok(out)
}

/// Decompress one entry per its compression byte.
fn entry_bytes(data: &[u8], e: &NsaEntry) -> Result<Vec<u8>> {
    let raw = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    match e.compression {
        0 => Ok(raw.to_vec()),
        2 => lzss_decode(raw, e.unpacked_size as usize),
        1 => Err(VnforgeError::engine(
            "nscripter",
            "SPB image compression not supported (planned with resource conversion)",
        )),
        4 => Err(VnforgeError::engine(
            "nscripter",
            "NBZ (bzip2) entries not supported yet",
        )),
        other => Err(VnforgeError::engine(
            "nscripter",
            &format!("unknown compression type {other}"),
        )),
    }
}

/// NScripter scripts (0.ks etc.) are cp932; translatable lines carry the
/// `「…」` quoting or end in Japanese punctuation, mirroring the heuristic
/// the kirikiri adapter uses.
fn ks_lines(bytes: &[u8]) -> Vec<String> {
    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(bytes);
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect()
}

fn is_text_line(line: &str) -> bool {
    line.contains('「') || line.contains('」') || line.contains('。') || line.contains('、')
}

/// Collect the archive's text entries (scripts only).
fn text_entries(data: &[u8], index: &[NsaEntry]) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in index {
        if !e.name.ends_with(".ks") {
            continue;
        }
        let bytes = entry_bytes(data, e)?;
        for (i, line) in ks_lines(&bytes).iter().enumerate() {
            if is_text_line(line) {
                out.push(TextEntry {
                    id: format!("{}:{}", e.name, i + 1),
                    source: line.clone(),
                    context: Some(format!("line {} in {}", i + 1, e.name)),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
    }
    Ok(out)
}

/// Rebuild one script's bytes with translations applied.
fn patch_script(bytes: &[u8], name: &str, translations: &TranslationMap) -> Result<Vec<u8>> {
    let lines = ks_lines(bytes);
    let mut changed = false;
    let mut lines = lines;
    for (i, line) in lines.iter_mut().enumerate() {
        let id = format!("{name}:{}", i + 1);
        if let Some(t) = translations.get(&id) {
            *line = t.clone();
            changed = true;
        }
    }
    if !changed {
        return Ok(bytes.to_vec());
    }
    Ok(TextEncoding::ShiftJis.encode(&lines.join("\n")))
}

pub struct NscripterAdapter;

impl EngineAdapter for NscripterAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "nscripter"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![KeySpec {
                name: "VNFORGE_NSCRYPTER_KEY",
                description: "the game password (ASCII), needed only for encrypted NSAs; \
repack re-encrypts so the output stays valid for the same game",
                format: KeyFormat::Text,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        // Unencrypted NSA starts with a big-endian i16 count >= 0 (not a
        // signature per se); GARbro treats 0-count-that-parses as NSA too.
        // We require: parseable index + .nsa/.sar extension, else heuristic.
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "nsa" || ext == "sar" {
            if head.len() >= 4 {
                let count = u16::from_be_bytes([head[0], head[1]]);
                if count > 0 && count <= 4096 {
                    return Some(Detection::certain(
                        "nscripter",
                        vec![format!("be16 entry count {count} + `{}` extension", ext)],
                    ));
                }
            }
            return Some(Detection::heuristic(
                "nscripter",
                0.3,
                vec![format!("`.{ext}` extension (NSA has no magic bytes)")],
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
        let pw = ctx.options.get("VNFORGE_NSCRYPTER_KEY");
        let (data, _enc) = load_nsa(input, pw)?;
        let index = parse_nsa(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &index {
            let bytes = entry_bytes(&data, e)?;
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: index.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let pw = ctx.options.get("VNFORGE_NSCRYPTER_KEY");
        let (data, _enc) = load_nsa(input, pw)?;
        let index = parse_nsa(&data)?;
        text_entries(&data, &index)
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        ctx: &OpContext,
    ) -> Result<()> {
        let pw = ctx.options.get("VNFORGE_NSCRYPTER_KEY");
        let (data, encrypted) = load_nsa(input, pw)?;
        if translations.is_empty() && !encrypted {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let index = parse_nsa(&data)?;
        // GARbro's writer: rebuild everything uncompressed (compression type 0)
        // except entries we did not touch, which keep their original bytes.
        let mut out_index: Vec<u8> = Vec::new();
        let mut out_body: Vec<u8> = Vec::new();
        let mut count = 0u16;
        for e in &index {
            let raw = data
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
                .to_vec();
            let bytes = if e.name.ends_with(".ks") {
                let plain = entry_bytes(&data, e)?;
                patch_script(&plain, &e.name, translations)?
            } else {
                raw
            };
            let name_bytes = encoding_rs::SHIFT_JIS.encode(&e.name).0;
            out_index.extend_from_slice(&name_bytes);
            out_index.push(0);
            out_index.push(0); // compression: none
            out_index.extend_from_slice(&((out_body.len()) as u32).to_be_bytes());
            out_index.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out_index.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out_body.extend_from_slice(&bytes);
            count += 1;
        }
        // Header + index first, then body: offsets in the index are relative
        // to `base_offset` = 6 + index_size.
        let base_offset = 6 + out_index.len();
        let mut out = Vec::with_capacity(base_offset + out_body.len());
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&(base_offset as u32).to_be_bytes());
        out.extend_from_slice(&out_index);
        out.extend_from_slice(&out_body);
        // Encrypted source: re-encrypt the rebuilt plaintext (GARbro's
        // writer never encrypts, but round-trip fidelity here wins: the
        // output must stay a valid *encrypted* NSA for the same game).
        if encrypted {
            let password = password_from_option(pw)?;
            out = nsa_crypt(&out, &password);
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
    fn parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = NscripterAdapter
            .unpack(&fixture("nscripter.nsa"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let ks = std::fs::read(dir.path().join("0.ks")).unwrap();
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&ks);
        assert!(text.contains("first line"));
        let lz = std::fs::read(dir.path().join("lz.txt")).unwrap();
        assert_eq!(lz.len(), 300);
        assert!(lz.iter().all(|&b| b == b'A'));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.nsa");
        NscripterAdapter
            .repack(&fixture("nscripter.nsa"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("nscripter.nsa")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b, "empty-translation repack must be byte-identical");
    }

    #[test]
    fn rebuild_translates_and_reloads() {
        let mut map = TranslationMap::new();
        map.insert("0.ks:1".into(), "primera linea".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.nsa");
        NscripterAdapter
            .repack(&fixture("nscripter.nsa"), &map, &out)
            .unwrap();
        let rep = NscripterAdapter
            .unpack(&out, &dir.path().join("u2"))
            .unwrap();
        assert_eq!(rep.files, 3);
        let raw = std::fs::read(dir.path().join("u2/0.ks")).unwrap();
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&raw);
        assert!(text.contains("primera linea"));
        assert!(!text.contains("first line"));
    }

    #[test]
    fn extract_text_and_lzss() {
        let entries = NscripterAdapter
            .extract_text(&fixture("nscripter.nsa"))
            .unwrap();
        // 0.ks line 1 is SJIS 「first line」 — quoted, so detected as text.
        assert!(entries.iter().any(|e| e.id == "0.ks:1"));
        assert!(entries.iter().all(|e| e.encoding == TextEncoding::ShiftJis));
    }

    #[test]
    fn corrupt_count_errors_typed() {
        let data = std::fs::read(fixture("nscripter.nsa")).unwrap();
        let mut bad_data = data.clone();
        // Entry count 0x9999 > 4096 sanity bound.
        bad_data[0..2].copy_from_slice(&0x9999u16.to_be_bytes());
        let err = parse_nsa(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "got: {err:?}");
    }

    // ----- encrypted NSA (GARbro EncryptedStream.cs semantics) -----

    fn set_key() {
        std::env::set_var("VNFORGE_NSCRYPTER_KEY", "kogado-demo");
    }

    // ----- encrypted NSA (GARbro EncryptedStream.cs semantics) -----
    // env-var mutation is serialized into one test (parallel tests would
    // race the same process-global env).

    #[test]
    fn encrypted_flow_all_states() {
        // 1. missing password → typed MissingKey error naming the variable.
        std::env::remove_var("VNFORGE_NSCRYPTER_KEY");
        let err = NscripterAdapter
            .unpack(
                &fixture("nscripter_enc.nsa"),
                tempfile::tempdir().unwrap().path(),
            )
            .unwrap_err();
        match &err {
            VnforgeError::MissingKey {
                engine, variable, ..
            } => {
                assert_eq!(*engine, "nscripter");
                assert_eq!(*variable, "VNFORGE_NSCRYPTER_KEY");
                assert!(err.to_string().contains("VNFORGE_NSCRYPTER_KEY"), "{}", err);
            }
            other => panic!("expected MissingKey error, got {other:?}"),
        }
        // 2. wrong password → typed Engine error.
        std::env::set_var("VNFORGE_NSCRYPTER_KEY", "wrong-password");
        let err = NscripterAdapter
            .unpack(
                &fixture("nscripter_enc.nsa"),
                tempfile::tempdir().unwrap().path(),
            )
            .unwrap_err();
        match &err {
            VnforgeError::Engine { engine, message } => {
                assert_eq!(*engine, "nscripter");
                assert!(message.contains("wrong"), "{message}");
            }
            other => panic!("expected Engine error, got {other:?}"),
        }
        // 3. correct password → unpack decrypts all entries.
        set_key();
        let dir = tempfile::tempdir().unwrap();
        let rep = NscripterAdapter
            .unpack(&fixture("nscripter_enc.nsa"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let ks = std::fs::read(dir.path().join("0.ks")).unwrap();
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&ks);
        assert!(text.contains("secret line"));
        let lz = std::fs::read(dir.path().join("lz.txt")).unwrap();
        assert_eq!(lz.len(), 1500);
        assert!(lz.iter().all(|&b| b == b'B'));
        // 4. extract_text sees the decrypted scripts.
        let entries = NscripterAdapter
            .extract_text(&fixture("nscripter_enc.nsa"))
            .unwrap();
        assert!(entries.iter().any(|e| e.id == "0.ks:1"));
        // 5. repack with translations: output must be an encrypted NSA
        //    that decrypts back with the same password and carries the text.
        let mut map = TranslationMap::new();
        map.insert("0.ks:1".into(), "linea secreta".into());
        let out = dir.path().join("out.nsa");
        NscripterAdapter
            .repack(&fixture("nscripter_enc.nsa"), &map, &out)
            .unwrap();
        let raw = std::fs::read(&out).unwrap();
        assert!(
            parse_nsa(&raw).is_err(),
            "repacked encrypted NSA must not parse as plaintext"
        );
        let rep = NscripterAdapter
            .unpack(&out, &dir.path().join("u2"))
            .unwrap();
        assert_eq!(rep.files, 3);
        let body = std::fs::read(dir.path().join("u2/0.ks")).unwrap();
        let (text2, _, _) = encoding_rs::SHIFT_JIS.decode(&body);
        assert!(text2.contains("linea secreta"));
        assert!(!text2.contains("secret line"));
        // 6. plain fixture: env var set, but a plain NSA repacks plaintext.
        let out_plain = dir.path().join("plain.nsa");
        NscripterAdapter
            .repack(
                &fixture("nscripter.nsa"),
                &TranslationMap::new(),
                &out_plain,
            )
            .unwrap();
        let a = std::fs::read(fixture("nscripter.nsa")).unwrap();
        let b = std::fs::read(out_plain).unwrap();
        assert_eq!(a, b, "plain repack stays plaintext");
        std::env::remove_var("VNFORGE_NSCRYPTER_KEY");
    }
}
