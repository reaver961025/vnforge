//! Minori engine `.paz` archive adapter (ef, eden*, Supipara,
//! Trinoline, …).
//!
//! Port of FuckGalEngine `Minori/Minori/fuckpaz/main.cpp` +
//! `blowfish.cpp` (asmodean's fuckpaz — the tool that
//! Jannabie/MinoriEngine-Arch wraps as `fuckpaz.exe`). Layout:
//!
//! ```text
//! 0x00  unknown: 32 bytes     XORed with `simple_key` (see below)
//! 0x20  toc_len: u32          XORed likewise; real toc_len < 2^24, so
//!                             simple_key = stored top byte (data[35])
//! 0x24  TOC (toc_len bytes, 8-aligned), XORed with simple_key, then
//!       Blowfish-ECB-encrypted with the per-game toc_key:
//!         entry_count: u32
//!         [mov archives only: 256-byte RC4 seed]
//!         per entry: NUL-terminated name (ASCII/SJIS), then
//!           offset: u64 · original_length: u32 · length: u32
//!           padded_length: u32 · compressed: u32
//! 0x24+toc_len  data region, per entry (XORed with simple_key, then
//!       Blowfish-ECB dat_key):
//!         non-mov:  [+ unobfuscate3 crud pass when uncompressed and the
//!                    name matches png/ogg/sc/avi-mpg or an audio pack]
//!                   compressed ⇒ zlib stream, unpack to original_length
//!         mov:      ARC4 keystream from the TOC seed (0x10000 bytes,
//!                   repeating), seed string as `decrypt_mov` derives it
//! ```
//! The per-game toc/dat keys, crud salts and `version` (>= 2 adds the
//! CRC32 warmup to unobfuscate3) are the published `GAME_INFO` table in
//! `minori_keys.rs`, selected by `VNFORGE_MINORI_GAME` (index or name,
//! matching the MinoriEngine-Arch README list). fuckpaz derives the key
//! set from the *file prefix* (`scr.paz` → `scr`), and so do we.
//!
//! Text layer: ef-era `.sc` entries are plain Shift-JIS scripts
//! (documented by FuckGalEngine `sc_text_out.py`/`sc_text_in.py`):
//! `.message`/`.select` lines carry the text as the LAST space-delimited
//! token; repack replaces that token exactly like `sc_text_in.py`
//! (`' '.join(head + [translation])`). The opcode grammar itself is not
//! publicly documented, so no other transformation is attempted.
//!
//! Multi-volume archives (`foo.paz` + `foo.pazA`, …) are not supported
//! (single input file contract); entries beyond EOF fail typed.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, EngineId, KeyFormat, KeySpec, OpContext,
    Result, Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

use crate::minori_crypto::{self as mc, Blowfish};
use crate::minori_keys::{game_by_selector, GameInfo, KeyInfo};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

/// Resolve the game selector from the `VNFORGE_MINORI_GAME` option
/// (already resolved from the OpContext); a missing key is the typed
/// MissingKey error (the nscripter/reallive pattern).
fn game_from_option(value: Option<&str>) -> Result<&'static GameInfo> {
    match value {
        Some(sel) => game_by_selector(sel).ok_or_else(|| {
            VnforgeError::engine(
                "minori",
                format!(
                    "VNFORGE_MINORI_GAME `{sel}` does not match any published game \
                     (use the MinoriEngine-Arch index 0..25 or a name fragment)"
                ),
            )
        }),
        None => Err(VnforgeError::missing_key(
            "minori",
            "VNFORGE_MINORI_GAME",
            "encrypted PAZ archives need the per-game key table: the \
             MinoriEngine-Arch index 0..25 or a name fragment, e.g. `1` or \
             `ef - the latter tale`",
        )),
    }
}

#[derive(Debug, Clone)]
struct PazEntry {
    name: String,
    offset: u64,
    original_length: u32,
    length: u32,
    padded_length: u32,
    compressed: bool,
}

#[derive(Debug)]
struct PazArc {
    simple_key: u8,
    toc_len: usize,
    entries: Vec<PazEntry>,
    /// Original 36-byte header (XORed form) for verbatim repack.
    header: [u8; 36],
    /// Raw (still simple-key-XORed, still Blowfish-encrypted) TOC bytes
    /// re-encryptable layout: we keep the *decrypted* TOC instead so
    /// offset/length fields can be patched.
    toc_plain: Vec<u8>,
    /// Byte offset of each entry's 24-byte field block inside toc_plain.
    toc_fields_at: Vec<usize>,
    mov_seed: Option<Vec<u8>>,
}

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

fn parse_paz(data: &[u8], keys: &KeyInfo, is_mov: bool) -> Result<PazArc> {
    if data.len() < 36 {
        return Err(bad(0, "36-byte PAZ header", "short file"));
    }
    let mut header = [0u8; 36];
    header.copy_from_slice(&data[..36]);
    // simple_key = top byte of the stored toc_len field.
    let simple_key = data[35];
    let spread = u32::from_ne_bytes([simple_key; 4]);
    let toc_len = (le32(data, 0x20)? ^ spread) as usize;
    if toc_len == 0 || toc_len % 8 != 0 || 36 + toc_len > data.len() {
        return Err(bad(
            0x20,
            "8-aligned toc_len within file",
            &toc_len.to_string(),
        ));
    }
    let mut toc_plain = data[36..36 + toc_len].to_vec();
    mc::xor_simple(&mut toc_plain, simple_key);
    Blowfish::new(keys.toc_key).ecb(&mut toc_plain, false);

    let count = le32(&toc_plain, 0)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(0x24, "sane entry count", &count.to_string()));
    }
    let mut pos = 4usize;
    let mut mov_seed = None;
    if is_mov {
        let seed = toc_plain
            .get(pos..pos + 256)
            .ok_or_else(|| bad(0x24 + pos as u64, "256-byte mov seed", "EOF"))?
            .to_vec();
        mov_seed = Some(seed);
        pos += 256;
    }
    let mut entries = Vec::with_capacity(count);
    let mut toc_fields_at = Vec::with_capacity(count);
    for _ in 0..count {
        let nul = toc_plain[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(0x24 + pos as u64, "NUL-terminated entry name", "EOF"))?;
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&toc_plain[pos..pos + nul]);
        pos += nul + 1;
        if pos + 24 > toc_plain.len() {
            return Err(bad(0x24 + pos as u64, "24-byte entry fields", "EOF"));
        }
        let offset = le64(&toc_plain, pos)?;
        let original_length = le32(&toc_plain, pos + 8)?;
        let length = le32(&toc_plain, pos + 12)?;
        let padded_length = le32(&toc_plain, pos + 16)?;
        let compressed = le32(&toc_plain, pos + 20)? != 0;
        toc_fields_at.push(pos);
        pos += 24;
        if offset + padded_length as u64 > data.len() as u64 {
            if offset > data.len() as u64 {
                return Err(VnforgeError::engine(
                    "minori",
                    format!(
                        "entry `{}` at offset {offset:#x} lies beyond the input file \
                         (multi-volume .pazA/.pazB split archives are not supported)",
                        name
                    ),
                ));
            }
            return Err(bad(offset, "entry within file", "out of bounds"));
        }
        if padded_length < length {
            return Err(bad(offset, "padded_length >= length", "inconsistent"));
        }
        entries.push(PazEntry {
            name: name.into_owned(),
            offset,
            original_length,
            length,
            padded_length,
            compressed,
        });
    }
    Ok(PazArc {
        simple_key,
        toc_len,
        entries,
        header,
        toc_plain,
        toc_fields_at,
        mov_seed,
    })
}

/// fuckpaz crud selection (name substring; audio packs force ogg).
fn crud_for(arc_prefix: &str, name: &str, compressed: bool, game: &GameInfo) -> &'static str {
    if compressed {
        return "";
    }
    let is_audio = matches!(arc_prefix, "bgm" | "se" | "voice" | "PMvoice");
    if name.contains(".png") {
        game.crud[0]
    } else if name.contains(".ogg") || is_audio {
        game.crud[1]
    } else if name.contains(".sc") {
        game.crud[2]
    } else if name.contains(".avi") || name.contains(".mpg") {
        game.crud[3]
    } else {
        ""
    }
}

/// seed string: `lowercase(name) + " %08X " + crud` (as::stringtol).
fn seed_string(name: &str, length: u32, crud: &str) -> String {
    format!("{} {:08X} {}", name.to_ascii_lowercase(), length, crud)
}

/// Decrypt one entry to its raw payload (the unpack direction).
fn entry_raw(
    data: &[u8],
    arc: &PazArc,
    e: &PazEntry,
    dat_key: &[u8],
    arc_prefix: &str,
    game: &GameInfo,
) -> Result<Vec<u8>> {
    let mut buff = data
        .get(e.offset as usize..(e.offset + e.padded_length as u64) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
        .to_vec();
    mc::xor_simple(&mut buff, arc.simple_key);
    if arc_prefix == "mov" {
        let seed = arc
            .mov_seed
            .as_ref()
            .ok_or_else(|| VnforgeError::engine("minori", "mov archive without TOC seed"))?;
        mc::mov_cipher(seed, &seed_string(&e.name, e.length, ""), &mut buff)?;
    } else {
        Blowfish::new(dat_key).ecb(&mut buff, false);
        let crud = crud_for(arc_prefix, &e.name, e.compressed, game);
        if !crud.is_empty() {
            mc::unobfuscate3(
                &seed_string(&e.name, e.length, crud),
                &mut buff,
                game.version,
            );
        }
    }
    if e.compressed {
        let mut out = Vec::with_capacity(e.original_length as usize);
        use std::io::Read;
        flate2::read::ZlibDecoder::new(&buff[..])
            .read_to_end(&mut out)
            .map_err(|_| bad(e.offset, "valid zlib stream", "corrupt data"))?;
        if out.len() as u32 != e.original_length {
            return Err(bad(
                e.offset,
                "original_length == decompressed size",
                &format!("field {}, got {}", e.original_length, out.len()),
            ));
        }
        Ok(out)
    } else {
        buff.truncate(e.length as usize);
        Ok(buff)
    }
}

/// Re-encrypt one raw payload to its stored form (the repack direction).
fn entry_stored(
    raw: &[u8],
    compressed: bool,
    dat_key: &[u8],
    arc_prefix: &str,
    name: &str,
    game: &GameInfo,
    simple_key: u8,
) -> Result<(Vec<u8>, u32, u32, u32)> {
    // Returns (stored, original_length, length, padded_length).
    let (payload, original_length) = if compressed {
        use std::io::Write;
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(raw)
            .map_err(|e| VnforgeError::io("minori zlib", e))?;
        let z = enc
            .finish()
            .map_err(|e| VnforgeError::io("minori zlib", e))?;
        (z, raw.len() as u32)
    } else {
        (raw.to_vec(), raw.len() as u32)
    };
    let length = payload.len() as u32;
    let padded_length = (length + 7) & !7;
    let mut buff = vec![0u8; padded_length as usize];
    buff[..payload.len()].copy_from_slice(&payload);
    if arc_prefix == "mov" {
        // mov entries are only re-emitted verbatim in this adapter
        // (their TOC seed cannot be regenerated without the original).
        return Err(VnforgeError::engine(
            "minori",
            "rebuilding mov entries is not supported (RC4 seed comes from the original TOC)",
        ));
    }
    let crud = crud_for(arc_prefix, name, compressed, game);
    if !crud.is_empty() {
        mc::unobfuscate3(&seed_string(name, length, crud), &mut buff, game.version);
    }
    Blowfish::new(dat_key).ecb(&mut buff, true);
    // fuckpaz write_obfuscate: the stored blob is XORed with the
    // simple key on disk (read_unobfuscate reverses it).
    mc::xor_simple(&mut buff, simple_key);
    Ok((buff, original_length, length, padded_length))
}

/// `.message`/`.select` text lines (sc_text_out.py semantics: the text
/// is the last space-delimited token).
fn script_text(name: &str, raw: &[u8]) -> Vec<TextEntry> {
    let text = TextEncoding::ShiftJis.decode(raw);
    let mut out = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !(line.starts_with(".message ") || line.starts_with(".select ")) {
            continue;
        }
        let tokens: Vec<&str> = line.split(' ').collect();
        if tokens.len() < 2 {
            continue;
        }
        let src = tokens[tokens.len() - 1];
        if src.is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{}:{}", name, i + 1),
            source: src.to_string(),
            context: Some(format!("line {} in {} ({})", i + 1, name, tokens[0])),
            encoding: TextEncoding::ShiftJis,
        });
    }
    out
}

/// Apply translations to one `.sc` payload (sc_text_in.py semantics).
fn apply_script_translations(
    name: &str,
    raw: &[u8],
    translations: &TranslationMap,
) -> Result<Vec<u8>> {
    let text = TextEncoding::ShiftJis.decode(raw);
    let mut changed = false;
    let mut lines: Vec<String> = Vec::new();
    for (i, line) in text.split('\n').enumerate() {
        let had_cr = line.ends_with('\r');
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.starts_with(".message ") || line.starts_with(".select ") {
            let id = format!("{}:{}", name, i + 1);
            if let Some(t) = translations.get(&id) {
                if t.contains('\n') || t.contains('\r') {
                    return Err(VnforgeError::engine(
                        "minori",
                        format!(
                            "translation for `{id}` must not contain line breaks \
                             (minori scripts are line-oriented)"
                        ),
                    ));
                }
                let mut tokens: Vec<String> = line.split(' ').map(|s| s.to_string()).collect();
                if tokens.len() >= 2 {
                    let replacement = if had_cr { format!("{t}\r") } else { t.clone() };
                    *tokens.last_mut().unwrap() = replacement;
                    lines.push(tokens.join(" "));
                    changed = true;
                    continue;
                }
            }
        }
        lines.push(if had_cr {
            format!("{line}\r")
        } else {
            line.to_string()
        });
    }
    if !changed {
        return Ok(raw.to_vec());
    }
    let joined = lines.join("\n");
    Ok(TextEncoding::ShiftJis.encode(&joined))
}

pub struct MinoriAdapter;

impl EngineAdapter for MinoriAdapter {
    fn id(&self) -> EngineId {
        "minori"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![KeySpec {
                name: "VNFORGE_MINORI_GAME",
                description: "game selector (MinoriEngine-Arch index 0..25 or a \
name fragment, e.g. `1` or `ef - the latter tale`), needed only for \
encrypted PAZ archives",
                format: KeyFormat::Text,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        if path.extension().and_then(|e| e.to_str()) != Some("paz") {
            return None;
        }
        let head = vnforge_core::probe_prefix(path, 36);
        if head.len() < 36 {
            return None;
        }
        // Structural tell: zeroed 32-byte header XORed with the simple
        // key ⇒ 32 identical bytes, and data[35] (stored toc_len top
        // byte) equals them. Not a magic — a heuristic.
        let uniform = head[..32].iter().all(|&b| b == head[0]);
        if uniform && head[35] == head[0] {
            return Some(Detection::heuristic(
                "minori",
                0.4,
                vec![
                    "`.paz` extension".into(),
                    "simple-key XOR header pattern (32 uniform bytes + toc_len top byte)".into(),
                ],
            ));
        }
        Some(Detection::heuristic(
            "minori",
            0.2,
            vec!["`.paz` extension (structure validated on parse)".into()],
        ))
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let (arc, keys, game, prefix) = open(&data, input, ctx.options.get("VNFORGE_MINORI_GAME"))?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let raw = entry_raw(&data, &arc, e, keys.dat_key, &prefix, game)?;
            write_entry(output_dir, &e.name, &raw)?;
            files += 1;
            total_bytes += raw.len() as u64;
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
        let (arc, keys, game, prefix) = open(&data, input, ctx.options.get("VNFORGE_MINORI_GAME"))?;
        let mut out = Vec::new();
        for e in &arc.entries {
            if !e.name.ends_with(".sc") {
                continue;
            }
            let raw = entry_raw(&data, &arc, e, keys.dat_key, &prefix, game)?;
            out.extend(script_text(&e.name, &raw));
        }
        Ok(out)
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
        let (mut arc, keys, game, prefix) =
            open(&data, input, ctx.options.get("VNFORGE_MINORI_GAME"))?;
        // Decrypt everything, apply .sc translations, re-encrypt what
        // changed; unmodified blobs stay byte-identical (they are
        // position-independent).
        let mut rebuilt: Vec<Rebuilt> = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let mut raw = entry_raw(&data, &arc, e, keys.dat_key, &prefix, game)?;
            let mut changed = false;
            if e.name.ends_with(".sc") {
                let patched = apply_script_translations(&e.name, &raw, translations)?;
                if patched != raw {
                    changed = true;
                    raw = patched;
                }
            }
            rebuilt.push(if changed {
                Some(entry_stored(
                    &raw,
                    e.compressed,
                    keys.dat_key,
                    &prefix,
                    &e.name,
                    game,
                    arc.simple_key,
                )?)
            } else {
                None
            });
        }
        // Recompute offsets in original order; patch the plain TOC.
        let data_base = 36 + arc.toc_len;
        let mut offset = data_base as u64;
        for (i, slot) in rebuilt.iter().enumerate() {
            let e = &arc.entries[i];
            let stored_len = slot
                .as_ref()
                .map(|s| s.0.len() as u64)
                .unwrap_or(e.padded_length as u64);
            let fp = arc.toc_fields_at[i];
            arc.toc_plain[fp..fp + 8].copy_from_slice(&offset.to_le_bytes());
            if let Some((_, original_length, length, padded_length)) = slot {
                arc.toc_plain[fp + 8..fp + 12].copy_from_slice(&original_length.to_le_bytes());
                arc.toc_plain[fp + 12..fp + 16].copy_from_slice(&length.to_le_bytes());
                arc.toc_plain[fp + 16..fp + 20].copy_from_slice(&padded_length.to_le_bytes());
            }
            offset += stored_len;
        }
        // Re-encrypt the TOC and emit header + TOC + blobs.
        let mut toc_enc = arc.toc_plain.clone();
        Blowfish::new(keys.toc_key).ecb(&mut toc_enc, true);
        mc::xor_simple(&mut toc_enc, arc.simple_key);
        let mut out = Vec::with_capacity(offset as usize);
        out.extend_from_slice(&arc.header);
        out.extend_from_slice(&toc_enc);
        for (i, slot) in rebuilt.iter().enumerate() {
            let e = &arc.entries[i];
            match slot {
                Some((stored, ..)) => out.extend_from_slice(stored),
                None => out.extend_from_slice(
                    &data[e.offset as usize..(e.offset + e.padded_length as u64) as usize],
                ),
            }
        }
        debug_assert_eq!(out.len(), offset as usize);
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

/// A rebuilt entry: (stored blob, original_length, length, padded_length).
type Rebuilt = Option<(Vec<u8>, u32, u32, u32)>;

/// Shared open path: env selector + prefix keys + parse.
fn open(
    data: &[u8],
    input: &Path,
    game_sel: Option<&str>,
) -> Result<(PazArc, &'static KeyInfo, &'static GameInfo, String)> {
    let game = game_from_option(game_sel)?;
    let prefix = input
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();
    let keys = game
        .keys
        .iter()
        .find(|k| k.prefix == prefix)
        .ok_or_else(|| {
            VnforgeError::engine(
                "minori",
                format!(
                    "game `{}` ({}) has no published key set for the `.paz` prefix `{prefix}` \
                     (available: {})",
                    game.index,
                    crate::minori_keys::GAME_NAMES[game.index],
                    game.keys
                        .iter()
                        .map(|k| k.prefix)
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
        })?;
    let is_mov = prefix == "mov";
    let arc = parse_paz(data, keys, is_mov)?;
    Ok((arc, keys, game, prefix))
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

    /// The game selector is a process-global env var; serialize every
    /// test that touches it (cargo runs tests on parallel threads).
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn with_env<T>(f: impl FnOnce() -> T) -> T {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("VNFORGE_MINORI_GAME", "1");
        let r = f();
        std::env::remove_var("VNFORGE_MINORI_GAME");
        r
    }

    fn without_env<T>(f: impl FnOnce() -> T) -> T {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("VNFORGE_MINORI_GAME");
        f()
    }

    #[test]
    fn parse_and_unpack() {
        with_env(|| {
            let dir = tempfile::tempdir().unwrap();
            let rep = MinoriAdapter
                .unpack(&fixture("scr.paz"), dir.path())
                .unwrap();
            assert_eq!(rep.files, 3);
            let s1 = std::fs::read(dir.path().join("001a.sc")).unwrap();
            let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&s1);
            assert!(t.contains(".message 0 1 2 桜舞う季節に、君と再会した。"));
            let s2 = std::fs::read(dir.path().join("002b.sc")).unwrap();
            assert!(s2.starts_with(b"; compressed script sample"));
            let ui = std::fs::read(dir.path().join("ui.dat")).unwrap();
            assert_eq!(ui, b"MINORI-UI-BLOB".repeat(4).as_slice());
        })
    }

    #[test]
    fn missing_env_is_typed_error() {
        let err = without_env(|| {
            MinoriAdapter
                .unpack(&fixture("scr.paz"), tempfile::tempdir().unwrap().path())
                .unwrap_err()
        });
        let msg = err.to_string();
        assert!(msg.contains("VNFORGE_MINORI_GAME"), "message: {msg}");
    }

    #[test]
    fn wrong_game_fails_typed() {
        // Mashiro Iro Symphony (index 10): different scr keys ⇒ the TOC
        // must decrypt to garbage and fail typed, not silently misparse.
        let (data, keys) = without_env(|| {
            let data = std::fs::read(fixture("scr.paz")).unwrap();
            let game = game_by_selector("10").unwrap();
            let keys = game.keys.iter().find(|k| k.prefix == "scr").unwrap();
            (data, keys)
        });
        let err = parse_paz(&data, keys, false).unwrap_err();
        assert!(
            matches!(
                err,
                VnforgeError::Parse { .. } | VnforgeError::Engine { .. }
            ),
            "wrong-key decryption must fail typed, got {err:?}"
        );
    }

    #[test]
    fn corrupt_header_errors_with_offset() {
        with_env(|| {
            let data = std::fs::read(fixture("scr.paz")).unwrap();
            let mut bad_data = data.clone();
            bad_data[34] ^= 0xFF; // toc_len mid byte
            let game = game_by_selector("1").unwrap();
            let keys = game.keys.iter().find(|k| k.prefix == "scr").unwrap();
            let err = parse_paz(&bad_data, keys, false).unwrap_err();
            assert!(matches!(err, VnforgeError::Parse { .. }));
        })
    }

    #[test]
    fn extract_text_finds_dialogue() {
        with_env(|| {
            let entries = MinoriAdapter.extract_text(&fixture("scr.paz")).unwrap();
            assert!(entries
                .iter()
                .any(|e| e.id == "001a.sc:3" && e.source == "桜舞う季節に、君と再会した。"));
            assert!(entries
                .iter()
                .any(|e| e.id == "001a.sc:5" && e.source == "物語を最初から"));
            assert!(entries.iter().any(|e| e.id == "002b.sc:2"));
            assert_eq!(entries.len(), 5);
        })
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        with_env(|| {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.paz");
            MinoriAdapter
                .repack(&fixture("scr.paz"), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture("scr.paz")).unwrap(),
                std::fs::read(out).unwrap()
            );
        })
    }

    #[test]
    fn rebuild_translates_and_reloads() {
        with_env(|| {
            let mut map = TranslationMap::new();
            map.insert("001a.sc:3".into(), "君と再会した桜舞う季節。".into());
            map.insert("002b.sc:2".into(), "教室には風の音だけが響く。".into());
            let dir = tempfile::tempdir().unwrap();
            // fuckpaz derives the key set from the file prefix, so the
            // repacked archive must keep the `scr` name.
            let out = dir.path().join("scr.paz");
            MinoriAdapter
                .repack(&fixture("scr.paz"), &map, &out)
                .unwrap();
            let u2 = dir.path().join("u2");
            let rep = MinoriAdapter.unpack(&out, &u2).unwrap();
            assert_eq!(rep.files, 3);
            let s1 = std::fs::read(dir.path().join("u2/001a.sc")).unwrap();
            let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&s1);
            assert!(t.contains(".message 0 1 2 君と再会した桜舞う季節。"));
            assert!(t.contains(".message #HEROINE 3 15 「おかえり」と彼女は笑った。"));
            // compressed entry re-inflated through the same pipeline
            let s2 = std::fs::read(dir.path().join("u2/002b.sc")).unwrap();
            let (t2, _, _) = encoding_rs::SHIFT_JIS.decode(&s2);
            assert!(t2.contains("教室には風の音だけが響く。"));
            // untouched entry survives verbatim
            let ui = std::fs::read(dir.path().join("u2/ui.dat")).unwrap();
            assert_eq!(ui, b"MINORI-UI-BLOB".repeat(4).as_slice());
        })
    }

    #[test]
    fn registry_detects_fixture() {
        with_env(|| {
            let registry = vnforge_core::RegistryBuilder::new()
                .register(Arc::new(MinoriAdapter))
                .build();
            let det = registry.detect(&fixture("scr.paz")).unwrap();
            assert_eq!(det.engine, "minori");
            assert_eq!(det.confidence, 0.4);
        })
    }

    #[test]
    fn published_table_sanity() {
        assert_eq!(crate::minori_keys::GAMES.len(), 26);
        let ef = game_by_selector("0").unwrap();
        assert_eq!(ef.version, 1);
        assert!(ef.keys.iter().any(|k| k.prefix == "scr"));
        assert!(game_by_selector("ef - the latter tale").is_some());
        assert!(game_by_selector("9999").is_none());
    }
}
