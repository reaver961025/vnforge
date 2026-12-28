//! Kaguya engine adapter (`message.dat` scripts + the Kaguya LINK6 variant).
//!
//! Port of crskycode/Kaguya_Tool (MIT): `MsgTool/MsgFile.cs` (the
//! `[SCR-MESSAGE]` script) and `Link6_Tool/Link6.cs` (archive creation).
//!
//! `message.dat` layout:
//! ```text
//! "[SCR-MESSAGE]" (13 bytes) · "ver4.0" (6 bytes; the version digit must
//! be '4' per the reference) · u8 encrypted flag · u8 XOR key
//! names:    i32 count, then i16-length strings (CP932, XOR key when
//!           encrypted)
//! choices:  same shape
//! messages: i32 count, then i32-length blobs:
//!             i32 text_len + CP932 text + u8 voice_count +
//!             per voice: UTF-16LE string + u16 0
//! commands: i32 count, then u32 id + u8 param_count + params (i32 each)
//! ```
//!
//! Kaguya LINK6 (the engine's own archive variant — a sibling of the
//! Willplus format handled by the `link6` adapter, but with a different
//! header: `LINK6` + i16 0 + byte-length ANSI archive name, then chunks):
//! ```text
//! per chunk: u32 total size · i16 flags · i16 pad · 5× u8 pad ·
//!            u16-length UTF-16LE name · data;  terminator u32 0
//! ```
//! Repack: empty map ⇒ byte-identical copy. `message.dat` rebuilds the
//! string lists (fixed counts, ids preserved, re-XORed with the original
//! key when the file was encrypted); LINK6 archives rebuild chunks with
//! recomputed sizes and verbatim flag words.

use std::path::Path;

use vnforge_core::{
    write_entry, Detection, EngineAdapter, Result, TextEncoding, TextEntry, TranslationMap,
    UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const MSG_MAGIC: &[u8; 13] = b"[SCR-MESSAGE]";
const LINK6_MAGIC: &[u8; 5] = b"LINK6";

/// Correct UTF-16LE encoder (astral chars as surrogate pairs). NOTE:
/// `vnforge_core::TextEncoding::Utf16Le::encode` goes through
/// `encoding_rs::Encoding::encode`, which uses the WHATWG *output
/// encoding* — UTF-8 for UTF-16 — so it cannot be used here; the fix
/// belongs to the core (reported in the README notes), the workaround
/// stays engine-local.
fn utf16le_encode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for c in s.chars() {
        let u = c as u32;
        if u <= 0xFFFF {
            out.extend_from_slice(&(u as u16).to_le_bytes());
        } else {
            let v = u - 0x10000;
            let hi = 0xD800 + (v >> 10);
            let lo = 0xDC00 + (v & 0x3FF);
            out.extend_from_slice(&hi.to_le_bytes());
            out.extend_from_slice(&lo.to_le_bytes());
        }
    }
    out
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

// ===========================================================================
// message.dat

#[derive(Debug, Clone)]
struct MsgItem {
    text: String,
    /// Raw UTF-16LE voice names (bytes + terminator), verbatim on rebuild.
    voices: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct MessageDat {
    header: Vec<u8>, // signature + version + encrypted flag + xor key (19 bytes)
    encrypted: bool,
    xor_key: u8,
    names: Vec<String>,
    choices: Vec<String>,
    messages: Vec<MsgItem>,
}

/// i16-length CP932 string, optionally XORed with the file key.
fn read_xored_string(data: &[u8], pos: &mut usize, encrypted: bool, key: u8) -> Result<String> {
    let len = le16(data, *pos)? as usize;
    *pos += 2;
    let mut bytes = data
        .get(*pos..*pos + len)
        .ok_or_else(|| bad(*pos as u64, "string bytes", "EOF"))?
        .to_vec();
    *pos += len;
    if encrypted {
        for b in &mut bytes {
            *b ^= key;
        }
    }
    Ok(TextEncoding::ShiftJis.decode(&bytes))
}

fn write_xored_string(out: &mut Vec<u8>, s: &str, encrypted: bool, key: u8) {
    let mut bytes = TextEncoding::ShiftJis.encode(s);
    if encrypted {
        for b in &mut bytes {
            *b ^= key;
        }
    }
    out.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(&bytes);
}

fn parse_message_dat(data: &[u8]) -> Result<MessageDat> {
    if data.len() < 19 + 4 {
        return Err(bad(0, "[SCR-MESSAGE] header", "short file"));
    }
    if &data[..13] != MSG_MAGIC {
        return Err(bad(0, "[SCR-MESSAGE]", "other bytes"));
    }
    if data[16] != b'4' {
        return Err(bad(
            16,
            "version digit '4'",
            format!("{:#04x}", data[16]),
        ));
    }
    let encrypted = data[19] != 0;
    let xor_key = data[20];
    let mut pos = 21usize;

    let read_list = |pos: &mut usize| -> Result<Vec<String>> {
        let count = le32(data, *pos)? as usize;
        *pos += 4;
        if count > 1_000_000 {
            return Err(bad(*pos as u64 - 4, "sane string count", count.to_string()));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(read_xored_string(data, pos, encrypted, xor_key)?);
        }
        Ok(out)
    };
    let names = read_list(&mut pos)?;
    let choices = read_list(&mut pos)?;

    let msg_count = le32(data, pos)? as usize;
    pos += 4;
    if msg_count > 1_000_000 {
        return Err(bad(pos as u64 - 4, "sane message count", msg_count.to_string()));
    }
    let mut messages = Vec::with_capacity(msg_count);
    for _ in 0..msg_count {
        let len = le32(data, pos)? as usize;
        pos += 4;
        let blob = data
            .get(pos..pos + len)
            .ok_or_else(|| bad(pos as u64, "message blob", "EOF"))?
            .to_vec();
        pos += len;
        let mut blob = blob;
        if encrypted {
            for b in &mut blob {
                *b ^= xor_key;
            }
        }
        // blob = i32 text_len + text + u8 voice_count + voices
        let text_len = u32::from_le_bytes(
            blob.get(0..4)
                .ok_or_else(|| bad(0, "text length", "EOF"))?
                .try_into()
                .unwrap(),
        ) as usize;
        if 4 + text_len + 1 > blob.len() {
            return Err(bad(
                0,
                "text within the message blob",
                text_len.to_string(),
            ));
        }
        let text = TextEncoding::ShiftJis.decode(&blob[4..4 + text_len]);
        let mut vpos = 4 + text_len;
        let voice_count = *blob
            .get(vpos)
            .ok_or_else(|| bad(0, "voice count", "EOF"))? as usize;
        vpos += 1;
        let mut voices = Vec::with_capacity(voice_count);
        for _ in 0..voice_count {
            let start = vpos;
            // UTF-16LE string terminated by a u16 0
            loop {
                if vpos + 2 > blob.len() {
                    return Err(bad(0, "voice terminator", "EOF"));
                }
                if le16(&blob, vpos)? == 0 {
                    break;
                }
                vpos += 2;
            }
            voices.push(blob[start..vpos].to_vec());
            vpos += 2;
        }
        if vpos != blob.len() {
            return Err(bad(
                0,
                "voice list to fill the message blob",
                format!("{vpos} of {}", blob.len()),
            ));
        }
        messages.push(MsgItem { text, voices });
    }
    Ok(MessageDat {
        header: data[..21].to_vec(),
        encrypted,
        xor_key,
        names,
        choices,
        messages,
    })
}

fn rebuild_message_blob(m: &MsgItem, text: &str, encrypted: bool, key: u8) -> Vec<u8> {
    let text = TextEncoding::ShiftJis.encode(text);
    let mut blob = Vec::new();
    blob.extend_from_slice(&(text.len() as u32).to_le_bytes());
    blob.extend_from_slice(&text);
    blob.push(m.voices.len() as u8);
    for v in &m.voices {
        blob.extend_from_slice(v);
        blob.extend_from_slice(&0u16.to_le_bytes());
    }
    if encrypted {
        for b in &mut blob {
            *b ^= key;
        }
    }
    let mut out = Vec::with_capacity(blob.len() + 4);
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    out.extend_from_slice(&blob);
    out
}

// ===========================================================================
// Kaguya LINK6

#[derive(Debug, Clone)]
struct Link6Chunk {
    /// Verbatim 9 flag/pad bytes after the size word.
    flags: [u8; 9],
    name: String,
    data: Vec<u8>,
}

fn parse_kaguya_link6(data: &[u8]) -> Result<Vec<Link6Chunk>> {
    if data.len() < 8 {
        return Err(bad(0, "LINK6 header", "short file"));
    }
    if &data[..5] != LINK6_MAGIC {
        return Err(bad(0, "LINK6", "other bytes"));
    }
    if le16(data, 5)? != 0 {
        return Err(bad(
            5,
            "Kaguya LINK6 variant (version word 0)",
            "Willplus layout",
        ));
    }
    let name_len = *data
        .get(7)
        .ok_or_else(|| bad(7, "archive name length", "EOF"))? as usize;
    let mut pos = 8 + name_len;
    let mut chunks = Vec::new();
    while pos + 4 <= data.len() {
        let size = le32(data, pos)? as usize;
        if size == 0 {
            // terminator; trailing bytes are tolerated verbatim
            return Ok(chunks);
        }
        if size < 11 || pos + size > data.len() {
            return Err(bad(pos as u64, "chunk size within file", size.to_string()));
        }
        let chunk_start = pos;
        let flags: [u8; 9] = data[pos + 4..pos + 13].try_into().unwrap();
        let name_len = le16(data, pos + 13)? as usize;
        let name_bytes = data
            .get(pos + 15..pos + 15 + name_len)
            .ok_or_else(|| bad((pos + 15) as u64, "chunk name", "EOF"))?;
        let name = TextEncoding::Utf16Le.decode(name_bytes);
        let data_start = chunk_start + 15 + name_len;
        let data_end = chunk_start + size;
        let bytes = data
            .get(data_start..data_end)
            .ok_or_else(|| bad(data_start as u64, "chunk data", "EOF"))?
            .to_vec();
        chunks.push(Link6Chunk {
            flags,
            name,
            data: bytes,
        });
        pos = data_end;
    }
    Ok(chunks)
}

// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    MessageDat,
    Link6,
}

fn sniff(data: &[u8]) -> Option<Kind> {
    if data.len() >= 21 && &data[..13] == MSG_MAGIC && data[16] == b'4' {
        return Some(Kind::MessageDat);
    }
    if data.len() >= 8 && &data[..5] == LINK6_MAGIC && le16(data, 5).ok()? == 0 {
        return Some(Kind::Link6);
    }
    None
}


/// Rebuild a message.dat applying translations; the command-list tail of
/// the original is re-located and kept verbatim.
fn rebuild_message_dat(
    dat: &MessageDat,
    translations: &TranslationMap,
    original: &[u8],
) -> Result<Vec<u8>> {
    let get = |kind: &str, i: usize, orig: &str| -> String {
        translations
            .get(&format!("{kind}:{i}"))
            .cloned()
            .unwrap_or_else(|| orig.to_string())
    };
    let mut out = Vec::with_capacity(original.len());
    out.extend_from_slice(&dat.header);
    out.extend_from_slice(&(dat.names.len() as u32).to_le_bytes());
    for (i, s) in dat.names.iter().enumerate() {
        let t = get("name", i, s);
        write_xored_string(&mut out, &t, dat.encrypted, dat.xor_key);
    }
    out.extend_from_slice(&(dat.choices.len() as u32).to_le_bytes());
    for (i, s) in dat.choices.iter().enumerate() {
        let t = get("choice", i, s);
        write_xored_string(&mut out, &t, dat.encrypted, dat.xor_key);
    }
    out.extend_from_slice(&(dat.messages.len() as u32).to_le_bytes());
    for (i, m) in dat.messages.iter().enumerate() {
        let text = get("msg", i, &m.text);
        out.extend_from_slice(&rebuild_message_blob(m, &text, dat.encrypted, dat.xor_key));
    }
    // Locate the command-list tail in the original (plain framing lengths).
    let mut pos = 21usize;
    for _ in 0..2 {
        let count = le32(original, pos)? as usize;
        pos += 4;
        for _ in 0..count {
            let len = le16(original, pos)? as usize;
            pos += 2 + len;
        }
    }
    let msg_count = le32(original, pos)? as usize;
    pos += 4;
    for _ in 0..msg_count {
        let len = le32(original, pos)? as usize;
        pos += 4 + len;
    }
    out.extend_from_slice(&original[pos..]);
    Ok(out)
}

pub struct KaguyaAdapter;

impl EngineAdapter for KaguyaAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "kaguya"
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 21);
        if head.len() >= 13 && &head[..13] == MSG_MAGIC {
            return Some(Detection::certain(
                "kaguya",
                vec!["magic `[SCR-MESSAGE]` at offset 0".into()],
            ));
        }
        if head.len() >= 7 && &head[..5] == LINK6_MAGIC && head[5] == 0 && head[6] == 0 {
            // `LINK6` + version word 0 is the Kaguya variant signature;
            // Willplus files carry \x86\x31 at bytes 5..7 instead.
            return Some(Detection::certain(
                "kaguya",
                vec!["magic `LINK6` + version word 0 (Kaguya variant)".into()],
            ));
        }
        match path.extension().and_then(|e| e.to_str())? {
            "dat" => Some(Detection::heuristic(
                "kaguya",
                0.1,
                vec!["`.dat` script naming (validated on parse)".into()],
            )),
            "arc" => Some(Detection::heuristic(
                "kaguya",
                0.1,
                vec!["`.arc` archive naming (validated on parse)".into()],
            )),
            _ => None,
        }
    }

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        match sniff(&data) {
            Some(Kind::Link6) => {
                let chunks = parse_kaguya_link6(&data)?;
                let mut files = 0usize;
                let mut total_bytes = 0u64;
                let mut names = Vec::new();
                for c in &chunks {
                    write_entry(output_dir, &c.name, &c.data)?;
                    files += 1;
                    total_bytes += c.data.len() as u64;
                    names.push(c.name.clone());
                }
                Ok(UnpackReport {
                    output_dir: output_dir.to_path_buf(),
                    files,
                    total_bytes,
                    entry_names: names,
                })
            }
            Some(Kind::MessageDat) => {
                // The script unpacks to itself: the text view is
                // extract_text (the reference's export writes a .txt with
                // its own markup).
                let name = input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("message.dat");
                write_entry(output_dir, name, &data)?;
                Ok(UnpackReport {
                    output_dir: output_dir.to_path_buf(),
                    files: 1,
                    total_bytes: data.len() as u64,
                    entry_names: vec![name.to_string()],
                })
            }
            None => {
                let _ = parse_message_dat(&data)?;
                unreachable!("sniff and parse disagree")
            }
        }
    }

    fn extract_text(&self, input: &Path) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let dat = parse_message_dat(&data)?;
        let mut out = Vec::new();
        for (i, s) in dat.names.iter().enumerate() {
            if !s.is_empty() {
                out.push(TextEntry {
                    id: format!("name:{i}"),
                    source: s.clone(),
                    context: Some("speaker name".into()),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
        for (i, s) in dat.choices.iter().enumerate() {
            if !s.is_empty() {
                out.push(TextEntry {
                    id: format!("choice:{i}"),
                    source: s.clone(),
                    context: Some("choice".into()),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
        for (i, m) in dat.messages.iter().enumerate() {
            if !m.text.is_empty() {
                out.push(TextEntry {
                    id: format!("msg:{i}"),
                    source: m.text.clone(),
                    context: Some(format!(
                        "message {} ({} voice ref)",
                        i,
                        m.voices.len()
                    )),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
        Ok(out)
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        match sniff(&data) {
            Some(Kind::MessageDat) => {
                let dat = parse_message_dat(&data)?;
                let rebuilt = rebuild_message_dat(&dat, translations, &data)?;
                std::fs::write(output, rebuilt).map_err(|e| VnforgeError::io(output, e))?;
                Ok(())
            }
            Some(Kind::Link6) => {
                let chunks = parse_kaguya_link6(&data)?;
                // Rebuild per Link6.Create: header verbatim (incl. the
                // archive name), chunks with recomputed sizes and verbatim
                // flag words, u32 0 terminator. Embedded message.dat scripts
                // are rebuilt through the script path (nested containers,
                // the malie/liar pattern).
                let name_len = data[7] as usize;
                let mut out = Vec::with_capacity(data.len());
                out.extend_from_slice(&data[..8 + name_len]);
                for c in &chunks {
                    let payload = if sniff(&c.data) == Some(Kind::MessageDat) {
                        let dat = parse_message_dat(&c.data)?;
                        rebuild_message_dat(&dat, translations, &c.data)?
                    } else {
                        c.data.clone()
                    };
                    let chunk_start = out.len();
                    out.extend_from_slice(&0u32.to_le_bytes());
                    out.extend_from_slice(&c.flags);
                    let name_bytes = utf16le_encode(&c.name);
                    out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                    out.extend_from_slice(&name_bytes);
                    out.extend_from_slice(&payload);
                    let size = (out.len() - chunk_start) as u32;
                    out[chunk_start..chunk_start + 4].copy_from_slice(&size.to_le_bytes());
                }
                out.extend_from_slice(&0u32.to_le_bytes());
                std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
                Ok(())
            }
            None => {
                let _ = parse_message_dat(&data)?;
                unreachable!("sniff and parse disagree")
            }
        }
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
        let rep = KaguyaAdapter
            .unpack(&fixture("kaguya.arc"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let names: Vec<_> = rep.entry_names;
        assert_eq!(names[0], "message.dat");
        let msg = std::fs::read(dir.path().join("message.dat")).unwrap();
        assert_eq!(&msg[..13], MSG_MAGIC);
        assert!(std::fs::read(dir.path().join("vrm.dat")).is_ok());
        assert!(std::fs::read(dir.path().join("ui.grp")).is_ok());
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("kaguya_message.dat")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_message_dat(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // non-'4' version digit is typed too
        let mut bad_ver = data.clone();
        bad_ver[16] = b'5';
        let err = parse_message_dat(&bad_ver).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        let mut bad_l6 = std::fs::read(fixture("kaguya.arc")).unwrap();
        bad_l6[5] = 0x86; // Willplus marker, not the Kaguya variant
        let err = parse_kaguya_link6(&bad_l6).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("kaguya_message.dat")).unwrap();
        assert_eq!(det.engine, "kaguya");
        assert_eq!(det.confidence, 1.0);
        let det = registry.detect(&fixture("kaguya.arc")).unwrap();
        assert_eq!(det.engine, "kaguya");
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = KaguyaAdapter
            .extract_text(&fixture("kaguya_message.dat"))
            .unwrap();
        assert!(entries.iter().any(|e| e.id == "name:1" && e.source.contains("三日月")));
        assert!(entries.iter().any(|e| e.id == "choice:0" && e.source.contains("進む")));
        assert!(entries.iter().any(|e| e.id == "msg:0" && e.source.contains("夜明け")));
        assert!(entries.iter().any(|e| e.id == "msg:1" && e.source.contains("封印")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["kaguya_message.dat", "kaguya.arc"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            KaguyaAdapter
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
    fn translated_message_dat_roundtrips() {
        let entries = KaguyaAdapter
            .extract_text(&fixture("kaguya_message.dat"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.id.starts_with("msg:") {
                map.insert(e.id.clone(), format!("〔{}〕", e.source));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.dat");
        KaguyaAdapter
            .repack(&fixture("kaguya_message.dat"), &map, &out)
            .unwrap();
        let rebuilt = parse_message_dat(&std::fs::read(&out).unwrap()).unwrap();
        assert!(rebuilt.messages.iter().all(|m| m.text.starts_with("〔")));
        assert_eq!(rebuilt.messages.len(), dat_len(fixture("kaguya_message.dat")));
        // names/choices untouched
        assert!(rebuilt.names.iter().any(|n| n.contains("三日月")));
        assert!(rebuilt.choices.iter().any(|c| c.contains("進む")));
        // header preserved (encrypted flag + key)
        assert_eq!(
            &std::fs::read(&out).unwrap()[..21],
            &std::fs::read(fixture("kaguya_message.dat")).unwrap()[..21]
        );
    }

    fn dat_len(path: std::path::PathBuf) -> usize {
        parse_message_dat(&std::fs::read(path).unwrap())
            .unwrap()
            .messages
            .len()
    }

    #[test]
    fn translated_link6_roundtrips() {
        let mut map = TranslationMap::new();
        map.insert("name:0".into(), "変わった名前".into()); // applies to the message.dat entry inside
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.arc");
        KaguyaAdapter
            .repack(&fixture("kaguya.arc"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        let chunks = parse_kaguya_link6(&rebuilt).unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].name, "message.dat");
        // the embedded message.dat got the translation
        let dat = parse_message_dat(&chunks[0].data).unwrap();
        assert_eq!(dat.names[0], "変わった名前");
    }
}
