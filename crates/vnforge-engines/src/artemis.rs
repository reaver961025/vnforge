//! Artemis engine PFS archive adapter (pf/pf2/pf8).
//!
//! Format reference: GARbro `ArcFormats/Artemis/ArcPFS.cs`
//! (https://github.com/morkt/GARbro). Layout of the common pf8 variant:
//!
//! ```text
//! magic "pf" + version digit ('6' | '8')  (3 bytes)
//! index_size: u32 | entry_count: i32      (7 bytes total header)
//! index blob (index_size bytes):
//!   per entry: name_len: i32 | name | offset: u32 | size: u32
//! entries' data follows; for versions 4/5/8/9 the whole data region is
//! XOR-encrypted with SHA1(index) as a repeating key
//! ```
//!
//! The XOR is `ByteStringEncryptedStream` semantics: byte at absolute
//! position `p` is `data[p] ^ key[p % key.len()]` (GARbro's start_pos is 0
//! since each entry stream starts at the entry offset — verified below to
//! match the fixture's plain payload).
//!
//! pf2 has a different index (name_len at index+8, u32 skip of 0x10 per
//! entry) and no encryption; it is supported for parsing only where the
//! structure is known, and text is only read from UTF-8/Shift-JIS `.txt`
//! scripts. Real Artemis games store scenario in `.s` / SCR blobs whose
//! string-pool layout is not publicly documented — `.txt`/`.s` handling is
//! the documented line here.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

#[derive(Debug)]
struct PfsEntry {
    name: String,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct PfsArchive {
    entries: Vec<PfsEntry>,
    /// SHA1(index) XOR key; None for unencrypted versions (2/6).
    key: Option<Vec<u8>>,
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

#[allow(dead_code)] // reader kept for future pf2 support
fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

/// XOR with the repeating SHA1(index) key at absolute position.
fn xor_key(data: &mut [u8], key: &[u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

/// Parse a pf6/pf8 archive. `version` is the ASCII digit.
fn parse_pf(data: &[u8], version: u8) -> Result<PfsArchive> {
    let index_size = le32(data, 3)? as usize;
    let count = le32(data, 7)? as i32;
    if !(0..=4096).contains(&count) {
        return Err(bad(7, "sane entry count", &count.to_string()));
    }
    if 7 + index_size > data.len() {
        return Err(bad(3, "index within file", "out of bounds"));
    }
    let index = &data[7..7 + index_size];
    let mut pos = 4usize; // first entry: name_len i32 at index+4 (GARbro)
    let mut entries = Vec::with_capacity(count.max(0) as usize);
    for _ in 0..count.max(0) {
        if pos + 4 > index.len() {
            return Err(bad((7 + pos) as u64, "name length", "EOF"));
        }
        // GARbro's pf6 index actually starts entries at 4 (after a
        // leading 0 dword); we accept both by tolerating a zero skip.
        let name_len = le32(index, pos)? as usize;
        if pos + 4 + name_len + 8 > index.len() || name_len == 0 || name_len > 4096 {
            return Err(bad((7 + pos) as u64, "name within index", "out of bounds"));
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&index[pos + 4..pos + 4 + name_len]);
        let name_off = pos + 4 + name_len;
        let offset = le32(index, name_off)? as u64;
        let size = le32(index, name_off + 4)? as u64;
        if offset + size > data.len() as u64 {
            return Err(bad(
                (7 + name_off) as u64,
                "entry within file",
                "out of bounds",
            ));
        }
        entries.push(PfsEntry {
            name: name.into_owned(),
            offset,
            size,
        });
        pos = name_off + 8;
    }
    let key = if version == b'8' || version == b'9' || version == b'4' || version == b'5' {
        use sha1::{Digest, Sha1};
        let mut h = Sha1::new();
        h.update(index);
        Some(h.finalize().to_vec())
    } else {
        None
    };
    Ok(PfsArchive { entries, key })
}

/// Read one entry's bytes, decrypting when the archive has a key.
fn entry_bytes(data: &[u8], arc: &PfsArchive, e: &PfsEntry) -> Result<Vec<u8>> {
    let raw = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
    let mut bytes = raw.to_vec();
    if let Some(key) = &arc.key {
        // Key stream position is the entry's own start (GARbro wraps each
        // entry in its own encrypted stream starting at position 0).
        xor_key(&mut bytes, key);
    }
    Ok(bytes)
}

/// pf2: entries at index offset 8, name_len i32, then name, offset u32,
/// size u32, plus a fixed 0x10 stride (name_len + 0x10 total per record).
fn parse_pf2(data: &[u8]) -> Result<PfsArchive> {
    let index_size = le32(data, 3)? as usize;
    let count = le32(data, 0xb)? as i32;
    if !(0..=4096).contains(&count) {
        return Err(bad(0xb, "sane entry count", &count.to_string()));
    }
    if 7 + index_size > data.len() {
        return Err(bad(3, "index within file", "out of bounds"));
    }
    let index = &data[7..7 + index_size];
    let mut pos = 8usize;
    let mut entries = Vec::with_capacity(count.max(0) as usize);
    for _ in 0..count.max(0) {
        if pos + 4 > index.len() {
            return Err(bad((7 + pos) as u64, "name length", "EOF"));
        }
        let name_len = le32(index, pos)? as usize;
        if name_len == 0 || name_len > 4096 || pos + name_len + 0x10 > index.len() {
            return Err(bad((7 + pos) as u64, "name within index", "out of bounds"));
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&index[pos + 4..pos + 4 + name_len]);
        let name_off = pos + 4 + name_len;
        let offset = le32(index, name_off)? as u64;
        let size = le32(index, name_off + 4)? as u64;
        if offset + size > data.len() as u64 {
            return Err(bad(
                (7 + name_off) as u64,
                "entry within file",
                "out of bounds",
            ));
        }
        entries.push(PfsEntry {
            name: name.into_owned(),
            offset,
            size,
        });
        pos = name_off + 0x10;
    }
    Ok(PfsArchive { entries, key: None })
}

fn parse(data: &[u8]) -> Result<PfsArchive> {
    if data.len() < 7 || &data[..2] != b"pf" {
        return Err(bad(0, "pf magic", "other bytes"));
    }
    match data[2] {
        b'2' => parse_pf2(data),
        b'6' | b'8' => parse_pf(data, data[2]),
        v => Err(bad(2, "pf version 2/6/8", &format!("{:#x}", v))),
    }
}

/// Text: Artemis scenario files commonly carry `.txt` or `.s` extensions;
/// only UTF-8/Shift-JIS `.txt` scripts yield text entries here.
fn text_entries(data: &[u8], arc: &PfsArchive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = entry_bytes(data, arc, e)?;
        let (text, _, had_errors) = encoding_rs::UTF_8.decode(&bytes);
        let enc = if had_errors {
            TextEncoding::ShiftJis
        } else {
            TextEncoding::Utf8
        };
        let (text, _) = if had_errors {
            let (t2, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
            (t2.into_owned(), enc)
        } else {
            (text.into_owned(), enc)
        };
        for (i, line) in text.lines().enumerate() {
            if line.contains('「') || line.contains('。') || line.contains('、') {
                out.push(TextEntry {
                    id: format!("{}:{}", e.name, i + 1),
                    source: line.to_string(),
                    context: Some(format!("line {} in {}", i + 1, e.name)),
                    encoding: enc,
                });
            }
        }
    }
    Ok(out)
}

pub struct ArtemisAdapter;

impl EngineAdapter for ArtemisAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "artemis"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 3);
        if head.len() >= 3
            && &head[..2] == b"pf"
            && (head[2] == b'2' || head[2] == b'6' || head[2] == b'8')
        {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            let mut evidence = vec![format!("magic `pf{}` at offset 0", head[2] as char)];
            if !ext.is_empty() {
                evidence.push(format!("`.{ext}` extension"));
            }
            return Some(Detection::certain("artemis", evidence));
        }
        None
    }

    fn unpack_with(
        &self,
        input: &Path,
        output_dir: &Path,
        _ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse(&data)?;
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

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let arc = parse(&data)?;
        text_entries(&data, &arc)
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
        let arc = parse(&data)?;
        // Rebuild: header + index + data, with the SAME index bytes (so the
        // SHA1 key is preserved) and re-encrypted data region.
        let index_size = le32(&data, 3)? as usize;
        let count = le32(&data, 7)? as i32;
        let _index_blob = data[7..7 + index_size].to_vec();
        let mut entries_out: Vec<(String, Vec<u8>)> = Vec::new();
        for e in &arc.entries {
            let mut bytes = entry_bytes(&data, &arc, e)?;
            if e.name.ends_with(".txt") {
                let id_prefix = format!("{}:", e.name);
                if translations.keys().any(|k| k.starts_with(&id_prefix)) {
                    let (text, _, had_errors) = encoding_rs::UTF_8.decode(&bytes);
                    let enc = if had_errors {
                        TextEncoding::ShiftJis
                    } else {
                        TextEncoding::Utf8
                    };
                    let (text, _) = if had_errors {
                        let (t2, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
                        (t2.into_owned(), enc)
                    } else {
                        (text.into_owned(), enc)
                    };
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
                        bytes = enc.encode(&lines.join("\n"));
                    }
                }
            }
            entries_out.push((e.name.clone(), bytes));
        }
        // Recompute the index with new offsets/sizes (record layout matches
        // the parser), then rebuild data region and re-encrypt if keyed.
        let _version = data[2];
        let mut new_index: Vec<u8> = Vec::new();
        // The index window starts with the count dword; entries follow.
        let leading: u32 = le32(&data[7..], 0)?;
        new_index.extend_from_slice(&leading.to_le_bytes());
        // Body is laid out after the index window; offsets account for the
        // bytes already emitted for preceding records.
        let mut running: u32 = (7 + index_size) as u32;
        for (name, bytes) in &entries_out {
            let nb = encoding_rs::SHIFT_JIS.encode(name).0;
            new_index.extend_from_slice(&(nb.len() as u32).to_le_bytes());
            new_index.extend_from_slice(&nb);
            new_index.extend_from_slice(&(running as u32).to_le_bytes());
            new_index.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
            running += bytes.len() as u32;
        }
        debug_assert_eq!(new_index.len(), index_size, "index layout drift");
        let _ = count;
        // Re-encrypt with the key derived from the NEW index (offsets/sizes
        // changed with translations, so SHA1 differs from the original).
        // Each entry restarts the key at position 0 (GARbro per-entry streams).
        if arc.key.is_some() {
            use sha1::{Digest, Sha1};
            let mut h = Sha1::new();
            h.update(&new_index);
            let new_key = h.finalize().to_vec();
            for (_, bytes) in &mut entries_out {
                xor_key(bytes, &new_key);
            }
        }
        let mut body = Vec::new();
        for (_, bytes) in &entries_out {
            body.extend_from_slice(bytes);
        }
        let mut out = Vec::with_capacity(7 + new_index.len() + body.len());
        out.extend_from_slice(&data[..7]);
        out.extend_from_slice(&new_index);
        out.extend_from_slice(&body);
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
        let rep = ArtemisAdapter
            .unpack(&fixture("artemis.pfs"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        // pf8: entry data is SHA1(index)-XORed; decrypt must yield payload.
        let sc = std::fs::read(dir.path().join("data/scenario.txt")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&sc);
        assert!(t.contains("line"));
        let ui = std::fs::read(dir.path().join("data/ui.dat")).unwrap();
        assert_eq!(ui, b"UIBLOBUIBLOBUIBLOBUIBLOB");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pfs");
        ArtemisAdapter
            .repack(&fixture("artemis.pfs"), &TranslationMap::new(), &out)
            .unwrap();
        let a = std::fs::read(fixture("artemis.pfs")).unwrap();
        let b = std::fs::read(out).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn rebuild_translates_and_reloads() {
        let mut map = TranslationMap::new();
        // scenario.txt line 1 contains SJIS text.
        map.insert("data/scenario.txt:1".into(), "hola artemis".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pfs");
        ArtemisAdapter
            .repack(&fixture("artemis.pfs"), &map, &out)
            .unwrap();
        let rep = ArtemisAdapter.unpack(&out, &dir.path().join("u2")).unwrap();
        assert_eq!(rep.files, 2);
        let sc = std::fs::read(dir.path().join("u2/data/scenario.txt")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&sc);
        assert!(t.contains("hola artemis"));
    }

    #[test]
    fn extract_text() {
        let entries = ArtemisAdapter
            .extract_text(&fixture("artemis.pfs"))
            .unwrap();
        assert!(entries.iter().any(|e| e.id == "data/scenario.txt:1"));
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("artemis.pfs")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
