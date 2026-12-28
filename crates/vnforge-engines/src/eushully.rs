//! Eushully `.ALF` archive adapter, driven by a sibling `SYS4INI.BIN` /
//! `SYS3INI.BIN` index file (GARbro `ArcFormats/Eushully/ArcALF.cs`).
//!
//! The ALF data file itself has no header — the entry list lives in the
//! sibling index, `S4IC`/`S3IC` (LZSS-compressed table after a 0x134/4
//! byte prologue) or `S3IN` (raw table at 0x12C) or `S4AC` (append
//! index, 0x114). The single-file adapter contract means the index is
//! supplied via the `VNFORGE_EUSHULLY_INDEX` option (path to the INI file,
//! read from `OpContext`; the CLI snapshots it from the environment);
//! without
//! it the adapter reports a typed engine error naming the variable.
//!
//! Index table layout after decompression (GARbro `ReadSysIni`):
//! ```text
//! arc_count: i32
//! arc_count names: cstring[0x100] each
//! file_count: i32
//! file_count entries:
//!   name: cstring[0x40], arc_id: i32, file_no: i32,
//!   offset: u32, size: u32
//! ```
//! Entries whose name is `@` are separators and skipped. `probe` keys on
//! the *index file's* magic (S4IC/S3IC/S3IN/S4AC) since the ALF blob is
//! headerless.

use std::path::{Path, PathBuf};

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

/// LZSS decoder matching GARbro `LzssStream` defaults used by ArcALF
/// (frame 0x1000, frame init 0xFEE, 8-bit control MSB-first, 12-bit
/// offset / 4-bit length, count = len + 3).
fn lzss_unpack(input: &[u8]) -> Result<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let frame_len = 0x1000usize;
    let mut frame_pos = 0xFEEusize;
    let mut frame = vec![0u8; frame_len];
    let mut pos = 0usize;
    while pos < input.len() {
        let ctl = input[pos];
        pos += 1;
        for bit in (0..8).rev() {
            if pos >= input.len() {
                return Ok(out);
            }
            if ctl & (1 << bit) != 0 {
                let b = input[pos];
                pos += 1;
                out.push(b);
                frame[frame_pos] = b;
                frame_pos = (frame_pos + 1) % frame_len;
            } else {
                if pos + 1 >= input.len() {
                    return Ok(out);
                }
                let lo = input[pos] as usize;
                let hi = input[pos + 1] as usize;
                pos += 2;
                let offset = ((hi & 0xF0) << 4) | lo;
                let count = (hi & 0x0F) + 3;
                if offset >= frame_len {
                    return Err(bad(pos as u64, "LZSS offset within frame", "out of range"));
                }
                let mut offset = offset;
                for _ in 0..count {
                    let b = frame[offset];
                    out.push(b);
                    frame[frame_pos] = b;
                    frame_pos = (frame_pos + 1) % frame_len;
                    offset = (offset + 1) % frame_len;
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct AlfEntry {
    name: String,
    offset: u32,
    size: u32,
}

#[derive(Debug)]
struct SysIni {
    /// Entry lists per archive *file name* (uppercase key, GARbro uses a
    /// case-insensitive dictionary).
    arcs: Vec<(String, Vec<AlfEntry>)>,
}

fn cstring(b: &[u8], off: usize, max: usize) -> Result<(String, usize)> {
    let seg = b
        .get(off..off + max)
        .ok_or_else(|| bad(off as u64, "cstring field", "EOF"))?;
    let nul = seg
        .iter()
        .position(|&x| x == 0)
        .ok_or_else(|| bad(off as u64, "NUL-terminated string", "unterminated"))?;
    let (s, _, _) = encoding_rs::SHIFT_JIS.decode(&seg[..nul]);
    Ok((s.into_owned(), nul))
}

fn parse_sys_ini(data: &[u8]) -> Result<SysIni> {
    if data.len() < 8 {
        return Err(bad(0, "S4IC/S3IC/S3IN header", "short file"));
    }
    let (table, _prologue): (Vec<u8>, usize) = if data.starts_with(b"S4AC") {
        let packed_size = le32(data, 0x114)? as usize;
        (
            lzss_unpack(
                data.get(0x118..0x118 + packed_size)
                    .ok_or_else(|| bad(0x114, "packed index within file", "out of bounds"))?,
            )?,
            0,
        )
    } else if data.starts_with(b"S4IC") || data.starts_with(b"S3IC") {
        let packed_size = le32(data, 0x134)? as usize;
        (
            lzss_unpack(
                data.get(0x138..0x138 + packed_size)
                    .ok_or_else(|| bad(0x134, "packed index within file", "out of bounds"))?,
            )?,
            0,
        )
    } else if data.starts_with(b"S3IN") {
        (
            data.get(0x12C..)
                .ok_or_else(|| bad(0x12C, "raw index", "EOF"))?
                .to_vec(),
            0,
        )
    } else {
        return Err(bad(0, "S4AC/S4IC/S3IC/S3IN magic", "other bytes"));
    };
    let t = &table;
    let mut pos = 0usize;
    let arc_count = le32(t, pos)? as i64;
    pos += 4;
    if arc_count <= 0 || arc_count > 0x10000 {
        return Err(bad(0, "sane archive count", &arc_count.to_string()));
    }
    let mut arcs = Vec::with_capacity(arc_count as usize);
    for _ in 0..arc_count {
        let (name, nul) = cstring(t, pos, 0x100)?;
        pos += 0x100;
        let _ = nul;
        arcs.push((name, Vec::new()));
    }
    let file_count = le32(t, pos)? as i64;
    pos += 4;
    if file_count <= 0 || file_count > 0x100000 {
        return Err(bad(pos as u64, "sane file count", &file_count.to_string()));
    }
    for _ in 0..file_count {
        let (name, _) = cstring(t, pos, 0x40)?;
        pos += 0x40;
        let arc_id = le32(t, pos)? as i64;
        pos += 4;
        pos += 4; // file number
        let offset = le32(t, pos)?;
        pos += 4;
        let size = le32(t, pos)?;
        pos += 4;
        if name == "@" {
            continue;
        }
        if arc_id < 0 || arc_id >= arc_count {
            return Err(bad(pos as u64, "archive id within range", "out of bounds"));
        }
        let list = &mut arcs[arc_id as usize].1;
        list.push(AlfEntry { name, offset, size });
    }
    Ok(SysIni { arcs })
}

/// Resolve the index path: the `VNFORGE_EUSHULLY_INDEX` option (already
/// resolved from the OpContext), else the sibling `sys4ini.bin` /
/// `sys3ini.bin` next to the ALF file (GARbro probes the same names
/// first).
fn index_path_for(alf: &Path, index_override: Option<&str>) -> Result<PathBuf> {
    if let Some(p) = index_override {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Ok(pb);
        }
        return Err(VnforgeError::engine(
            "eushully",
            "VNFORGE_EUSHULLY_INDEX points to a non-existent file",
        ));
    }
    let dir = alf.parent().unwrap_or_else(|| Path::new("."));
    for cand in ["sys4ini.bin", "sys3ini.bin"] {
        let p = dir.join(cand);
        if p.exists() {
            return Ok(p);
        }
    }
    Err(VnforgeError::missing_key(
        "eushully",
        "VNFORGE_EUSHULLY_INDEX",
        "ALF archives need their sibling index (sys4ini.bin / sys3ini.bin) \
         or an explicit path to the INI file",
    ))
}

/// Parse the S4IC index and return the entry list for the *ALF file's* name.
fn entries_for(alf: &Path, index_override: Option<&str>) -> Result<(Vec<AlfEntry>, Vec<u8>)> {
    let index_path = index_path_for(alf, index_override)?;
    let index = std::fs::read(&index_path).map_err(|e| VnforgeError::io(&index_path, e))?;
    let ini = parse_sys_ini(&index)?;
    let alf_name = alf
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_uppercase();
    let key = alf_name.trim_end_matches(".ALF").to_string() + ".ALF";
    let found: Option<&Vec<AlfEntry>> = ini
        .arcs
        .iter()
        .find(|(n, _)| n.to_uppercase() == key)
        .map(|(_, list)| list);
    let list: Vec<AlfEntry> = found.cloned().ok_or_else(|| {
        VnforgeError::engine(
            "eushully",
            format!("index has no entry list for `{}`", alf_name),
        )
    })?;
    let data = std::fs::read(alf).map_err(|e| VnforgeError::io(alf, e))?;
    Ok((list, data))
}

fn text_entries(list: &[AlfEntry], data: &[u8]) -> Vec<TextEntry> {
    let mut out = Vec::new();
    for e in list {
        if !e.name.ends_with(".txt") {
            continue;
        }
        let bytes = data
            .get(e.offset as usize..(e.offset + e.size) as usize)
            .unwrap_or_default();
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(bytes);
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
    out
}

pub struct EushullyAdapter;

impl EngineAdapter for EushullyAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "eushully"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("same-size text edits only"),
            extract_text: Support::Partial("plain .txt only"),
            required_keys: vec![KeySpec {
                name: "VNFORGE_EUSHULLY_INDEX",
                description: "path to the ALF-side index file (sys4ini.bin / sys3ini.bin / \
a .AAI), needed only when the sibling files are not probed automatically",
                format: KeyFormat::FilePath,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // The ALF blob is headerless; only the INI carries a magic. Probe
        // on the INI so `detect` routes the pair, and on a bare .alf we
        // stay silent (unknown format, as GARbro TryOpen yields null).
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == b"S4IC"
            || head.as_slice() == b"S3IC"
            || head.as_slice() == b"S3IN"
            || head.as_slice() == b"S4AC"
        {
            return Some(Detection::certain(
                "eushully",
                vec![format!(
                    "Eushully INI magic `{}` at offset 0",
                    String::from_utf8_lossy(&head)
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
        let (list, data) = entries_for(input, ctx.options.get("VNFORGE_EUSHULLY_INDEX"))?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &list {
            let bytes = data
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset as u64, "entry within file", "out of bounds"))?
                .to_vec();
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: list.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let (list, data) = entries_for(input, ctx.options.get("VNFORGE_EUSHULLY_INDEX"))?;
        Ok(text_entries(&list, &data))
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        ctx: &OpContext,
    ) -> Result<()> {
        // The INI (the real index) cannot be rewritten by us: GARbro marks
        // the format CanWrite=false and the offsets live in a second file.
        // Supported path: byte-identical copy, or translated text blobs
        // rewritten in place (sizes equal) when translations preserve the
        // byte length — otherwise a typed Unsupported error explains why.
        let (list, data) = entries_for(input, ctx.options.get("VNFORGE_EUSHULLY_INDEX"))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let mut out = data.clone();
        let mut applied = 0usize;
        for e in &list {
            if !e.name.ends_with(".txt") {
                continue;
            }
            let id_prefix = format!("{}:", e.name);
            if !translations.keys().any(|k| k.starts_with(&id_prefix)) {
                continue;
            }
            let plain = out
                .get(e.offset as usize..(e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset as u64, "entry within file", "out of bounds"))?;
            let (text, _, _) = encoding_rs::SHIFT_JIS.decode(plain);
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
                let bytes = TextEncoding::ShiftJis.encode(&lines.join("\n"));
                if bytes.len() != e.size as usize {
                    return Err(VnforgeError::Unsupported {
                        engine: "eushully",
                        op: "repack with size-changing translations (offsets live in the sibling INI)",
                    });
                }
                out[e.offset as usize..(e.offset + e.size) as usize].copy_from_slice(&bytes);
                applied += 1;
            }
        }
        let _ = applied;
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

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn parse_and_unpack() {
        let _g = env_lock();
        std::env::set_var("VNFORGE_EUSHULLY_INDEX", fixture("eushully_sys4ini.bin"));
        let dir = tempfile::tempdir().unwrap();
        let rep = EushullyAdapter
            .unpack(&fixture("eushully.alf"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let txt = std::fs::read(dir.path().join("ev01.txt")).unwrap();
        assert_eq!(
            txt,
            TextEncoding::ShiftJis.encode("「エウシュリー」のテスト。")
        );
        let png = std::fs::read(dir.path().join("bg01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-fake-alf");
        std::env::remove_var("VNFORGE_EUSHULLY_INDEX");
    }

    #[test]
    fn missing_index_is_typed_error() {
        let _g = env_lock();
        std::env::remove_var("VNFORGE_EUSHULLY_INDEX");
        let dir = tempfile::tempdir().unwrap();
        let err = EushullyAdapter
            .unpack(&fixture("eushully.alf"), dir.path())
            .unwrap_err();
        assert!(
            matches!(err, VnforgeError::MissingKey { variable, .. }
                if variable == "VNFORGE_EUSHULLY_INDEX"),
            "got {err:?}"
        );
        assert!(err.to_string().contains("VNFORGE_EUSHULLY_INDEX"), "{err}");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let _g = env_lock();
        std::env::set_var("VNFORGE_EUSHULLY_INDEX", fixture("eushully_sys4ini.bin"));
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.alf");
        EushullyAdapter
            .repack(&fixture("eushully.alf"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("eushully.alf")).unwrap(),
            std::fs::read(out).unwrap()
        );
        std::env::remove_var("VNFORGE_EUSHULLY_INDEX");
    }

    #[test]
    fn corrupt_ini_errors_typed() {
        let data = std::fs::read(fixture("eushully_sys4ini.bin")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_sys_ini(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }
}
