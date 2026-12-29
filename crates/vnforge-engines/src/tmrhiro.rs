//! Tmr-Hiro ADV System adapter (`.PAC` v1/v2, Marigold-era titles).
//!
//! Port of TheVNConnoisseur/PACkager (MIT): `Pac/Unpacker.cs`,
//! `Pac/Packer.cs`. Layout:
//!
//! ```text
//! 0x00  u16 count · u8 name_len · u32 raw_data_offset   (7-byte header)
//! index (at 0x07): count ×
//!   v1: name[name_len] · u32 offset · u32 size           (rel. to data)
//!   v2: name[name_len] · u64 offset · u32 size
//! data (at raw_data_offset): file blobs back to back
//! ```
//! Version detection is arithmetic (Unpacker.GetVersion): the raw offset
//! must equal 7 + count·(name_len+8) for v1 or 7 + count·(name_len+12) for
//! v2 — a strong structural signature (the only difference between the
//! versions is the offset width). Names are CP932, space/NUL padded, and
//! carry no extension: PACkager guesses extensions from content (`.srp`
//! scripts, `.grd` images, `.ogg`, `.var`, `.twav`), which we reproduce.
//!
//! No script-text layer: the `.srp` script format has no public reference
//! (PACkager stops at the container), so text stays a documented
//! limitation rather than a guess. Repack: empty map ⇒ byte-identical
//! copy; rebuild rewrites header + index (name fields verbatim) and keeps
//! the data region verbatim — with no text layer the rebuild is
//! structurally identical to the original.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const HEADER_LEN: usize = 7;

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

fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "u64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    V1,
    V2,
}

impl Version {
    fn record_len(self, name_len: usize) -> usize {
        match self {
            Self::V1 => name_len + 8,
            Self::V2 => name_len + 12,
        }
    }
}

#[derive(Debug, Clone)]
struct PacEntry {
    /// Verbatim fixed-width name field (original padding preserved).
    name_field: Vec<u8>,
    /// Decoded display name (trimmed CP932).
    name: String,
    offset: u64,
    size: u64,
}

#[derive(Debug)]
struct TmrPac {
    version: Version,
    name_len: usize,
    raw_data_offset: usize,
    entries: Vec<PacEntry>,
}

fn parse_pac(data: &[u8]) -> Result<TmrPac> {
    if data.len() < HEADER_LEN {
        return Err(bad(0, "7-byte PAC header", "short file"));
    }
    let count = le16(data, 0)? as usize;
    let name_len = data[2] as usize;
    let raw_data_offset = le32(data, 3)? as usize;
    if name_len == 0 || name_len > 0x40 {
        return Err(bad(2, "name length 1..=0x40", name_len.to_string()));
    }
    // Unpacker.GetVersion: the raw offset is derived from the index size.
    let v1_end = HEADER_LEN
        + count
            .checked_mul(name_len + 8)
            .ok_or_else(|| VnforgeError::engine("tmrhiro", "index size overflow"))?;
    let v2_end = HEADER_LEN
        + count
            .checked_mul(name_len + 12)
            .ok_or_else(|| VnforgeError::engine("tmrhiro", "index size overflow"))?;
    let version = if raw_data_offset == v1_end && raw_data_offset <= data.len() {
        Version::V1
    } else if raw_data_offset == v2_end && raw_data_offset <= data.len() {
        Version::V2
    } else {
        return Err(bad(
            3,
            format!("raw data offset {v1_end} (v1) or {v2_end} (v2)"),
            raw_data_offset.to_string(),
        ));
    };
    if count > 100_000 {
        return Err(bad(0, "sane entry count", count.to_string()));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = HEADER_LEN + i * version.record_len(name_len);
        let rec = data
            .get(base..base + version.record_len(name_len))
            .ok_or_else(|| bad(base as u64, "index record", "truncated"))?;
        let name_field = rec[..name_len].to_vec();
        // The reference does `.Trim().Replace("\0", "")`: drop NULs, then
        // leading/trailing whitespace.
        let mut name_trim: Vec<u8> = name_field.iter().copied().filter(|&b| b != 0).collect();
        while matches!(name_trim.last(), Some(b' ') | Some(b'\t')) {
            name_trim.pop();
        }
        let name_trim: Vec<u8> = name_trim
            .iter()
            .skip_while(|&&b| b == b' ' || b == b'\t')
            .copied()
            .collect();
        let _ = &name_trim;
        let name = TextEncoding::ShiftJis.decode(&name_trim);
        let (offset, size) = match version {
            Version::V1 => (le32(rec, name_len)? as u64, le32(rec, name_len + 4)? as u64),
            Version::V2 => (le64(rec, name_len)?, le32(rec, name_len + 8)? as u64),
        };
        let end = offset
            .checked_add(size)
            .ok_or_else(|| VnforgeError::engine("tmrhiro", "entry size overflow"))?;
        if raw_data_offset as u64 + end > data.len() as u64 {
            return Err(bad(
                (base + name_len) as u64,
                "entry within file",
                format!("offset {offset}, size {size}"),
            ));
        }
        entries.push(PacEntry {
            name_field,
            name,
            offset,
            size,
        });
    }
    Ok(TmrPac {
        version,
        name_len,
        raw_data_offset,
        entries,
    })
}

fn entry_bytes<'a>(data: &'a [u8], pac: &TmrPac, e: &PacEntry) -> Result<&'a [u8]> {
    let start = pac.raw_data_offset + e.offset as usize;
    let end = start
        .checked_add(e.size as usize)
        .ok_or_else(|| VnforgeError::engine("tmrhiro", "entry size overflow"))?;
    data.get(start..end).ok_or_else(|| {
        bad(
            start as u64,
            "entry within file bounds",
            format!("end {end} beyond file length {}", data.len()),
        )
    })
}

/// PACkager `GetExtensions` content sniffing (names carry no extension).
fn guess_extension(blob: &[u8]) -> &'static str {
    let n = blob.len();
    // SRP: i16 at end-2 == 3 and i16 at end-4 == 0x10
    if n >= 4 {
        let a = u16::from_le_bytes(blob[n - 2..].try_into().unwrap());
        let b = u16::from_le_bytes(blob[n - 4..n - 2].try_into().unwrap());
        if a == 3 && b == 0x10 {
            return "srp";
        }
    }
    // OggS
    if n >= 4 && &blob[..4] == b"OggS" {
        return "ogg";
    }
    // GRD: version 1/2, channel byte A1/A2/01, bpp 24/32, size equation
    if n >= 32
        && matches!(blob.first(), Some(1) | Some(2))
        && matches!(blob.get(1), Some(0xA1) | Some(0xA2) | Some(1))
        && blob
            .get(6..8)
            .and_then(|s| s.try_into().ok())
            .map(u16::from_le_bytes)
            .is_some_and(|bpp| bpp == 24 || bpp == 32)
        && 32u64
            .checked_add(
                le32(blob, 16).unwrap_or(u32::MAX) as u64
                    + le32(blob, 20).unwrap_or(u32::MAX) as u64
                    + le32(blob, 24).unwrap_or(u32::MAX) as u64
                    + le32(blob, 28).unwrap_or(u32::MAX) as u64,
            )
            .is_some_and(|sum| sum == n as u64)
    {
        return "grd";
    }
    // var: "[END]" trailer
    if n >= 5 {
        let trailer = &blob[n - 5..];
        if trailer == b"[END]" {
            return "var";
        }
    }
    // twav: 0x44 first byte, size check (PCM stereo 44.1kHz 16-bit)
    if n >= 9 && blob.first() == Some(&0x44) {
        if let Some(sz) = blob
            .get(5..9)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
        {
            if n as u64 == sz as u64 + 9 {
                return "twav";
            }
        }
    }
    ""
}

fn output_name(e: &PacEntry, data: &[u8], pac: &TmrPac) -> String {
    match guess_extension(entry_bytes(data, pac, e).unwrap_or_default()) {
        "" => e.name.clone(),
        ext => format!("{}.{}", e.name, ext),
    }
}

// ---------------------------------------------------------------------------
// SRP script layer (TmrHiroAdvSystemCodeScript.cs port)

/// Extract TextEntries from one `.srp` payload.
fn push_srp_entries(out: &mut Vec<TextEntry>, file: &str, blob: &[u8]) -> Result<()> {
    let instrs = parse_srp(blob)?;
    for (idx, ins) in instrs.iter().enumerate() {
        if ins.kind == SrpKind::Other {
            continue;
        }
        let (start, end) = srp_text_range(ins);
        let text = vnforge_core::TextEncoding::ShiftJis.decode(&blob[start..end]);
        match ins.kind {
            SrpKind::Message => {
                // `name,message` (with \\n escapes) or a bare message
                let (name, msg) = match text.split_once(',') {
                    Some((n, m)) if !m.is_empty() => (Some(n), m),
                    _ => (None, text.as_str()),
                };
                if let Some(n) = name.filter(|n| !n.is_empty()) {
                    out.push(TextEntry {
                        id: format!("{file}:{idx}:nm"),
                        source: n.replace("\\n", "\n"),
                        context: Some(format!("instruction {idx} (speaker name)")),
                        encoding: vnforge_core::TextEncoding::ShiftJis,
                    });
                }
                if !msg.is_empty() {
                    out.push(TextEntry {
                        id: format!("{file}:{idx}:tx"),
                        source: msg.replace("\\n", "\n"),
                        context: Some(format!("instruction {idx} (message)")),
                        encoding: vnforge_core::TextEncoding::ShiftJis,
                    });
                }
            }
            SrpKind::Select => {
                for (k, (choice, label)) in srp_select_groups(&text).into_iter().enumerate() {
                    if choice.is_empty() {
                        continue;
                    }
                    out.push(TextEntry {
                        id: format!("{file}:{idx}:c{k}"),
                        source: choice,
                        context: Some(format!("instruction {idx} (choice -> {label})")),
                        encoding: vnforge_core::TextEncoding::ShiftJis,
                    });
                }
            }
            SrpKind::Other => unreachable!(),
        }
    }
    Ok(())
}

const SRP_MSG_OPCODE: u32 = 0x0015_0050;
const SRP_SELECT_OPCODE: u32 = 0x0014_0010;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SrpKind {
    Message,
    Select,
    Other,
}

#[derive(Debug, Clone)]
struct SrpInstruction {
    off: usize,
    len: usize,
    kind: SrpKind,
}

/// Parse an `.srp` script into its instruction walk.
fn parse_srp(data: &[u8]) -> Result<Vec<SrpInstruction>> {
    if data.len() < 4 {
        return Err(bad(0, "SRP header", "short file"));
    }
    let count = le32(data, 0)? as usize;
    if !(1..=1_000_000).contains(&count) {
        return Err(bad(0, "sane instruction count", count.to_string()));
    }
    let mut instrs = Vec::new();
    let mut pos = 4usize;
    for i in 0..count {
        let at = pos;
        if pos + 6 > data.len() {
            return Err(bad(pos as u64, "instruction within file", "overrun"));
        }
        let len_minus_2 = i16::from_le_bytes(
            data[pos..pos + 2]
                .try_into()
                .map_err(|_| bad(pos as u64, "i16", "EOF"))?,
        ) as usize;
        let len = len_minus_2 + 2;
        if len < 6 || pos + len > data.len() {
            return Err(bad(
                at as u64,
                "instruction length >= 6 and within file",
                len.to_string(),
            ));
        }
        let opcode = le32(data, pos + 2)?;
        let kind = if opcode == SRP_MSG_OPCODE || (opcode & 0xFFFF) == 0 {
            SrpKind::Message
        } else if opcode == SRP_SELECT_OPCODE {
            SrpKind::Select
        } else {
            SrpKind::Other
        };
        let min_text_off = match kind {
            SrpKind::Message => 6,
            SrpKind::Select => 9,
            SrpKind::Other => 0,
        };
        if len < min_text_off {
            return Err(bad(
                at as u64,
                "instruction long enough for its opcode",
                len.to_string(),
            ));
        }
        instrs.push(SrpInstruction { off: at, len, kind });
        pos += len;
        let _ = i;
    }
    Ok(instrs)
}

/// Byte range of an instruction's text.
fn srp_text_range(ins: &SrpInstruction) -> (usize, usize) {
    let start = ins.off
        + match ins.kind {
            SrpKind::Message => 6,
            SrpKind::Select => 9,
            SrpKind::Other => 6,
        };
    (start, ins.off + ins.len)
}

/// Split a select payload into ` dchoice,label` groups (choice, label).
fn srp_select_groups(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(rel) = text[search..].find(" d") {
        let start = search + rel + 2;
        let rest = &text[start..];
        let Some(comma) = rest.find(',') else {
            break;
        };
        let label: String = rest[comma + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if label.is_empty() {
            search = start;
            continue;
        }
        out.push((rest[..comma].to_string(), label.clone()));
        search = start + comma + 1 + label.len();
    }
    out
}

/// Splice translated choices into the select payload, keeping labels,
/// ` d` markers and inter-group separators verbatim. ASCII commas in a
/// translation become full-width (they would break the group grammar —
/// VNTT does the same in `GetNextString`).
fn srp_select_splice(orig: &str, translated: &[Option<String>]) -> String {
    let mut out = String::new();
    let mut last = 0usize;
    let mut k = 0usize;
    let mut search = 0usize;
    while let Some(rel) = orig[search..].find(" d") {
        let start = search + rel + 2;
        let rest = &orig[start..];
        let Some(comma) = rest.find(',') else {
            break;
        };
        let label_len = rest[comma + 1..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .count();
        if label_len == 0 {
            search = start;
            continue;
        }
        let choice_end = start + comma;
        out.push_str(&orig[last..start]);
        let choice = &orig[start..choice_end];
        match translated.get(k).and_then(|t| t.clone()) {
            Some(t) => out.push_str(&t.replace(',', "，")),
            None => out.push_str(choice),
        }
        last = choice_end;
        k += 1;
        search = choice_end + 1 + label_len;
    }
    out.push_str(&orig[last..]);
    out
}

/// Apply translations to one script, splicing texts and patching the
/// length words (BinaryPatcher discipline: copy up to each text start,
/// replace, patch the i16 measured from the instruction start).
fn rebuild_srp(
    data: &[u8],
    instrs: &[SrpInstruction],
    lookup: &dyn Fn(&str) -> Option<String>,
    id_prefix: &str,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut last = 0usize;
    let mut idx = 0usize; // instruction index (id component)
    for ins in instrs {
        if ins.kind == SrpKind::Other {
            continue; // copied verbatim below via the last cursor
        }
        let (text_start, text_end) = srp_text_range(ins);
        if text_start > text_end || text_end > data.len() {
            return Err(bad(
                text_start as u64,
                "instruction text within file",
                "overrun",
            ));
        }
        let orig = vnforge_core::TextEncoding::ShiftJis.decode(&data[text_start..text_end]);
        let new_text = match ins.kind {
            SrpKind::Message => {
                // `name,message` or a bare message; `\n` escapes
                let name_t = lookup(&format!("{id_prefix}:{idx}:nm"));
                let msg_t = lookup(&format!("{id_prefix}:{idx}:tx"));
                match orig.split_once(',') {
                    Some((name, msg)) if !msg.is_empty() => {
                        let n = name_t
                            .as_deref()
                            .map(|t| t.replace(',', "，"))
                            .unwrap_or_else(|| name.to_string());
                        let m = msg_t
                            .as_deref()
                            .map(|t| t.replace(',', "，"))
                            .unwrap_or_else(|| msg.to_string());
                        format!("{n},{m}")
                    }
                    _ => msg_t
                        .as_deref()
                        .map(|m| m.replace(',', "，"))
                        .unwrap_or_else(|| orig.clone()),
                }
            }
            SrpKind::Select => {
                let groups = srp_select_groups(&orig);
                let translated: Vec<Option<String>> = groups
                    .iter()
                    .enumerate()
                    .map(|(k, _)| lookup(&format!("{id_prefix}:{idx}:c{k}")))
                    .collect();
                srp_select_splice(&orig, &translated)
            }
            SrpKind::Other => unreachable!(),
        };
        let new_bytes = vnforge_core::TextEncoding::ShiftJis.encode(&new_text);
        out.extend_from_slice(&data[last..text_start]);
        let instr_out_start = out.len() - (text_start - ins.off);
        out.extend_from_slice(&new_bytes);
        // patch the i16 length word (total instruction bytes - 2)
        let total = (out.len() - instr_out_start - 2) as i16;
        out[instr_out_start..instr_out_start + 2].copy_from_slice(&total.to_le_bytes());
        last = ins.off + ins.len;
        idx += 1;
    }
    out.extend_from_slice(&data[last..]);
    Ok(out)
}

// ---------------------------------------------------------------------------

pub struct TmrHiroAdapter;

impl EngineAdapter for TmrHiroAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "tmrhiro"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // No magic: the arithmetic version check IS the signature.
        if let Ok(data) = std::fs::read(path) {
            if parse_pac(&data).is_ok() {
                return Some(Detection::heuristic(
                    "tmrhiro",
                    0.45,
                    vec!["7-byte header, index arithmetic matches PAC v1/v2 layout".into()],
                ));
            }
        }
        match path.extension().and_then(|e| e.to_str())? {
            "pac" | "PAC" => Some(Detection::heuristic(
                "tmrhiro",
                0.25,
                vec!["`.pac` extension (validated on parse)".into()],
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
            let blob = entry_bytes(&data, &pac, e)?;
            let name = output_name(e, &data, &pac);
            write_entry(output_dir, &name, blob)?;
            files += 1;
            total_bytes += blob.len() as u64;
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
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let mut out = Vec::new();
        if let Ok(pac) = parse_pac(&data) {
            for e in &pac.entries {
                let blob = entry_bytes(&data, &pac, e)?;
                if guess_extension(blob) == "srp" {
                    push_srp_entries(&mut out, &format!("{}.srp", e.name), blob)?;
                }
            }
        } else {
            // stand-alone .srp script
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script.srp");
            push_srp_entries(&mut out, name, &data)?;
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
        let pac = parse_pac(&data)?;
        // Payloads: translated .srp scripts spliced with patched length
        // words, everything else verbatim.
        let mut payloads: Vec<Vec<u8>> = Vec::with_capacity(pac.entries.len());
        for e in &pac.entries {
            let blob = entry_bytes(&data, &pac, e)?;
            if guess_extension(blob) == "srp" {
                let instrs = parse_srp(blob)?;
                let id_prefix = format!("{}.srp", e.name);
                let rebuilt = rebuild_srp(
                    blob,
                    &instrs,
                    &|id| translations.get(id).cloned(),
                    &id_prefix,
                )?;
                payloads.push(rebuilt);
            } else {
                payloads.push(blob.to_vec());
            }
        }
        // Rebuild: header + index with verbatim name fields, offsets
        // recomputed over the new payload sizes (translated .srp scripts
        // grow/shrink), payloads re-emitted in order.
        let mut header = Vec::new();
        header.extend_from_slice(&(pac.entries.len() as u16).to_le_bytes());
        header.push(pac.name_len as u8);
        header.extend_from_slice(&(pac.raw_data_offset as u32).to_le_bytes());
        let mut index = Vec::new();
        let mut cursor: u64 = 0;
        for (e, blob) in pac.entries.iter().zip(payloads.iter()) {
            index.extend_from_slice(&e.name_field);
            match pac.version {
                Version::V1 => index.extend_from_slice(&(cursor as u32).to_le_bytes()),
                Version::V2 => index.extend_from_slice(&cursor.to_le_bytes()),
            }
            index.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            cursor += blob.len() as u64;
        }
        let mut out = header;
        out.extend_from_slice(&index);
        for blob in &payloads {
            out.extend_from_slice(blob);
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
        let rep = TmrHiroAdapter
            .unpack(&fixture("tmrhiro.pac"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert!(std::fs::read(dir.path().join("script1.srp")).is_ok());
        assert!(std::fs::read(dir.path().join("bg001.grd")).is_ok());
        assert!(std::fs::read(dir.path().join("bgm001.ogg")).is_ok());
        let v1 = parse_pac(&std::fs::read(fixture("tmrhiro_v1.pac")).unwrap()).unwrap();
        assert_eq!(v1.version, Version::V1);
        assert_eq!(v1.entries.len(), 2);
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("tmrhiro.pac")).unwrap();
        // Break the arithmetic: name_len that no longer matches.
        let mut bad_data = data.clone();
        bad_data[2] = 0x11;
        let err = parse_pac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
        // Zero name length is typed too.
        let mut bad_data = data.clone();
        bad_data[2] = 0;
        let err = parse_pac(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err}");
    }

    #[test]
    fn detection_via_registry() {
        let registry = crate::default_registry();
        let det = registry.detect(&fixture("tmrhiro.pac")).unwrap();
        assert_eq!(det.engine, "tmrhiro");
        assert!(det.confidence > 0.4);
    }

    #[test]
    fn extract_text_finds_srp_dialogue() {
        let entries = TmrHiroAdapter
            .extract_text(&fixture("tmrhiro.pac"))
            .unwrap();
        // message with name: `name,message` split
        assert!(entries.iter().any(|e| e.source == "橘　伊織"));
        assert!(entries
            .iter()
            .any(|e| e.source.contains("静かな昼下がり") && e.source.contains('\n')));
        // bare message
        assert!(entries.iter().any(|e| e.source.contains("放課後の廊下")));
        // select choices
        assert!(entries.iter().any(|e| e.source == "日向へ行く"));
        assert!(entries.iter().any(|e| e.source == "戻る"));
        assert!(entries
            .iter()
            .any(|e| e.context.as_deref().unwrap().contains("choice -> ev_day")));
        // ids are stable: file:instr:slot
        assert!(entries.iter().all(|e| e.id.starts_with("script1.srp:")));
    }

    #[test]
    fn translated_srp_roundtrips() {
        let entries = TmrHiroAdapter
            .extract_text(&fixture("tmrhiro.pac"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            if e.source.contains("静かな昼下がり") {
                map.insert(
                    e.id.clone(),
                    "The quiet afternoon,\nsitting by the window.".into(),
                );
            }
            if e.source == "日向へ行く" {
                map.insert(e.id.clone(), "Go to the sunny spot".into());
            }
        }
        assert!(!map.is_empty());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pac");
        TmrHiroAdapter
            .repack(&fixture("tmrhiro.pac"), &map, &out)
            .unwrap();
        // re-extract: the translation is present with the [n]-equivalent
        // newline re-escaped, the select choice spliced in place
        let rebuilt = TmrHiroAdapter.extract_text(&out).unwrap();
        let m = rebuilt
            .iter()
            .find(|e| e.source.contains("quiet afternoon"))
            .unwrap();
        assert!(m.source.contains('\n'));
        assert!(rebuilt.iter().any(|e| e.source == "Go to the sunny spot"));
        // untranslated strings survive (labels, other choices, messages)
        assert!(rebuilt.iter().any(|e| e.source == "戻る"));
        assert!(rebuilt.iter().any(|e| e.source.contains("放課後の廊下")));
        // and the PAC re-parses with three entries
        let pac2 = parse_pac(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(pac2.entries.len(), 3);
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["tmrhiro.pac", "tmrhiro_v1.pac"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.pac");
            TmrHiroAdapter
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
    fn rebuild_with_nonempty_map_reparses() {
        let mut map = TranslationMap::new();
        map.insert("unused".into(), "x".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pac");
        TmrHiroAdapter
            .repack(&fixture("tmrhiro.pac"), &map, &out)
            .unwrap();
        let rebuilt = std::fs::read(&out).unwrap();
        // The rebuild is structurally identical (no text layer).
        assert_eq!(rebuilt, std::fs::read(fixture("tmrhiro.pac")).unwrap());
        let pac2 = parse_pac(&rebuilt).unwrap();
        assert_eq!(pac2.version, Version::V2);
        assert_eq!(pac2.entries.len(), 3);
    }
}
