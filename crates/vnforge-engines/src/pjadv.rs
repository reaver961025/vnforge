//! PJADV engine adapter (Lillian / Pajamas Soft / bootUP!, ~2006-2023).
//!
//! Port of ZQF-ReVN/RxPJADV `Core/*.cpp` (TextDataDat, ScenarioDat,
//! TextManager, Pack_V2). Three file kinds share this adapter:
//!
//! ```text
//! PAC2 pack (GAMEDAT PAC2): sig[12] + count u32 + count x name[32] +
//!     count x {offset u32 (relative to end of header), size u32} + data
//! textdata.bin (PJADV_TF0001): sig[12] + text_count u32 + cp932 strings,
//!     each followed by a second NUL (GetText offsets are ABSOLUTE)
//! scenario.dat (PJADV_SF0001): sig[12] + flag u32 + 16 unknown bytes +
//!     command stream; command size = first byte of the op dword
//!     (0x00 / >0x7F -> 4 raw data bytes)
//! ```
//! Text commands (TextManager.cpp):
//! `0x80000307`/`0x80000406` dialogue (name=dword[2], msg=dword[3]),
//! `0x01010203`/`0x01010804` select (dword[1]), `0x01000D02` chapter
//! (dword[1]), `0x03000303` save/load comment (dword[2]).
//!
//! Repack follows the reference `Import`: translated strings are APPENDED to
//! textdata.bin (originals keep their offsets, so unrelated references stay
//! valid) and the command operands are repointed, exactly like
//! `TextDataDat::AppendText` + the in-place `code_ptr` patches. On a loose
//! `scenario.dat` the rebuilt companion `textdata.bin` is written next to the
//! output (the reference also produces both `.new` files).
//!
//! Documented gap: some games ship `textdata.bin` XORed with a progressive
//! key (`byte ^= key; key += 0x5C` — the reference ships a separate
//! TextdataDat_Cryptor); the initial key is not in the public sources, so
//! those variants are not decoded here.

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

// ---------------------------------------------------------------- PAC2 pack

#[derive(Debug, Clone)]
struct Pac2Entry {
    name: String,
    offset: u64, // relative to end of header
    size: u64,
}

fn parse_pac2(data: &[u8]) -> Result<Vec<Pac2Entry>> {
    if data.len() < 16 {
        return Err(bad(0, "GAMEDAT PAC2 header", "short file"));
    }
    if &data[..12] != b"GAMEDAT PAC2" {
        return Err(bad(0, "GAMEDAT PAC2", "other bytes"));
    }
    let count = le32(data, 12)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(12, "sane entry count", &count.to_string()));
    }
    let names_end = 16 + 32 * count;
    let infos_end = names_end + 8 * count;
    if infos_end > data.len() {
        return Err(bad(16, "index within file", "truncated"));
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let name_region = &data[16 + 32 * i..16 + 32 * (i + 1)];
        let nul = name_region.iter().position(|&b| b == 0).unwrap_or(32);
        let name = String::from_utf8_lossy(&name_region[..nul]).into_owned();
        if name.is_empty() {
            return Err(bad((16 + 32 * i) as u64, "non-empty entry name", "empty"));
        }
        let info_at = names_end + 8 * i;
        let offset = le32(data, info_at)? as u64;
        let size = le32(data, info_at + 4)? as u64;
        let end = infos_end as u64 + offset + size;
        if end > data.len() as u64 {
            return Err(bad(info_at as u64, "entry within file", "out of bounds"));
        }
        entries.push(Pac2Entry {
            name,
            offset: infos_end as u64 + offset,
            size,
        });
    }
    Ok(entries)
}

fn build_pac2(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let count = entries.len();
    let mut out = Vec::new();
    out.extend_from_slice(b"GAMEDAT PAC2");
    out.extend_from_slice(&(count as u32).to_le_bytes());
    for (name, _) in entries {
        let b = name.as_bytes();
        out.extend_from_slice(&b[..b.len().min(31)]);
        out.extend(std::iter::repeat(0u8).take(32 - b.len().min(31)));
    }
    let mut off = 0u32;
    for (_, blob) in entries {
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        off += blob.len() as u32;
    }
    for (_, blob) in entries {
        out.extend_from_slice(blob);
    }
    out
}

// --------------------------------------------------------------- textdata

/// Parse the string table: returns (offset, bytes-with-single-NUL) pairs.
fn parse_textdata(data: &[u8]) -> Result<Vec<(u64, Vec<u8>)>> {
    if data.len() < 16 {
        return Err(bad(0, "PJADV_TF0001 header", "short file"));
    }
    if &data[..12] != b"PJADV_TF0001" {
        return Err(bad(0, "PJADV_TF0001", "other bytes"));
    }
    let count = le32(data, 12)? as usize;
    if count > 1_000_000 {
        return Err(bad(12, "sane text count", &count.to_string()));
    }
    let mut out = Vec::with_capacity(count);
    let mut pos = 16usize;
    for _ in 0..count {
        let start = pos;
        let nul = data[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad(pos as u64, "NUL-terminated string", "EOF"))?;
        let text = data[start..start + nul].to_vec();
        pos = start + nul + 2; // string + second NUL
        if pos > data.len() {
            return Err(bad(start as u64, "string + double NUL within file", "EOF"));
        }
        out.push((start as u64, text));
    }
    Ok(out)
}

fn textdata_texts(data: &[u8], prefix: &str) -> Result<Vec<TextEntry>> {
    let table = parse_textdata(data)?;
    Ok(table
        .into_iter()
        .filter(|(_, b)| !b.is_empty())
        .map(|(off, b)| TextEntry {
            id: format!("{prefix}@{off:#x}"),
            source: TextEncoding::ShiftJis.decode(&b),
            context: Some(format!("string at offset {off:#x}")),
            encoding: TextEncoding::ShiftJis,
        })
        .collect())
}

// ---------------------------------------------------------------- scenario

#[derive(Debug, Clone)]
struct Command {
    /// Index in the command walk (the id namespace).
    index: usize,
    /// Offset of the op dword inside the file.
    offset: u64,
    op: u32,
    /// Operand dwords (including the op itself).
    dwords: Vec<u32>,
}

fn parse_scenario(data: &[u8]) -> Result<Vec<Command>> {
    if data.len() < 32 {
        return Err(bad(0, "PJADV_SF0001 header", "short file"));
    }
    if &data[..12] != b"PJADV_SF0001" {
        return Err(bad(0, "PJADV_SF0001", "other bytes"));
    }
    let mut commands = Vec::new();
    let mut pos = 32usize;
    let mut index = 0usize;
    while pos + 4 <= data.len() {
        let first = data[pos];
        let n = if first > 0x7F { 0 } else { first as usize };
        let advance = if n == 0 { 4 } else { n * 4 };
        if pos + advance > data.len() {
            return Err(bad(pos as u64, "command within file", "truncated"));
        }
        if n > 0 {
            let mut dwords = Vec::with_capacity(n);
            for k in 0..n {
                dwords.push(le32(data, pos + 4 * k)?);
            }
            commands.push(Command {
                index,
                offset: pos as u64,
                op: dwords[0],
                dwords,
            });
            index += 1;
        }
        pos += advance;
    }
    Ok(commands)
}

/// Operand slots carrying text offsets: (dword index, kind label).
fn text_slots(op: u32) -> &'static [(usize, &'static str)] {
    match op {
        0x8000_0307 | 0x8000_0406 => &[(2, "name"), (3, "msg")],
        0x0101_0203 | 0x0101_0804 => &[(1, "sel")],
        0x0100_0D02 => &[(1, "chp")],
        0x0300_0303 => &[(2, "com")],
        _ => &[],
    }
}

fn scenario_texts(scenario: &[u8], textdata: &[u8], prefix: &str) -> Result<Vec<TextEntry>> {
    let table = parse_textdata(textdata)?;
    let lookup = |off: u32| -> Option<String> {
        if off == 0 {
            return None;
        }
        table
            .iter()
            .find(|(o, _)| *o == off as u64)
            .map(|(_, b)| TextEncoding::ShiftJis.decode(b))
    };
    let mut out = Vec::new();
    for cmd in parse_scenario(scenario)? {
        for (slot, kind) in text_slots(cmd.op) {
            if let Some(text) = lookup(*cmd.dwords.get(*slot).unwrap_or(&0)) {
                if text.is_empty() {
                    continue;
                }
                out.push(TextEntry {
                    id: format!("{prefix}:{}:{kind}", cmd.index),
                    source: text,
                    context: Some(format!("command {:#010x} slot {kind}", cmd.op)),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
    }
    Ok(out)
}

/// cp932-encode a translation, failing typed when the text contains
/// characters Shift-JIS cannot represent (encoding_rs would otherwise
/// silently emit HTML numeric character references like `&#161;`).
fn encode_sjis(text: &str) -> Result<Vec<u8>> {
    let (cow, _encoding, had_errors) = encoding_rs::SHIFT_JIS.encode(text);
    if had_errors {
        return Err(VnforgeError::engine(
            "pjadv",
            format!("translation is not representable in cp932: {text:?}"),
        ));
    }
    Ok(cow.into_owned())
}

/// Rebuild textdata with the translated strings appended (reference Import:
/// originals stay at their offsets, count grows).
fn rebuild_textdata(data: &[u8], appends: &[String]) -> Result<Vec<u8>> {
    let table = parse_textdata(data)?;
    let count = table.len() + appends.len();
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(b"PJADV_TF0001");
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&data[16..]);
    for text in appends {
        out.extend(encode_sjis(text)?);
        out.push(0);
        out.push(0);
    }
    Ok(out)
}

/// Resolve the companion textdata.bin for a loose scenario.dat (the
/// `VNFORGE_PJADV_TEXTDATA` option overrides the same-dir sibling,
/// eushully-style; already resolved from the OpContext).
fn resolve_textdata(scenario: &Path, override_path: Option<&str>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Ok(path);
        }
        return Err(VnforgeError::engine(
            "pjadv",
            "VNFORGE_PJADV_TEXTDATA points to a non-existent file",
        ));
    }
    let sibling = scenario.with_file_name("textdata.bin");
    if sibling.is_file() {
        return Ok(sibling);
    }
    Err(VnforgeError::engine(
        "pjadv",
        "scenario.dat needs its sibling textdata.bin (or VNFORGE_PJADV_TEXTDATA)",
    ))
}

/// Apply a translation map to a (scenario, textdata) pair; returns the new
/// blobs. Ids are `{prefix}:{cmd}:{kind}`.
fn translate_pair(
    scenario: &[u8],
    textdata: &[u8],
    prefix: &str,
    translations: &TranslationMap,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut commands = parse_scenario(scenario)?;
    let mut appends: Vec<String> = Vec::new();
    let mut append_bytes = 0u32;
    for cmd in commands.iter_mut() {
        for (slot, kind) in text_slots(cmd.op) {
            let id = format!("{prefix}:{}:{kind}", cmd.index);
            if let Some(new_text) = translations.get(&id) {
                if new_text.is_empty() {
                    continue;
                }
                let cur = *cmd.dwords.get(*slot).unwrap_or(&0);
                if cur == 0 {
                    tracing::warn!("pjadv: translation for {id} has no original operand slot");
                    continue;
                }
                let enc_len = encode_sjis(new_text)?.len() as u32 + 2;
                cmd.dwords[*slot] = textdata.len() as u32 + append_bytes;
                append_bytes += enc_len;
                appends.push(new_text.clone());
            }
        }
    }
    // Re-emit the scenario with patched operands (all other bytes verbatim).
    let mut scen_out = scenario.to_vec();
    for cmd in &commands {
        for (k, dw) in cmd.dwords.iter().enumerate() {
            let at = cmd.offset as usize + 4 * k;
            scen_out[at..at + 4].copy_from_slice(&dw.to_le_bytes());
        }
    }
    let text_out = rebuild_textdata(textdata, &appends)?;
    Ok((scen_out, text_out))
}

fn is_scenario_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("scenario.dat")
}
fn is_textdata_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("textdata.bin")
}

pub struct PjadvAdapter;

impl EngineAdapter for PjadvAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "pjadv"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![KeySpec {
                name: "VNFORGE_PJADV_TEXTDATA",
                description: "path to the companion textdata.bin, needed only for \
a loose scenario.dat without a same-dir sibling",
                format: KeyFormat::FilePath,
            }],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 12);
        if head.as_slice() == b"GAMEDAT PAC2" {
            return Some(Detection::certain(
                "pjadv",
                vec!["magic `GAMEDAT PAC2` at offset 0".into()],
            ));
        } else if head.as_slice() == b"PJADV_TF0001" {
            return Some(Detection::certain(
                "pjadv",
                vec!["magic `PJADV_TF0001` (textdata.bin) at offset 0".into()],
            ));
        } else if head.as_slice() == b"PJADV_SF0001" {
            return Some(Detection::certain(
                "pjadv",
                vec!["magic `PJADV_SF0001` (scenario.dat) at offset 0".into()],
            ));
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
        let head = &data[..data.len().min(12)];
        if head == b"GAMEDAT PAC2" {
            let entries = parse_pac2(&data)?;
            let mut files = 0usize;
            let mut total_bytes = 0u64;
            let mut names = Vec::new();
            for e in &entries {
                let blob = data
                    .get(e.offset as usize..(e.offset + e.size) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
                write_entry(output_dir, &e.name, blob)?;
                files += 1;
                total_bytes += blob.len() as u64;
                names.push(e.name.clone());
            }
            Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files,
                total_bytes,
                entry_names: names,
            })
        } else if head == b"PJADV_TF0001" {
            // Text dump: one `OFFSET<TAB>TEXT` line per string.
            let table = parse_textdata(&data)?;
            let mut dump = String::new();
            for (off, bytes) in &table {
                let text = TextEncoding::ShiftJis.decode(bytes);
                let text = text.replace('\r', "\\r").replace('\n', "\\n");
                dump.push_str(&format!("{off:#x}\t{text}\n"));
            }
            write_entry(output_dir, "textdata.txt", dump.as_bytes())?;
            Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: dump.len() as u64,
                entry_names: vec!["textdata.txt".into()],
            })
        } else if head == b"PJADV_SF0001" {
            // Verbatim single-entry extraction (scripts are not archives).
            write_entry(output_dir, "scenario.dat", &data)?;
            Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: data.len() as u64,
                entry_names: vec!["scenario.dat".into()],
            })
        } else {
            Err(bad(
                0,
                "GAMEDAT PAC2 / PJADV_TF0001 / PJADV_SF0001",
                "other bytes",
            ))
        }
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let head = &data[..data.len().min(12)];
        if head == b"GAMEDAT PAC2" {
            let entries = parse_pac2(&data)?;
            let mut scen: Option<(&Pac2Entry, Vec<u8>)> = None;
            let mut texts: Option<(&Pac2Entry, Vec<u8>)> = None;
            for e in &entries {
                let blob = data
                    .get(e.offset as usize..(e.offset + e.size) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
                    .to_vec();
                if is_scenario_name(&e.name) {
                    scen = Some((e, blob));
                } else if is_textdata_name(&e.name) {
                    texts = Some((e, blob));
                }
            }
            if let (Some((_se, sdata)), Some((_te, tdata))) = (&scen, &texts) {
                let mut out = scenario_texts(sdata, tdata, "scenario.dat")?;
                // Also expose unreferenced strings under the textdata prefix.
                let referenced: std::collections::HashSet<String> =
                    out.iter().map(|e| e.source.clone()).collect();
                for entry in textdata_texts(tdata, "textdata.bin")? {
                    if !referenced.contains(&entry.source) {
                        out.push(entry);
                    }
                }
                return Ok(out);
            }
            if let Some((_te, tdata)) = &texts {
                return textdata_texts(tdata, "textdata.bin");
            }
            // No text-bearing entries: nothing to extract (empty, not an error).
            return Ok(Vec::new());
        }
        if head == b"PJADV_TF0001" {
            return textdata_texts(&data, "textdata.bin");
        }
        if head == b"PJADV_SF0001" {
            let textdata_path = resolve_textdata(input, ctx.options.get("VNFORGE_PJADV_TEXTDATA"))?;
            let tdata =
                std::fs::read(&textdata_path).map_err(|e| VnforgeError::io(&textdata_path, e))?;
            return scenario_texts(&data, &tdata, "scenario.dat");
        }
        Err(bad(0, "PJADV magic", "other bytes"))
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
        let head = &data[..data.len().min(12)];
        if head == b"GAMEDAT PAC2" {
            let entries = parse_pac2(&data)?;
            // Collect inner pair blobs.
            let mut scen: Option<(String, Vec<u8>)> = None;
            let mut texts: Option<(String, Vec<u8>)> = None;
            let mut others: Vec<(String, Vec<u8>)> = Vec::new();
            for e in &entries {
                let blob = data
                    .get(e.offset as usize..(e.offset + e.size) as usize)
                    .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
                    .to_vec();
                if is_scenario_name(&e.name) {
                    scen = Some((e.name.clone(), blob));
                } else if is_textdata_name(&e.name) {
                    texts = Some((e.name.clone(), blob));
                } else {
                    others.push((e.name.clone(), blob));
                }
            }
            let finish = |mut rebuilt: Vec<(String, Vec<u8>)>| -> Result<()> {
                rebuilt.sort_by_key(|(n, _)| {
                    entries
                        .iter()
                        .position(|e| e.name == *n)
                        .unwrap_or(usize::MAX)
                });
                let out = build_pac2(&rebuilt);
                std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))
            };
            match (scen.take(), texts.take()) {
                (Some((sname, sdata)), Some((tname, tdata))) => {
                    let (new_scen, new_texts) =
                        translate_pair(&sdata, &tdata, "scenario.dat", translations)?;
                    let mut rebuilt = others;
                    rebuilt.push((sname, new_scen));
                    rebuilt.push((tname, new_texts));
                    finish(rebuilt)
                }
                (None, Some((tname, tdata))) => {
                    // textdata-only pack: append translated strings.
                    let appends: Vec<String> = translations
                        .iter()
                        .filter(|(k, v)| k.starts_with("textdata.bin") && !v.is_empty())
                        .map(|(_, v)| v.clone())
                        .collect();
                    let new_texts = rebuild_textdata(&tdata, &appends)?;
                    let mut rebuilt = others;
                    rebuilt.push((tname, new_texts));
                    finish(rebuilt)
                }
                _ => {
                    // No (or only scenario) text-bearing entries without the
                    // companion: verbatim rebuild.
                    let mut rebuilt = others;
                    if let Some((sname, sdata)) = scen.take() {
                        rebuilt.push((sname, sdata));
                    }
                    finish(rebuilt)
                }
            }
        } else if head == b"PJADV_TF0001" {
            let appends: Vec<String> = translations
                .iter()
                .filter(|(k, v)| k.starts_with("textdata.bin") && !v.is_empty())
                .map(|(_, v)| v.clone())
                .collect();
            let out = rebuild_textdata(&data, &appends)?;
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
            Ok(())
        } else if head == b"PJADV_SF0001" {
            let textdata_path = resolve_textdata(input, ctx.options.get("VNFORGE_PJADV_TEXTDATA"))?;
            let tdata =
                std::fs::read(&textdata_path).map_err(|e| VnforgeError::io(&textdata_path, e))?;
            let (new_scen, new_texts) =
                translate_pair(&data, &tdata, "scenario.dat", translations)?;
            std::fs::write(output, &new_scen).map_err(|e| VnforgeError::io(output, e))?;
            // The companion textdata is rebuilt next to the output (the
            // reference writes both scenario.dat.new and textdata.bin.new).
            let companion = output.with_file_name(
                textdata_path
                    .file_name()
                    .map(|n| n.to_os_string())
                    .unwrap_or_else(|| "textdata.bin".into()),
            );
            tracing::info!(
                "pjadv: rebuilt companion textdata written to {}",
                companion.display()
            );
            std::fs::write(&companion, &new_texts).map_err(|e| VnforgeError::io(&companion, e))?;
            Ok(())
        } else {
            Err(bad(0, "PJADV magic", "other bytes"))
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
        let rep = PjadvAdapter
            .unpack(&fixture("pjadv.pak"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert_eq!(
            rep.entry_names,
            vec!["scenario.dat", "textdata.bin", "readme.txt"]
        );
        let scen = std::fs::read(dir.path().join("scenario.dat")).unwrap();
        assert_eq!(scen, std::fs::read(fixture("scenario.dat")).unwrap());
        assert_eq!(
            std::fs::read(dir.path().join("textdata.bin")).unwrap(),
            std::fs::read(fixture("textdata.bin")).unwrap()
        );
        // The loose textdata.bin unpack is the text dump.
        let dir2 = tempfile::tempdir().unwrap();
        PjadvAdapter
            .unpack(&fixture("textdata.bin"), dir2.path())
            .unwrap();
        let dump = std::fs::read_to_string(dir2.path().join("textdata.txt")).unwrap();
        assert!(dump.contains("こんにちは、世界。"));
        assert!(dump.starts_with("0x10\t"));
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("pjadv.pak")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_pac2(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        let mut bad_td = std::fs::read(fixture("textdata.bin")).unwrap();
        bad_td[3] = b'X';
        assert!(matches!(
            parse_textdata(&bad_td),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        for (name, kind) in [
            ("pjadv.pak", "pack"),
            ("textdata.bin", "textdata"),
            ("scenario.dat", "scenario"),
        ] {
            let det = reg.detect(&fixture(name)).unwrap();
            assert_eq!(det.engine, "pjadv", "{kind}");
            assert_eq!(det.confidence, 1.0);
        }
    }

    #[test]
    fn extract_text_finds_dialogue() {
        // Loose scenario.dat + sibling textdata.bin.
        let entries = PjadvAdapter.extract_text(&fixture("scenario.dat")).unwrap();
        let ids: Vec<&str> = entries.iter().map(|e| e.id.as_str()).collect();
        assert!(ids.contains(&"scenario.dat:0:name"), "{ids:?}");
        assert!(ids.contains(&"scenario.dat:0:msg"));
        assert!(ids.contains(&"scenario.dat:1:msg"));
        assert!(ids.contains(&"scenario.dat:3:sel"));
        assert!(ids.contains(&"scenario.dat:4:sel"));
        assert!(ids.contains(&"scenario.dat:5:chp"));
        assert!(ids.contains(&"scenario.dat:6:com"));
        let msg = entries
            .iter()
            .find(|e| e.id == "scenario.dat:0:msg")
            .unwrap();
        assert_eq!(msg.source, "こんにちは、世界。");
        assert_eq!(msg.encoding, TextEncoding::ShiftJis);

        // The pack gives the same entries under its inner prefix.
        let pack_entries = PjadvAdapter.extract_text(&fixture("pjadv.pak")).unwrap();
        assert!(pack_entries
            .iter()
            .any(|e| e.id == "scenario.dat:0:msg" && e.source == "こんにちは、世界。"));
        // plus the unreferenced string
        assert!(pack_entries.iter().any(|e| e.source == "システム文字列"));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["pjadv.pak", "textdata.bin", "scenario.dat"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            PjadvAdapter
                .repack(&fixture(name), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(name)).unwrap(),
                std::fs::read(out).unwrap(),
                "{name}"
            );
        }
    }

    #[test]
    fn translated_pack_rebuild_is_loadable_and_translated() {
        let mut map = TranslationMap::new();
        map.insert("scenario.dat:0:msg".into(), "Hola a todos!".into());
        map.insert("scenario.dat:0:name".into(), "Kasuga".into());
        map.insert("scenario.dat:3:sel".into(), "Opcion A".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pak");
        PjadvAdapter
            .repack(&fixture("pjadv.pak"), &map, &out)
            .unwrap();
        // Reload through the adapter: translated strings are found.
        let entries = PjadvAdapter.extract_text(&out).unwrap();
        let msg = entries
            .iter()
            .find(|e| e.id == "scenario.dat:0:msg")
            .unwrap();
        assert_eq!(msg.source, "Hola a todos!");
        let name = entries
            .iter()
            .find(|e| e.id == "scenario.dat:0:name")
            .unwrap();
        assert_eq!(name.source, "Kasuga");
        let sel = entries
            .iter()
            .find(|e| e.id == "scenario.dat:3:sel")
            .unwrap();
        assert_eq!(sel.source, "Opcion A");
        // Untouched dialogue survives verbatim.
        let other = entries
            .iter()
            .find(|e| e.id == "scenario.dat:1:msg")
            .unwrap();
        assert_eq!(other.source, "これはPJADVテスト用のセリフです。");
        // Originals are still present in the rebuilt table (appended model).
        let blob = std::fs::read(&out).unwrap();
        let inner = parse_pac2(&blob).unwrap();
        let td = inner.iter().find(|e| is_textdata_name(&e.name)).unwrap();
        let td_blob = &blob[td.offset as usize..(td.offset + td.size) as usize];
        let table = parse_textdata(td_blob).unwrap();
        assert_eq!(table.len(), 8 + 3);
    }

    #[test]
    fn translated_loose_scenario_writes_pair() {
        std::env::set_var("VNFORGE_PJADV_TEXTDATA", fixture("textdata.bin"));
        let mut map = TranslationMap::new();
        map.insert(
            "scenario.dat:1:msg".into(),
            "Segunda linea traducida (二行目).".into(),
        );
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new_scenario.dat");
        PjadvAdapter
            .repack(&fixture("scenario.dat"), &map, &out)
            .unwrap();
        assert!(out.is_file());
        let companion = dir.path().join("textdata.bin");
        assert!(companion.is_file(), "companion textdata must be written");
        // Round-trip through extract with the new pair.
        std::env::set_var("VNFORGE_PJADV_TEXTDATA", &companion);
        let entries = PjadvAdapter.extract_text(&out).unwrap();
        std::env::remove_var("VNFORGE_PJADV_TEXTDATA");
        let msg = entries
            .iter()
            .find(|e| e.id == "scenario.dat:1:msg")
            .unwrap();
        assert_eq!(msg.source, "Segunda linea traducida (二行目).");
    }

    #[test]
    fn textdata_only_repack_appends() {
        let mut map = TranslationMap::new();
        map.insert("textdata.bin@0x10".into(), "nombre traducido".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new_textdata.bin");
        PjadvAdapter
            .repack(&fixture("textdata.bin"), &map, &out)
            .unwrap();
        let blob = std::fs::read(&out).unwrap();
        let table = parse_textdata(&blob).unwrap();
        assert_eq!(table.len(), 9); // 8 original + 1 appended
        assert_eq!(
            table[8].1,
            TextEncoding::ShiftJis.encode("nombre traducido")
        );
        // original region preserved byte-for-byte
        let orig = std::fs::read(fixture("textdata.bin")).unwrap();
        assert_eq!(&blob[16..16 + (orig.len() - 16)], &orig[16..]);
    }
}
