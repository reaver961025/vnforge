//! Valkyria (MICo) engine adapter: `.dat` packs + `.sdt` scenario scripts.
//!
//! Port of ZQF-ReVN/RxValkyria `Core/*.cpp` (Pack.cpp, SDT_Code.cpp,
//! SDT_TextParser.cpp, SDT_HDR.cpp, SDT_String.cpp, SDT_Signer.cpp).
//!
//! ```text
//! DAT pack : u32 index_size + entries {name[260] cp932, offset u32
//!            (relative to data start = 4 + index_size), size u32} + data
//! SDT      : hdr {hdr_size, msg_count, select_count, label_count,
//!            check_foa} u32 x5 + labels {XOR-0xFF name + 0xFF, u32 RVA
//!            (relative to hdr_size)} + check data (key bytes with
//!            `byte += script_size` u8-wrap, NUL-terminated) + code
//! ```
//! Text codes are found by a byte-scan with the reference masks:
//! MsgText `01 0E 11 11`, MsgNewLine `04 0E 11 11`, MsgName `00 0E 7E 86`
//! (names start with the SJIS lenticular bracket 0x8179 = 【), SelectText
//! `1C 0E 00 00 00 00`, SetStr `17 0B 09 00 00 00 00 08`. Strings are
//! cp932, stored XOR 0xFF with a 0xFF terminator.
//!
//! Repack ports `TextParser::BinaryStore`: translated (and adjacent
//! original) text codes are re-emitted at the end of the file, the original
//! site is overwritten with a `GOTO` (op 0x0A42) whose operand — a
//! label-table-relative (base 20) offset — points at a u32 holding the
//! code-relative target, and a return `GOTO` jumps back after the block.
//! Finally the check data is re-signed (`-= old_size; += new_size`, u8).
//! The engine's text buffer is 260 bytes; longer translations error typed.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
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

// ------------------------------------------------------------------ SDT

const MSG_NAME_MASK: [u8; 4] = [0x00, 0x0E, 0x7E, 0x86];
const MSG_TEXT_MASK: [u8; 4] = [0x01, 0x0E, 0x11, 0x11];
const MSG_NEWLINE_MASK: [u8; 4] = [0x04, 0x0E, 0x11, 0x11];
const SELECT_MASK: [u8; 6] = [0x1C, 0x0E, 0x00, 0x00, 0x00, 0x00];
const SET_STR_MASK: [u8; 8] = [0x17, 0x0B, 0x09, 0x00, 0x00, 0x00, 0x00, 0x08];

const GOTO_OP: u16 = 0x0A42;
const HDR_INFO_SIZE: u64 = 20;
/// SDT_String.cpp: the engine's text buffer limit (MakeText throws at 260).
const TEXT_LIMIT: usize = 260;

/// Decoded-text representation of one scanned code.
#[derive(Debug, Clone)]
enum CodeKind {
    MsgName {
        text: Vec<u8>,
    },
    MsgText {
        unknown: u16,
        line: u32,
        text: Vec<u8>,
    },
    MsgNewLine {
        unknown: u16,
        line: u32,
    },
    SelectText {
        choices: Vec<Vec<u8>>,
    },
    SetStr {
        str_type: u8,
        sp_index: u32,
        data_type: u8,
        text: Vec<u8>,
    },
}

#[derive(Debug, Clone)]
struct TextCode {
    beg: usize, // code-relative
    end: usize, // code-relative
    kind: CodeKind,
}

/// XOR-0xFF string with 0xFF terminator, bounded by the code region.
fn read_enc_str(code: &[u8], at: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = at;
    loop {
        let &b = code
            .get(i)
            .ok_or_else(|| bad(i as u64, "0xFF string terminator", "EOF"))?;
        if b == 0xFF {
            return Ok(out);
        }
        out.push(b ^ 0xFF);
        i += 1;
    }
}

fn write_enc_str(out: &mut Vec<u8>, text: &[u8]) {
    out.extend(text.iter().map(|b| b ^ 0xFF));
    out.push(0xFF);
}

/// Parse the code at `at`; returns None if it does not start a text code.
#[allow(unused_assignments)] // the final select-array increment is inert
fn parse_code(code: &[u8], at: usize) -> Result<Option<TextCode>> {
    let op = match code.get(at..at + 2) {
        Some(s) => u16::from_le_bytes(s.try_into().unwrap()),
        None => return Ok(None),
    };
    let kind = match op {
        0x0E00 => {
            if !code[at..].starts_with(&MSG_NAME_MASK) {
                return Ok(None);
            }
            CodeKind::MsgName {
                text: read_enc_str(code, at + 2)?,
            }
        }
        0x0E01 => {
            if !code[at..].starts_with(&MSG_TEXT_MASK) {
                return Ok(None);
            }
            CodeKind::MsgText {
                unknown: le16(code, at + 2)?,
                line: le32(code, at + 4)?,
                text: read_enc_str(code, at + 8)?,
            }
        }
        0x0E04 => {
            if !code[at..].starts_with(&MSG_NEWLINE_MASK) {
                return Ok(None);
            }
            CodeKind::MsgNewLine {
                unknown: le16(code, at + 2)?,
                line: le32(code, at + 4)?,
            }
        }
        0x0E1C => {
            if !code[at..].starts_with(&SELECT_MASK) {
                return Ok(None);
            }
            let mut choices = Vec::new();
            let mut i = at + 6;
            loop {
                let &t = code
                    .get(i)
                    .ok_or_else(|| bad(i as u64, "select array terminator", "EOF"))?;
                if t == 0xFF {
                    i += 1;
                    break;
                }
                if t != 0x08 {
                    return Err(bad(i as u64, "select item type 0x08", &t.to_string()));
                }
                choices.push(read_enc_str(code, i + 1)?);
                let consumed = choices.last().map(|c| c.len()).unwrap_or(0);
                i += 1 + consumed + 1;
            }
            CodeKind::SelectText { choices }
        }
        0x0B17 => {
            if !code[at..].starts_with(&SET_STR_MASK) {
                return Ok(None);
            }
            CodeKind::SetStr {
                str_type: *code.get(at + 2).unwrap_or(&0),
                sp_index: le32(code, at + 3)?,
                data_type: *code.get(at + 7).unwrap_or(&0),
                text: read_enc_str(code, at + 8)?,
            }
        }
        _ => return Ok(None),
    };
    let end = code_len(&kind) + at;
    Ok(Some(TextCode { beg: at, end, kind }))
}

fn code_len(kind: &CodeKind) -> usize {
    match kind {
        CodeKind::MsgName { text } => 2 + text.len() + 1,
        CodeKind::MsgText { text, .. } => 8 + text.len() + 1,
        CodeKind::MsgNewLine { .. } => 8,
        CodeKind::SelectText { choices } => {
            6 + choices.iter().map(|c| 1 + c.len() + 1).sum::<usize>() + 1
        }
        CodeKind::SetStr { text, .. } => 8 + text.len() + 1,
    }
}

fn emit_code(out: &mut Vec<u8>, kind: &CodeKind) {
    match kind {
        CodeKind::MsgName { text } => {
            out.extend_from_slice(&0x0E00u16.to_le_bytes());
            write_enc_str(out, text);
        }
        CodeKind::MsgText {
            unknown,
            line,
            text,
        } => {
            out.extend_from_slice(&0x0E01u16.to_le_bytes());
            out.extend_from_slice(&unknown.to_le_bytes());
            out.extend_from_slice(&line.to_le_bytes());
            write_enc_str(out, text);
        }
        CodeKind::MsgNewLine { unknown, line } => {
            out.extend_from_slice(&0x0E04u16.to_le_bytes());
            out.extend_from_slice(&unknown.to_le_bytes());
            out.extend_from_slice(&line.to_le_bytes());
        }
        CodeKind::SelectText { choices } => {
            out.extend_from_slice(&0x0E1Cu16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            for c in choices {
                out.push(0x08);
                write_enc_str(out, c);
            }
            out.push(0xFF);
        }
        CodeKind::SetStr {
            str_type,
            sp_index,
            data_type,
            text,
        } => {
            out.extend_from_slice(&0x0B17u16.to_le_bytes());
            out.push(*str_type);
            out.extend_from_slice(&sp_index.to_le_bytes());
            out.push(*data_type);
            write_enc_str(out, text);
        }
    }
}

#[derive(Debug)]
struct SdtHdr {
    hdr_size: u32,
    #[allow(dead_code)]
    msg_count: u32,
    #[allow(dead_code)]
    select_count: u32,
    label_count: u32,
    check_foa: u32,
}

fn parse_sdt_hdr(data: &[u8]) -> Result<SdtHdr> {
    if data.len() < 20 {
        return Err(bad(0, "SDT header", "short file"));
    }
    let hdr = SdtHdr {
        hdr_size: le32(data, 0)?,
        msg_count: le32(data, 4)?,
        select_count: le32(data, 8)?,
        label_count: le32(data, 12)?,
        check_foa: le32(data, 16)?,
    };
    if hdr.hdr_size < 20 || hdr.hdr_size as usize > data.len() {
        return Err(bad(0, "hdr_size within file", &hdr.hdr_size.to_string()));
    }
    if hdr.check_foa < HDR_INFO_SIZE as u32
        || hdr.check_foa >= hdr.hdr_size
        || (hdr.hdr_size - hdr.check_foa) < 2
    {
        return Err(bad(
            16,
            "check_foa within the header",
            &hdr.check_foa.to_string(),
        ));
    }
    if hdr.label_count > 100_000 {
        return Err(bad(12, "sane label count", &hdr.label_count.to_string()));
    }
    // Validate the label table: each label parses inside [20, check_foa).
    let mut pos = 20usize;
    for _ in 0..hdr.label_count {
        read_enc_str(&data[..hdr.check_foa as usize], pos)?;
        pos += read_enc_str(&data[..hdr.check_foa as usize], pos)?.len() + 1 + 4;
        if pos > hdr.check_foa as usize {
            return Err(bad(pos as u64, "label within label table", "overflow"));
        }
    }
    Ok(hdr)
}

/// TextParser::Scan — byte-scan the code region for the five code masks.
fn scan_codes(data: &[u8], hdr: &SdtHdr) -> Result<Vec<TextCode>> {
    let code_start = hdr.hdr_size as usize;
    let code = &data[code_start..];
    let mut out = Vec::new();
    if code.len() < 8 {
        return Ok(out);
    }
    let mut idx = 0usize;
    while idx < code.len().saturating_sub(8) {
        if let Some(code) = parse_code(code, idx)? {
            idx = code.end;
            out.push(code);
        } else {
            idx += 1;
        }
    }
    Ok(out)
}

fn code_texts(codes: &[TextCode], prefix: &str) -> Vec<TextEntry> {
    let mut out = Vec::new();
    for (i, code) in codes.iter().enumerate() {
        let push = |out: &mut Vec<TextEntry>, id: String, text: &[u8], kind: &str| {
            if text.is_empty() {
                return;
            }
            out.push(TextEntry {
                id,
                source: TextEncoding::ShiftJis.decode(text),
                context: Some(kind.to_string()),
                encoding: TextEncoding::ShiftJis,
            });
        };
        match &code.kind {
            CodeKind::MsgName { text } => {
                push(&mut out, format!("{prefix}:{i}"), text, "MsgName");
            }
            CodeKind::MsgText { text, .. } => {
                push(&mut out, format!("{prefix}:{i}"), text, "MsgText");
            }
            CodeKind::SelectText { choices } => {
                for (c, text) in choices.iter().enumerate() {
                    push(&mut out, format!("{prefix}:{i}:{c}"), text, "SelectText");
                }
            }
            CodeKind::SetStr { text, .. } => {
                push(&mut out, format!("{prefix}:{i}"), text, "SetStr");
            }
            CodeKind::MsgNewLine { .. } => {}
        }
    }
    out
}

fn encode_sjis(text: &str) -> Result<Vec<u8>> {
    let (cow, _enc, had_errors) = encoding_rs::SHIFT_JIS.encode(text);
    if had_errors {
        return Err(VnforgeError::engine(
            "valkyria",
            format!("translation is not representable in cp932: {text:?}"),
        ));
    }
    Ok(cow.into_owned())
}

/// TextParser::BinaryStore — trampoline rebuild with translated texts.
fn repack_sdt(data: &[u8], translations: &TranslationMap, prefix: &str) -> Result<Vec<u8>> {
    let hdr = parse_sdt_hdr(data)?;
    let mut codes = scan_codes(data, &hdr)?;
    // Apply translations by id (same ids the extractor produced).
    for (i, code) in codes.iter_mut().enumerate() {
        let apply = |text: &mut Vec<u8>, suffix: &str| -> Result<()> {
            let id = format!("{prefix}:{i}{suffix}");
            if let Some(new_text) = translations.get(&id) {
                let bytes = encode_sjis(new_text)?;
                if bytes.len() >= TEXT_LIMIT {
                    return Err(VnforgeError::engine(
                        "valkyria",
                        format!(
                            "translation exceeds the engine's {TEXT_LIMIT}-byte text buffer: {id}"
                        ),
                    ));
                }
                *text = bytes;
            }
            Ok(())
        };
        match &mut code.kind {
            CodeKind::MsgName { text }
            | CodeKind::MsgText { text, .. }
            | CodeKind::SetStr { text, .. } => {
                apply(text, "")?;
            }
            CodeKind::SelectText { choices } => {
                for (c, text) in choices.iter_mut().enumerate() {
                    apply(text, &format!(":{c}"))?;
                }
            }
            CodeKind::MsgNewLine { .. } => {}
        }
    }
    // Merge adjacent codes into blocks (BinaryStore's merge pass).
    let mut blocks: Vec<(usize, usize)> = Vec::new(); // (beg, end)
    for code in &codes {
        match blocks.last_mut() {
            Some(last) if last.1 == code.beg => last.1 = code.end,
            _ => blocks.push((code.beg, code.end)),
        }
    }
    let s = data.len() as u64;
    let c = (s - hdr.hdr_size as u64) as u64; // code bytes
    let mut append: Vec<u8> = Vec::new();
    let mut new_code = data[hdr.hdr_size as usize..].to_vec();
    for (beg, end) in blocks {
        if end - beg < 6 {
            return Err(VnforgeError::engine(
                "valkyria",
                "not enough space to write a GOTO command for a text block",
            ));
        }
        let p0 = append.len();
        // jmp GOTO at the original site: [u16 0x0A42][u32 &trampoline-entry]
        new_code[beg..beg + 2].copy_from_slice(&GOTO_OP.to_le_bytes());
        let jmp_operand = (s - HDR_INFO_SIZE + p0 as u64) as u32;
        new_code[beg + 2..beg + 6].copy_from_slice(&jmp_operand.to_le_bytes());
        // Trampoline entry: [u32 code-relative target][block]... — the
        // block is re-emitted with the (possibly translated) texts, so its
        // size is the sum of the re-emitted codes, not the original span.
        let block_codes: Vec<&TextCode> = codes
            .iter()
            .filter(|k| (beg..end).contains(&k.beg))
            .collect();
        let block_bytes: usize = block_codes.iter().map(|k| code_len(&k.kind)).sum();
        let target = (c + p0 as u64 + 4) as u32;
        append.extend_from_slice(&target.to_le_bytes());
        for k in &block_codes {
            emit_code(&mut append, &k.kind);
        }
        let q = p0 + 4 + block_bytes;
        // ...[u16 GOTO][u32 &return-target][u32 return target]
        append.extend_from_slice(&GOTO_OP.to_le_bytes());
        let ret_operand = (s - HDR_INFO_SIZE + q as u64 + 6) as u32;
        append.extend_from_slice(&ret_operand.to_le_bytes());
        append.extend_from_slice(&(end as u32).to_le_bytes());
    }
    let mut out = data.to_vec();
    out.extend_from_slice(&append);
    // Signer::Sign(span, org_size, new_size): -= org, += new (u8 wrap).
    let new_size = out.len() as u64;
    let check = hdr.check_foa as usize..hdr.hdr_size as usize - 1;
    for b in out[check].iter_mut() {
        *b = b.wrapping_sub(s as u8).wrapping_add(new_size as u8);
    }
    Ok(out)
}

// ------------------------------------------------------------------ DAT pack

#[derive(Debug, Clone)]
struct DatEntry {
    name: String,
    /// Raw 260-byte name field (verbatim for repack).
    raw_name: Vec<u8>,
    offset: u64, // relative to data start
    size: u64,
}

fn parse_dat(data: &[u8]) -> Result<Vec<DatEntry>> {
    if data.len() < 4 {
        return Err(bad(0, "DAT index size", "short file"));
    }
    let index_size = le32(data, 0)? as usize;
    if index_size == 0 || index_size % 268 != 0 || index_size > data.len() - 4 {
        return Err(bad(
            0,
            "index size (multiple of 268, within file)",
            &index_size.to_string(),
        ));
    }
    let count = index_size / 268;
    if count > 100_000 {
        return Err(bad(0, "sane entry count", &count.to_string()));
    }
    let data_base = 4 + index_size;
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let at = 4 + 268 * i;
        let region = data
            .get(at..at + 260)
            .ok_or_else(|| bad(at as u64, "entry name field", "truncated"))?;
        let nul = region.iter().position(|&b| b == 0).unwrap_or(260);
        let name = TextEncoding::ShiftJis.decode(&region[..nul]);
        if name.is_empty() {
            return Err(bad(at as u64, "non-empty entry name", "empty"));
        }
        let offset = le32(data, at + 260)? as u64;
        let size = le32(data, at + 264)? as u64;
        let end = data_base as u64 + offset + size;
        if end > data.len() as u64 {
            return Err(bad((at + 260) as u64, "entry within file", "out of bounds"));
        }
        entries.push(DatEntry {
            name,
            raw_name: region.to_vec(),
            offset,
            size,
        });
    }
    Ok(entries)
}

fn is_sdt_name(name: &str) -> bool {
    name.to_lowercase().ends_with(".sdt")
}

fn sdt_prefix(name: &str) -> String {
    name.to_lowercase()
}

pub struct ValkyriaAdapter;

impl EngineAdapter for ValkyriaAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "valkyria"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        // Both formats are magic-less: structural probing. The DAT check is
        // light (the first entries only) so huge archives probe cheaply.
        let data = vnforge_core::probe_prefix(path, 8192);
        if data.len() >= 20
            && parse_sdt_hdr(&data).is_ok()
            && parse_sdt_hdr(&data)
                .map(|h| h.label_count > 0)
                .unwrap_or(false)
        {
            // Stronger than the loose keypak block-alignment heuristic:
            // the label table and check-data window must parse consistently.
            return Some(Detection::heuristic(
                "valkyria",
                0.45,
                vec!["SDT script header structure (counts + label table + check data)".into()],
            ));
        }
        if data.len() >= 272 {
            let index_size = u32::from_le_bytes(data[0..4].try_into().ok()?) as usize;
            if index_size % 268 != 0 || index_size == 0 || index_size > 64 << 20 {
                return None;
            }
            let check = data.len().min(4 + index_size);
            let mut pos = 4usize;
            let mut valid_names = 0usize;
            while pos + 268 <= check {
                let region = &data[pos..pos + 260];
                if region.first() == Some(&0) {
                    break;
                }
                if !region.contains(&0) {
                    return None;
                }
                valid_names += 1;
                pos += 268;
            }
            if valid_names > 0 {
                return Some(Detection::heuristic(
                    "valkyria",
                    0.3,
                    vec!["Valkyria DAT pack structure (268-byte index entries)".into()],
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
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scenario.sdt")
            .to_string();
        if parse_sdt_hdr(&data).is_ok() && is_sdt_name(&name) {
            // Script: verbatim single-entry extraction.
            write_entry(output_dir, &name, &data)?;
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: data.len() as u64,
                entry_names: vec![name],
            });
        }
        let entries = parse_dat(&data)?;
        let data_base = 4 + 268 * entries.len();
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &entries {
            let blob = data
                .get(data_base + e.offset as usize..data_base + (e.offset + e.size) as usize)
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
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scenario.sdt");
        if parse_sdt_hdr(&data).is_ok() && is_sdt_name(name) {
            let hdr = parse_sdt_hdr(&data)?;
            let codes = scan_codes(&data, &hdr)?;
            return Ok(code_texts(&codes, &sdt_prefix(name)));
        }
        let entries = parse_dat(&data)?;
        let data_base = 4 + 268 * entries.len();
        let mut out = Vec::new();
        for e in &entries {
            if !is_sdt_name(&e.name) {
                continue;
            }
            let blob = data
                .get(data_base + e.offset as usize..data_base + (e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
            let hdr =
                parse_sdt_hdr(blob).map_err(|_| bad(e.offset, "inner SDT header", "invalid"))?;
            let codes = scan_codes(blob, &hdr)?;
            out.extend(code_texts(&codes, &sdt_prefix(&e.name)));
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
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("scenario.sdt");
        if parse_sdt_hdr(&data).is_ok() && is_sdt_name(name) {
            let out = repack_sdt(&data, translations, &sdt_prefix(name))?;
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let entries = parse_dat(&data)?;
        let data_base = 4 + 268 * entries.len();
        let mut blobs = Vec::with_capacity(entries.len());
        for e in &entries {
            let blob = data
                .get(data_base + e.offset as usize..data_base + (e.offset + e.size) as usize)
                .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?;
            if is_sdt_name(&e.name) && parse_sdt_hdr(blob).is_ok() {
                blobs.push(repack_sdt(blob, translations, &sdt_prefix(&e.name))?);
            } else {
                blobs.push(blob.to_vec());
            }
        }
        // Rebuild the pack: index (raw names verbatim) + sequential data.
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(&(268 * entries.len() as u64 as u32).to_le_bytes());
        let mut running = 0u32;
        for (e, blob) in entries.iter().zip(blobs.iter()) {
            out.extend_from_slice(&e.raw_name);
            out.extend_from_slice(&running.to_le_bytes());
            out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
            running += blob.len() as u32;
        }
        for blob in &blobs {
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
    fn parse_and_unpack_dat() {
        let dir = tempfile::tempdir().unwrap();
        let rep = ValkyriaAdapter
            .unpack(&fixture("valkyria.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert_eq!(
            rep.entry_names,
            vec!["scenario.sdt", "cg001.mg2", "sound.dat"]
        );
        let sdt = std::fs::read(dir.path().join("scenario.sdt")).unwrap();
        assert_eq!(sdt, std::fs::read(fixture("scenario.sdt")).unwrap());
    }

    #[test]
    fn parse_and_unpack_sdt_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let rep = ValkyriaAdapter
            .unpack(&fixture("scenario.sdt"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 1);
        assert_eq!(rep.entry_names, vec!["scenario.sdt"]);
    }

    #[test]
    fn corrupt_structure_errors_typed() {
        let data = std::fs::read(fixture("valkyria.dat")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0..4].copy_from_slice(&7u32.to_le_bytes()); // not multiple of 268
        assert!(matches!(
            parse_dat(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        let mut bad_sdt = std::fs::read(fixture("scenario.sdt")).unwrap();
        bad_sdt[0..4].copy_from_slice(&u32::MAX.to_le_bytes()); // hdr_size insane
        assert!(matches!(
            parse_sdt_hdr(&bad_sdt),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("valkyria.dat")).unwrap();
        assert_eq!(det.engine, "valkyria");
        let det2 = reg.detect(&fixture("scenario.sdt")).unwrap();
        assert_eq!(det2.engine, "valkyria");
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = ValkyriaAdapter
            .extract_text(&fixture("valkyria.dat"))
            .unwrap();
        let find = |id: &str| {
            entries
                .iter()
                .find(|e| e.id == id)
                .unwrap_or_else(|| {
                    panic!(
                        "missing {id}: {:?}",
                        entries.iter().map(|e| &e.id).collect::<Vec<_>>()
                    )
                })
                .source
                .clone()
        };
        assert_eq!(find("scenario.sdt:0"), "【春日");
        assert_eq!(find("scenario.sdt:1"), "ワルキュリアのテストセリフです。");
        assert_eq!(find("scenario.sdt:3"), "【ナレーション");
        assert_eq!(find("scenario.sdt:4"), "二行目のメッセージ。");
        assert_eq!(find("scenario.sdt:7:0"), "はい");
        assert_eq!(find("scenario.sdt:7:1"), "いいえ");
        assert_eq!(find("scenario.sdt:8"), "システム文字列設定");
        // Loose .sdt gives the same ids.
        let loose = ValkyriaAdapter
            .extract_text(&fixture("scenario.sdt"))
            .unwrap();
        assert_eq!(loose.len(), entries.len());
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["valkyria.dat", "scenario.sdt"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            ValkyriaAdapter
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
    fn translated_repack_loadable_and_translated() {
        let mut map = TranslationMap::new();
        map.insert("scenario.sdt:1".into(), "こんにちは、戦乙女。".into());
        map.insert("scenario.sdt:7:0".into(), "はい(訳)".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new.dat");
        ValkyriaAdapter
            .repack(&fixture("valkyria.dat"), &map, &out)
            .unwrap();
        // Reload: the block containing code 1 is re-emitted with the new
        // text (scan order shifts; find by content).
        let entries = ValkyriaAdapter.extract_text(&out).unwrap();
        assert!(entries.iter().any(|e| e.source == "こんにちは、戦乙女。"));
        assert!(entries.iter().any(|e| e.source == "はい(訳)"));
        // Untouched texts survive.
        assert!(entries.iter().any(|e| e.source == "【春日"));
        assert!(entries.iter().any(|e| e.source == "いいえ"));
        // The check data was re-signed consistently: hdr parse still OK and
        // subtracting the new size recovers the fixture key.
        let rebuilt = std::fs::read(&out).unwrap();
        let inner = parse_dat(&rebuilt).unwrap();
        let data_base = 4 + 268 * inner.len();
        let sdt_blob = &rebuilt[data_base..data_base + inner[0].size as usize];
        let hdr = parse_sdt_hdr(sdt_blob).unwrap();
        let check = hdr.check_foa as usize..hdr.hdr_size as usize - 1;
        let key_bytes: Vec<u8> = sdt_blob[check]
            .iter()
            .map(|b| b.wrapping_sub(sdt_blob.len() as u8))
            .collect();
        assert_eq!(key_bytes, b"VALKRI01");
    }

    #[test]
    fn loose_sdt_translated_repack() {
        let mut map = TranslationMap::new();
        map.insert("scenario.sdt:1".into(), "ゆるやかな改行テスト。".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new.sdt");
        ValkyriaAdapter
            .repack(&fixture("scenario.sdt"), &map, &out)
            .unwrap();
        let entries = ValkyriaAdapter.extract_text(&out).unwrap();
        assert!(entries.iter().any(|e| e.source == "ゆるやかな改行テスト。"));
    }

    #[test]
    fn oversized_translation_errors_typed() {
        let mut map = TranslationMap::new();
        map.insert("scenario.sdt:1".into(), "あ".repeat(300));
        let dir = tempfile::tempdir().unwrap();
        let err = ValkyriaAdapter
            .repack(&fixture("scenario.sdt"), &map, &dir.path().join("x.sdt"))
            .unwrap_err();
        assert!(matches!(
            err,
            VnforgeError::Engine {
                engine: "valkyria",
                ..
            }
        ));
    }
}
