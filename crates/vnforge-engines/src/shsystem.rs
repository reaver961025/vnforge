//! ShSystem script format (C,system `.a0` scenario files).
//!
//! Port of arcusmaximus/VNTranslationTools
//! `Scripts/ShSystem/ShSystemDisassembler.cs` (MIT) — the operand-template
//! table and walking logic are data/facts from the reference; text strings
//! are the 5th argument of script-call opcode 0x33 when it is a string
//! literal (SJIS, NUL-terminated, `\n` escaped inside, with an optional
//! `name\r\n` prefix that the reference splits into CharacterName +
//! Message). Patching splices same-encoding-length replacements in place
//! (the reference leaves `WritePatched` unimplemented — a documented
//! limitation we close for equal-or-shorter SJIS byte lengths by NUL
//! padding, which the engine's z-string reader accepts).

use std::collections::BTreeMap;

use vnforge_core::{Result, TextEntry, TranslationMap, VnforgeError};

/// Operand templates: opcode byte → operand string (`e` expression, `s`
/// string, `l` list, `o` offset — reference `OperandTemplates`).
const TEMPLATES: &[(u8, &str)] = &[
    (0x00, "e"),
    (0x01, "ee"),
    (0x02, "lo"),
    (0x03, "el"),
    (0x04, "ee"),
    (0x05, "e"),
    (0x06, "seel"),
    (0x07, "e"),
    (0x08, "s"),
    (0x09, "e"),
    (0x0A, ""),
    (0x0B, "e"),
    (0x0C, "ee"),
    (0x0D, "eee"),
    (0x0E, "eeeeeeee"),
    (0x0F, "eeee"),
    (0x10, "eseeeee"),
    (0x11, "esese"),
    (0x12, "eeeee"),
    (0x13, "es"),
    (0x14, "eee"),
    (0x15, "eeeeeeee"),
    (0x16, "eeeeeeeeeeee"),
    (0x17, "eeeseeee"),
    (0x18, "eee"),
    (0x19, "e"),
    (0x1A, "e"),
    (0x1B, "e"),
    (0x1C, "ee"),
    (0x1D, "e"),
    (0x1E, ""),
    (0x1F, "ee"),
    (0x20, ""),
    (0x21, ""),
    (0x22, ""),
    (0x23, "e"),
    (0x24, "e"),
    (0x25, "e"),
    (0x26, "eo"),
    (0x27, "eo"),
    (0x28, "eoo"),
    (0x29, "o"),
    (0x2B, "s"),
    (0x2C, "esee"),
    (0x2D, "ese"),
    (0x2E, "ese"),
    (0x2F, "eee"),
    (0x30, ""),
    (0x31, "eeee"),
    (0x32, "seeeee"),
    (0x33, "e"),
    (0x34, "s"),
    (0x35, "ee"),
    (0x37, "s"),
    (0x38, "ee"),
    (0x39, ""),
    (0x3A, "eee"),
    (0x3B, "eee"),
    (0x3C, "e"),
    (0x3D, "s"),
    (0x3E, "es"),
    (0x3F, ""),
    (0x40, "e"),
    (0x41, "se"),
    (0x42, "ss"),
    (0x43, "ee"),
    (0x44, "eee"),
    (0x45, "ees"),
    (0x46, "ee"),
    (0x47, "ee"),
    (0x48, "eeee"),
    (0x49, "ee"),
    (0x4A, "ee"),
    (0x4B, "eee"),
    (0x4C, "eee"),
    (0x4D, "eee"),
    (0x4E, "ee"),
    (0x4F, "e"),
    (0x50, "ee"),
    (0x51, ""),
    (0x52, "es"),
    (0x53, "ss"),
    (0x54, "es"),
    (0x55, "seee"),
    (0x56, "es"),
    (0x57, "s"),
    (0x58, "se"),
    (0x59, "esee"),
    (0x5A, "es"),
    (0x5B, "eeeeee"),
    (0x5C, "e"),
    (0x5D, ""),
    (0x5E, "ss"),
    (0x5F, "eee"),
    (0x60, "eeeee"),
    (0x61, "es"),
    (0x62, "s"),
    (0x63, "eeee"),
    (0xFF, ""),
];

fn template(opcode: u8) -> Option<&'static str> {
    TEMPLATES
        .binary_search_by_key(&opcode, |(op, _)| *op)
        .ok()
        .map(|i| TEMPLATES[i].1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ValueType {
    EmptyString,
    Literal,
    Variable,
    Expression,
}

#[derive(Debug)]
pub(crate) struct ShsScript {
    /// (offset, kind) of every string literal captured from script-call
    /// 0x33's 5th argument.
    pub strings: Vec<(usize, String)>,
}

struct Reader<'a> {
    d: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.d.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn skip(&mut self, n: usize) -> Option<()> {
        let next = self.pos.checked_add(n)?;
        if next > self.d.len() {
            return None;
        }
        self.pos = next;
        Some(())
    }

    fn sh_short(&mut self) -> Option<u16> {
        let b1 = self.u8()?;
        let b0 = self.u8()?;
        Some((u16::from(b1) << 8) | u16::from(b0))
    }

    fn sh_offset(&mut self) -> Option<u32> {
        let b2 = self.u8()?;
        let b1 = self.u8()?;
        let b0 = self.u8()?;
        Some((u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0))
    }

    /// Expression walk (reference `SkipExpression`).
    fn expression(&mut self) -> Option<()> {
        loop {
            let tag = self.u8()?;
            if tag == 0xFF {
                return Some(());
            }
            let op = tag >> 4;
            let idx = tag & 0xF;
            match op {
                0 => {
                    if idx < 13 {
                        // nothing
                    } else if idx == 13 {
                        self.skip(1)?;
                    } else if idx == 14 {
                        self.skip(2)?;
                    } else {
                        self.skip(4)?;
                    }
                }
                1 | 2 | 3 => {
                    if idx < 14 {
                        // nothing
                    } else if idx == 14 {
                        self.skip(1)?;
                    } else {
                        self.skip(2)?;
                    }
                }
                _ => {
                    // Unknown operation tags are consumed and ignored
                    // (the reference switch has no default case).
                }
            }
        }
    }

    /// `SkipString` — returns the literal's byte range when it is one.
    fn string(&mut self) -> Option<(ValueType, usize, usize)> {
        let start = self.pos;
        let peek = *self.d.get(self.pos)?;
        if peek < 0x20 {
            self.skip(1)?;
            if peek == 0 {
                Some((ValueType::EmptyString, start, self.pos))
            } else if peek < 6 {
                self.skip(1).map(|_| (ValueType::Variable, start, self.pos))
            } else if peek < 12 {
                self.skip(2).map(|_| (ValueType::Variable, start, self.pos))
            } else {
                self.expression()
                    .map(|_| (ValueType::Expression, start, self.pos))
            }
        } else {
            // zero-terminated SJIS literal
            let mut p = self.pos;
            while p < self.d.len() && self.d[p] != 0 {
                p += 1;
            }
            if p >= self.d.len() {
                return None;
            }
            self.pos = p + 1;
            Some((ValueType::Literal, start, self.pos))
        }
    }

    /// `SkipList` — returns the value ranges.
    fn list(&mut self) -> Option<Vec<(ValueType, usize, usize)>> {
        let mut out = Vec::new();
        loop {
            let kind = self.u8()?;
            if kind == 0 {
                return Some(out);
            }
            if kind == 1 {
                out.push(self.string()?);
            } else {
                let start = self.pos;
                self.expression()?;
                out.push((ValueType::Expression, start, self.pos));
            }
        }
    }

    /// `TryReadLiteralExpression`.
    fn literal_expression(&mut self) -> Option<i64> {
        let start = self.pos;
        let tag = self.u8()?;
        let op = tag >> 4;
        let idx = tag & 0xF;
        if op != 0 || idx < 13 {
            self.pos = start;
            return None;
        }
        let value = if idx == 13 {
            i64::from(self.u8()?)
        } else if idx == 14 {
            i64::from(self.sh_short()?)
        } else {
            // big-endian i32 at start+1
            let b = self.d.get(start + 1..start + 5)?;
            let mut v = 0i64;
            for &x in b {
                v = (v << 8) | i64::from(x);
            }
            self.skip(4)?;
            v
        };
        let end_tag = self.u8()?;
        if end_tag != 0xFF {
            self.pos = start;
            return None;
        }
        Some(value)
    }
}

/// Parses the SHSysSC script; returns the extracted 0x33 strings
/// (raw text, `\n` unescaped) with their byte ranges.
pub(crate) fn parse(data: &[u8]) -> Result<ShsScript> {
    if data.len() < 8 + 3 + 1 + 4 || &data[..8] != b"SHSysSC\x00" {
        return Err(VnforgeError::parse(0, "SHSysSC signature", "other bytes"));
    }
    let mut r = Reader { d: data, pos: 8 };
    let file_size = r
        .sh_offset()
        .ok_or_else(|| VnforgeError::parse(8, "file size offset", "EOF"))?;
    if file_size as usize != data.len() {
        return Err(VnforgeError::parse(
            8,
            "file size matches actual",
            &file_size.to_string(),
        ));
    }
    let has_source_info = r
        .u8()
        .ok_or_else(|| VnforgeError::parse(11, "source info flag", "EOF"))?
        != 0;
    r.skip(4)
        .ok_or_else(|| VnforgeError::parse(12, "reserved", "EOF"))?;
    if has_source_info {
        // skip the zero-terminated SJIS source string
        while r.u8().is_some() && r.d.get(r.pos - 1) != Some(&0) {}
    }
    let mut strings: Vec<(usize, String)> = Vec::new();
    while r.pos < data.len() {
        if has_source_info {
            r.skip(2)
                .ok_or_else(|| VnforgeError::parse(r.pos as u64, "line number", "EOF"))?;
        }
        let opcode = r
            .u8()
            .ok_or_else(|| VnforgeError::parse(r.pos as u64, "opcode", "EOF"))?;
        match opcode {
            0x03 => {
                // script call: literal script id, argument list
                if let Some(script_id) = r.literal_expression() {
                    let args = r
                        .list()
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "script args", "EOF"))?;
                    if script_id == 0x33 && args.len() == 5 && args[4].0 == ValueType::Literal {
                        let (start, end) = (args[4].1, args[4].2);
                        let raw = &data[start..end.saturating_sub(1)];
                        let text = decode_sjis_z(raw);
                        strings.push((start, text));
                    }
                } else {
                    r.expression()
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "expression", "EOF"))?;
                    r.list()
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "list", "EOF"))?;
                }
            }
            0x2A => {
                // switch: expression, count, case offsets
                r.expression()
                    .ok_or_else(|| VnforgeError::parse(r.pos as u64, "expression", "EOF"))?;
                let num_cases = r
                    .sh_short()
                    .ok_or_else(|| VnforgeError::parse(r.pos as u64, "case count", "EOF"))?;
                for _ in 0..num_cases {
                    r.sh_offset()
                        .ok_or_else(|| VnforgeError::parse(r.pos as u64, "case offset", "EOF"))?;
                }
            }
            0x36 => {
                r.expression()
                    .ok_or_else(|| VnforgeError::parse(r.pos as u64, "expression", "EOF"))?;
                let kind = r
                    .u8()
                    .ok_or_else(|| VnforgeError::parse(r.pos as u64, "type byte", "EOF"))?;
                if kind == 0 {
                    r.expression();
                } else {
                    r.string();
                }
            }
            _ => {
                let template = template(opcode).ok_or_else(|| {
                    VnforgeError::engine("csystem", format!("unknown opcode {opcode:#04x}"))
                })?;
                for c in template.chars() {
                    match c {
                        'e' => {
                            r.expression().ok_or_else(|| {
                                VnforgeError::parse(r.pos as u64, "expression", "EOF")
                            })?;
                        }
                        's' => {
                            r.string().ok_or_else(|| {
                                VnforgeError::parse(r.pos as u64, "string", "EOF")
                            })?;
                        }
                        'l' => {
                            r.list()
                                .ok_or_else(|| VnforgeError::parse(r.pos as u64, "list", "EOF"))?;
                        }
                        'o' => {
                            r.skip(3).ok_or_else(|| {
                                VnforgeError::parse(r.pos as u64, "offset", "EOF")
                            })?;
                        }
                        other => {
                            return Err(VnforgeError::engine(
                                "csystem",
                                format!("bad template char {other}"),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(ShsScript { strings })
}

fn decode_sjis_z(raw: &[u8]) -> String {
    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(raw);
    text.replace("\\n", "\n")
}

/// Extracts the TextEntries for one script (reference `GetStrings`:
/// `name\r\n` prefix split into CharacterName + Message).
pub(crate) fn text_entries(name: &str, script: &ShsScript, out: &mut Vec<TextEntry>) {
    for (i, (_, raw)) in script.strings.iter().enumerate() {
        if raw.is_empty() {
            continue;
        }
        if let Some(nl) = raw.find('\n') {
            let char_name = &raw[..nl];
            if !char_name.is_empty() {
                out.push(TextEntry {
                    id: format!("{}:{}:n", name, i),
                    source: char_name.to_string(),
                    context: Some(format!("character name, string {i} in {name}")),
                    encoding: vnforge_core::TextEncoding::ShiftJis,
                });
            }
            out.push(TextEntry {
                id: format!("{}:{}", name, i),
                source: raw[nl + 1..].trim().to_string(),
                context: Some(format!("message, string {i} in {name}")),
                encoding: vnforge_core::TextEncoding::ShiftJis,
            });
        } else {
            out.push(TextEntry {
                id: format!("{}:{}", name, i),
                source: raw.trim().to_string(),
                context: Some(format!("string {i} in {name}")),
                encoding: vnforge_core::TextEncoding::ShiftJis,
            });
        }
    }
}

/// Patches a script in place: same-encoding-length SJIS splices into the
/// 0x33 string literals (translations keyed by the text-entry ids above;
/// `\n` re-escaped; shorter outputs NUL-padded, longer rejected typed).
pub(crate) fn patch(
    data: &[u8],
    script: &ShsScript,
    name: &str,
    translations: &TranslationMap,
) -> Result<Vec<u8>> {
    // Reconstruct each string from its (optional) name + message parts,
    // exactly the model the reference's GetStrings exposes.
    let mut by_index: BTreeMap<usize, String> = BTreeMap::new();
    for (i, (_offset, raw)) in script.strings.iter().enumerate() {
        let (name_part, message_part) = match raw.find('\n') {
            Some(nl) if !raw[..nl].is_empty() => (raw[..nl].to_string(), raw[nl + 1..].to_string()),
            _ => (String::new(), raw.trim().to_string()),
        };
        let new_name = translations
            .get(&format!("{}:{}:n", name, i))
            .cloned()
            .unwrap_or_else(|| name_part.clone());
        let new_message = translations
            .get(&format!("{}:{}", name, i))
            .cloned()
            .unwrap_or_else(|| message_part.clone());
        if new_name != name_part || new_message != message_part {
            let full = if new_name.is_empty() {
                new_message
            } else {
                format!("{}\n{}", new_name, new_message)
            };
            by_index.insert(i, full);
        }
    }
    if by_index.is_empty() {
        return Ok(data.to_vec());
    }
    let mut out = data.to_vec();
    for (i, (offset, _raw)) in script.strings.iter().enumerate() {
        let Some(new_text) = by_index.get(&i) else {
            continue;
        };
        // locate the literal's NUL
        let start = *offset;
        let mut end = start;
        while end < data.len() && data[end] != 0 {
            end += 1;
        }
        if end >= data.len() {
            return Err(VnforgeError::engine(
                "csystem",
                "unterminated string literal",
            ));
        }
        let span = end - start;
        let encoded = vnforge_core::TextEncoding::ShiftJis.encode(&new_text.replace('\n', "\\n"));
        if encoded.len() > span {
            return Err(VnforgeError::engine(
                "csystem",
                format!(
                    "translation for {} string {i} is {} bytes, original is {span} — \
                     same-size splices only (documented limitation)",
                    name,
                    encoded.len()
                ),
            ));
        }
        out[start..start + encoded.len()].copy_from_slice(&encoded);
        for b in &mut out[start + encoded.len()..end] {
            *b = 0;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixture_script() {
        let data = std::fs::read(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/Arc04.dat"),
        )
        .unwrap();
        let a0 = &data[..68];
        match parse(a0) {
            Ok(s) => {
                assert!(!s.strings.is_empty(), "no strings extracted");
                let (_off, text) = &s.strings[0];
                assert!(text.contains("主人公"), "text: {text:?}");
            }
            Err(e) => panic!("parse failed: {e:?}"),
        }
    }
}
