//! Circus "Mes" engine `.mes` script adapter (D.C.～ダ・カーポ～ series,
//! fortissimo, Home maid, …).
//!
//! Port of the script grammar published by cokkeijigen/MesTextTool
//! (`script_info.cpp` / `script_view.cpp` / `script_helper.cpp`):
//! the per-game opcode tables embedded in `circus_tables.rs` are factual
//! format data from that (GPL-3) reference; all code here is original.
//!
//! Layout (two header generations, selected by the version token that
//! must match a published per-game entry):
//! ```text
//! offset1: 0x00 head[0]: i32 label_count · 0x04 labels (at 0x08 when
//!          head[1] == 3) · code_off = label_count*4 + 4 · version token
//!          (1 byte when the game version < 0x100, else 2; 3 when
//!          head[1] == 3) · token stream
//! offset2: 0x00 head[0]: i32 n (head[1] must be 3) · labels at 0x08
//!          ((code_off-4)/4 i32 view) · code_off = n*6 + 4 · u16 version
//!          + 1 byte · token stream
//! ```
//! Token stream (opcode ranges are per-game, inclusive; `0xFF,0xFF` =
//! absent section):
//! ```text
//! uint8x2  [op u8][a][b]        len 3
//! uint8str [op u8][arg][NUL str] len 2 + strlen+1
//! string   [op u8][NUL str]     len 1 + strlen+1
//! encstr   [op u8][NUL str]     stored byte = plain - enckey (mod 256)
//! uint16x4 [op u8][u16 ×4]      len 9
//! ```
//! Text = encstr tokens (export adds enckey per byte, import subtracts)
//! plus plain-string tokens whose opcode is in the per-game `opstrs`
//! list (Shift-JIS). Text ids are absolute token offsets, like the
//! reference's export entries.
//!
//! Repack mirrors `script_helper::script_import`: header bytes are kept
//! and labels are re-anchored — labels at 0x04 update when a token
//! start matches `token.offset + version_len`; labels at 0x08 update on
//! 0x03/0x04 opcodes as `top-byte | (new_start + token.length)`.
//! Untranslated tokens are copied verbatim; translated tokens are
//! re-encoded Shift-JIS. "unpack" re-emits the raw script (a `.mes`
//! file has no nested resources) alongside an `.export.txt` listing.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, EngineId, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

use crate::circus_tables::{ScriptInfo, SCRIPT_INFOS};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn le32(b: &[u8], off: usize) -> Result<i32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "i32", "EOF"))?;
    Ok(i32::from_le_bytes(s.try_into().unwrap()))
}

fn le16(b: &[u8], off: usize) -> Result<u16> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| bad(off as u64, "u16", "EOF"))?;
    Ok(u16::from_le_bytes(s.try_into().unwrap()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Uint8x2,
    Uint8Str,
    String,
    EncStr,
    Uint16x4,
}

#[derive(Debug, Clone)]
struct Token {
    /// Offset within the token stream (asmbin-relative).
    offset: usize,
    length: usize,
    opcode: u8,
    kind: Kind,
}

#[derive(Debug)]
struct MesScript {
    info: &'static ScriptInfo,
    /// Absolute offset where the token stream starts.
    asmbin_off: usize,
    version_len: usize,
    /// 4 or 8 (labels region position).
    labels_at: usize,
    labels: Vec<i32>,
    tokens: Vec<Token>,
    asmbin: Vec<u8>,
}

fn section_is(sec: (u8, u8), key: u8) -> bool {
    !(sec.0 == sec.1 && sec.0 == 0xFF) && key >= sec.0 && key <= sec.1
}

/// `script_info::query(span)`: identify the game by the version token
/// at either candidate code offset.
fn identify(data: &[u8]) -> Result<Option<&'static ScriptInfo>> {
    if data.len() < 8 {
        return Ok(None);
    }
    let head0 = le32(data, 0)? as usize;
    let head1 = le32(data, 4)?;
    let off1 = head0 * 4 + 4;
    let off2 = head0 * 6 + 4;
    let mut version1 = 0u16;
    let mut version2 = 0u16;
    if data.len() > off1 + 2 {
        version1 = le16(data, off1)?;
    }
    if data.len() > off2 + 2 {
        version2 = le16(data, off2)?;
    }
    if version1 == 0 && version2 == 0 {
        return Ok(None);
    }
    for info in SCRIPT_INFOS {
        match info.offset {
            1 => {
                if version1 == 0 {
                    continue;
                }
                if info.version & 0xFF00 == 0 {
                    if version1 & 0xFF == info.version {
                        return Ok(Some(info));
                    }
                } else if info.version == version1 {
                    return Ok(Some(info));
                }
            }
            2 => {
                if version2 == 0 {
                    continue;
                }
                if head1 == 3 && info.version == version2 {
                    return Ok(Some(info));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// `script_view` init + `token_parse`.
fn parse_mes(data: &[u8]) -> Result<MesScript> {
    let Some(info) = identify(data)? else {
        return Err(bad(0, "a known Circus/Mes game version token", "no match"));
    };
    let head0 = le32(data, 0)? as usize;
    let head1 = le32(data, 4)?;
    let (asmbin_off, labels_at, label_count, version_len) = match info.offset {
        1 => {
            let code_off = head0 * 4 + 4;
            if code_off >= data.len() {
                return Err(bad(0, "code region within file", "out of bounds"));
            }
            let vlen = if head1 == 3 {
                3
            } else if info.version & 0xFF00 == 0 {
                1
            } else {
                2
            };
            let labels_at = if head1 == 3 { 8 } else { 4 };
            (code_off + vlen, labels_at, head0, vlen)
        }
        _ => {
            let code_off = head0 * 6 + 4;
            if code_off + 3 >= data.len() {
                return Err(bad(0, "code region within file", "out of bounds"));
            }
            (code_off + 3, 8, (code_off - 4) / 4, 3)
        }
    };
    if asmbin_off > data.len() {
        return Err(bad(0, "token stream within file", "out of bounds"));
    }
    // Version token cross-check (query matched on it; re-verify with the
    // layout-specific length).
    match info.offset {
        1 => {
            let v = if version_len >= 2 {
                le16(data, asmbin_off - version_len)?
            } else {
                data[asmbin_off - version_len] as u16
            };
            let matched = if info.version & 0xFF00 == 0 {
                v & 0xFF == info.version
            } else {
                v == info.version
            };
            if !matched {
                return Err(bad(
                    (asmbin_off - version_len) as u64,
                    &format!("version token {:#06x}", info.version),
                    &format!("{v:#06x}"),
                ));
            }
        }
        _ => {
            let v = le16(data, asmbin_off - 3)?;
            if v != info.version {
                return Err(bad(
                    asmbin_off as u64 - 3,
                    &format!("version token {:#06x}", info.version),
                    &format!("{v:#06x}"),
                ));
            }
        }
    }
    let asmbin = data[asmbin_off..].to_vec();
    // Labels. The reference's i32 view can nominally extend a byte past
    // the header on offset2 layouts (the last slot overlaps the version
    // token) — reading it is harmless; WRITE-back is refused in
    // `rebuild_with_raw` instead of corrupting the header.
    if labels_at + label_count * 4 > asmbin_off + 4 || labels_at + label_count * 4 > data.len() {
        return Err(bad(
            labels_at as u64,
            "label table inside the header",
            "out of bounds",
        ));
    }
    let mut labels = Vec::with_capacity(label_count);
    for i in 0..label_count {
        labels.push(le32(data, labels_at + i * 4)?);
    }
    // Tokens.
    let [s1, s2, s3, s4, s5] = info.sections;
    let mut tokens = Vec::new();
    let mut off = 0usize;
    while off < asmbin.len() {
        let op = asmbin[off];
        let kind = if section_is(s1, op) {
            Kind::Uint8x2
        } else if section_is(s2, op) {
            Kind::Uint8Str
        } else if section_is(s3, op) {
            Kind::String
        } else if section_is(s4, op) {
            Kind::EncStr
        } else if section_is(s5, op) {
            Kind::Uint16x4
        } else {
            return Err(bad(
                (asmbin_off + off) as u64,
                &format!("opcode {op:#04x} inside a section of game `{}`", info.name),
                "outside every section",
            ));
        };
        let length = match kind {
            Kind::Uint8x2 => 3,
            Kind::Uint16x4 => 9,
            Kind::Uint8Str => {
                let mut l = 2;
                loop {
                    match asmbin.get(off + l - 1) {
                        Some(0) => break,
                        Some(_) => l += 1,
                        None => {
                            return Err(bad(
                                (asmbin_off + off) as u64,
                                "NUL-terminated string",
                                "EOF",
                            ))
                        }
                    }
                }
                l
            }
            Kind::String | Kind::EncStr => {
                let mut l = 1;
                loop {
                    match asmbin.get(off + l - 1) {
                        Some(0) => break,
                        Some(_) => l += 1,
                        None => {
                            return Err(bad(
                                (asmbin_off + off) as u64,
                                "NUL-terminated string",
                                "EOF",
                            ))
                        }
                    }
                }
                l
            }
        };
        if off + length > asmbin.len() {
            return Err(bad((asmbin_off + off) as u64, "token within stream", "EOF"));
        }
        tokens.push(Token {
            offset: off,
            length,
            opcode: op,
            kind,
        });
        off += length;
    }
    Ok(MesScript {
        info,
        asmbin_off,
        version_len,
        labels_at,
        labels,
        tokens,
        asmbin,
    })
}

/// Bytes of one token's string (without opcode/arg prefix or NUL).
fn token_string<'a>(script: &'a MesScript, t: &'a Token) -> &'a [u8] {
    let skip = match t.kind {
        Kind::Uint8Str => 2,
        Kind::String | Kind::EncStr => 1,
        _ => return &[],
    };
    let end = t.offset + t.length - 1; // drop the NUL
    &script.asmbin[t.offset + skip..end]
}

/// Is this token's string exported (encstr, or a plain string opcode in
/// the per-game opstrs list)?
fn is_text_token(script: &MesScript, t: &Token) -> bool {
    t.kind == Kind::EncStr || (t.kind == Kind::String && script.info.opstrs.contains(&t.opcode))
}

fn text_entries(script: &MesScript) -> Vec<TextEntry> {
    let mut out = Vec::new();
    for t in &script.tokens {
        if !is_text_token(script, t) {
            continue;
        }
        let raw = token_string(script, t);
        let plain: Vec<u8> = if t.kind == Kind::EncStr {
            raw.iter()
                .map(|&b| b.wrapping_add(script.info.enckey))
                .collect()
        } else {
            raw.to_vec()
        };
        let source = TextEncoding::ShiftJis.decode(&plain);
        if source.is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{}", script.asmbin_off + t.offset),
            source,
            context: Some(format!(
                "token {:#x} (op {:#04x}, game `{}`)",
                script.asmbin_off + t.offset,
                t.opcode,
                script.info.name
            )),
            encoding: TextEncoding::ShiftJis,
        });
    }
    out
}

pub struct CircusAdapter;

impl EngineAdapter for CircusAdapter {
    fn id(&self) -> EngineId {
        "circus"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        if path.extension().and_then(|e| e.to_str()) == Some("mes") {
            return Some(Detection::heuristic(
                "circus",
                0.35,
                vec![
                    "`.mes` Circus/Mes script naming (per-game version token validated on parse)"
                        .into(),
                ],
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
        let script = parse_mes(&data)?;
        // A .mes script has no nested resources: re-emit it verbatim and
        // add a plain-text export for translators.
        let name = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("script.mes");
        write_entry(output_dir, name, &data)?;
        let dump = text_entries(&script)
            .into_iter()
            .map(|e| format!("{}\\t{}\n", e.id, e.source))
            .collect::<Vec<_>>()
            .join("");
        let dump_name = format!("{}.export.txt", name.trim_end_matches(".mes"));
        write_entry(output_dir, &dump_name, &TextEncoding::Utf8.encode(&dump))?;
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files: 2,
            total_bytes: (data.len() + dump.len()) as u64,
            entry_names: vec![name.to_string(), dump_name],
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let script = parse_mes(&data)?;
        Ok(text_entries(&script))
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
        let script = parse_mes(&data)?;
        let out = rebuild_with_raw(&script, &data, translations)?;
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

/// rebuild() needs the original header bytes; this wrapper supplies them.
fn rebuild_with_raw(
    script: &MesScript,
    raw: &[u8],
    translations: &TranslationMap,
) -> Result<Vec<u8>> {
    let body_labels = LabelsAndBody::build(script, translations)?;
    let mut out = raw[..script.asmbin_off].to_vec();
    for (i, v) in body_labels
        .labels
        .iter()
        .take(body_labels.touched)
        .enumerate()
    {
        let at = script.labels_at + i * 4;
        if at + 4 > script.asmbin_off {
            return Err(VnforgeError::engine(
                "circus",
                format!(
                    "label slot {i} at {at:#x} does not fit the header \
                     (game `{}` layout)",
                    script.info.name
                ),
            ));
        }
        out[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&body_labels.body);
    Ok(out)
}

struct LabelsAndBody {
    labels: Vec<i32>,
    /// How many leading label slots the import re-anchored; only those
    /// are written back (the rest keep their original header bytes).
    touched: usize,
    body: Vec<u8>,
}

impl LabelsAndBody {
    fn build(script: &MesScript, translations: &TranslationMap) -> Result<Self> {
        let mut labels = script.labels.clone();
        let mut label_index = 0usize;
        let mut body: Vec<u8> = Vec::with_capacity(script.asmbin.len());
        for t in &script.tokens {
            let new_offset = body.len();
            if script.labels_at == 4 && label_index < labels.len() {
                let ftb = script.version_len as i32;
                if t.offset as i32 + ftb == labels[label_index] {
                    labels[label_index] = new_offset as i32 + ftb;
                    label_index += 1;
                }
            }
            if is_text_token(script, t) {
                let id = format!("{}", script.asmbin_off + t.offset);
                if let Some(tr) = translations.get(&id) {
                    if tr.contains('\0') {
                        return Err(VnforgeError::engine(
                            "circus",
                            format!("translation for token {id} must not contain NUL"),
                        ));
                    }
                    let encoded = TextEncoding::ShiftJis.encode(tr);
                    let bytes: Vec<u8> = if t.kind == Kind::EncStr {
                        encoded
                            .iter()
                            .map(|&b| b.wrapping_sub(script.info.enckey))
                            .collect()
                    } else {
                        encoded
                    };
                    body.push(t.opcode);
                    if t.kind == Kind::Uint8Str {
                        body.push(script.asmbin[t.offset + 1]);
                    }
                    body.extend_from_slice(&bytes);
                    body.push(0);
                    continue;
                }
            }
            if script.labels_at == 8
                && (t.opcode == 0x03 || t.opcode == 0x04)
                && label_index < labels.len()
            {
                let value = (labels[label_index] as u32 & 0xFF00_0000)
                    | ((new_offset + t.length) as u32 & 0x00FF_FFFF);
                labels[label_index] = value as i32;
                label_index += 1;
            }
            body.extend_from_slice(&script.asmbin[t.offset..t.offset + t.length]);
        }
        Ok(LabelsAndBody {
            labels,
            touched: label_index,
            body,
        })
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
    fn parse_and_export_offset1() {
        let data = std::fs::read(fixture("circus.mes")).unwrap();
        let script = parse_mes(&data).unwrap();
        assert_eq!(script.info.name, "ef");
        assert_eq!(script.labels_at, 4);
        assert_eq!(script.version_len, 2);
        assert_eq!(script.labels.len(), 2);
        assert_eq!(script.tokens.len(), 7);
    }

    #[test]
    fn parse_and_export_offset2() {
        let data = std::fs::read(fixture("circus2.mes")).unwrap();
        let script = parse_mes(&data).unwrap();
        assert_eq!(script.info.name, "dc4");
        assert_eq!(script.labels_at, 8);
        // 6 tokens, labels anchored by the two 0x03/0x04 opcodes
        assert_eq!(script.tokens.len(), 6);
        assert_eq!(
            script.labels[0] as usize,
            script.tokens[0].offset + script.tokens[0].length
        );
        assert_eq!(
            script.labels[1] as usize,
            script.tokens[3].offset + script.tokens[3].length
        );
    }

    #[test]
    fn extract_text_finds_dialogue() {
        for (fix, want) in [
            (
                "circus.mes",
                vec![
                    "最初から始める",
                    "「おはよう」と彼女は言った。",
                    "風の音だけが響いている。",
                ],
            ),
            (
                "circus2.mes",
                vec![
                    "物語のはじまりに戻る",
                    "「また会えたね」と笑う。",
                    "白い雪が積もっている。",
                ],
            ),
        ] {
            let entries = CircusAdapter.extract_text(&fixture(fix)).unwrap();
            let sources: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
            for w in want {
                assert!(sources.contains(&w), "{fix}: {sources:?} missing {w}");
            }
        }
    }

    #[test]
    fn unknown_version_errors_typed() {
        let data = std::fs::read(fixture("circus.mes")).unwrap();
        let mut bad_data = data.clone();
        // clobber the version token (code_off = 12)
        bad_data[12] = 0x00;
        bad_data[13] = 0x00;
        let err = parse_mes(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err:?}");
    }

    #[test]
    fn opcode_outside_sections_errors_typed() {
        let data = std::fs::read(fixture("circus.mes")).unwrap();
        let script = parse_mes(&data).unwrap();
        // gap opcode: ef has 0x29 outside every section
        let mut bad_data = data.clone();
        bad_data[script.asmbin_off + script.tokens[0].offset] = 0x29;
        let err = parse_mes(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err:?}");
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["circus.mes", "circus2.mes"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.mes");
            CircusAdapter
                .repack(&fixture(fix), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(fix)).unwrap(),
                std::fs::read(out).unwrap(),
                "{fix}"
            );
        }
    }

    #[test]
    fn rebuild_translates_and_reloads() {
        // offset1: translation grows a string, so tokens shift and the
        // label table must be re-anchored.
        let data = std::fs::read(fixture("circus.mes")).unwrap();
        let script = parse_mes(&data).unwrap();
        let entries = text_entries(&script);
        let mut map = TranslationMap::new();
        map.insert(
            entries[1].id.clone(),
            "「おはよう」と彼女は言った。ね、".into(),
        );
        map.insert(entries[2].id.clone(), "そよ風が森を渡っていく。".into());
        let rebuilt = rebuild_with_raw(&script, &data, &map).unwrap();
        // Re-parse: same game, translated text present, labels valid.
        let script2 = parse_mes(&rebuilt).unwrap();
        let entries2 = text_entries(&script2);
        let sources: Vec<&str> = entries2.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"「おはよう」と彼女は言った。ね、"));
        assert!(sources.contains(&"そよ風が森を渡っていく。"));
        assert_eq!(script2.labels.len(), 2);
        // Repacking the rebuilt file with the SAME map must be a fixpoint
        // (labels already anchored to the new layout).
        let rebuilt2 = rebuild_with_raw(&script2, &rebuilt, &map).unwrap();
        assert_eq!(rebuilt2, rebuilt);
    }

    #[test]
    fn rebuild_offset2_translates_and_reanchors() {
        let data = std::fs::read(fixture("circus2.mes")).unwrap();
        let script = parse_mes(&data).unwrap();
        let entries = text_entries(&script);
        let mut map = TranslationMap::new();
        map.insert(
            entries[0].id.clone(),
            "物語のはじまりの、そのまたはじまりに戻る".into(),
        );
        map.insert(
            entries[2].id.clone(),
            "白い雪がいくらも積もっている。".into(),
        );
        let rebuilt = rebuild_with_raw(&script, &data, &map).unwrap();
        let script2 = parse_mes(&rebuilt).unwrap();
        let entries2 = text_entries(&script2);
        let sources: Vec<&str> = entries2.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"物語のはじまりの、そのまたはじまりに戻る"));
        // 0x03/0x04-anchored labels followed the shifted tokens.
        assert_eq!(
            script2.labels[0] as usize,
            script2.tokens[0].offset + script2.tokens[0].length
        );
        assert_eq!(
            script2.labels[1] as usize,
            script2.tokens[3].offset + script2.tokens[3].length
        );
        // fixpoint
        let rebuilt2 = rebuild_with_raw(&script2, &rebuilt, &map).unwrap();
        assert_eq!(rebuilt2, rebuilt);
    }

    #[test]
    fn registry_detects_fixture() {
        let registry = vnforge_core::RegistryBuilder::new()
            .register(Arc::new(CircusAdapter))
            .build();
        let det = registry.detect(&fixture("circus.mes")).unwrap();
        assert_eq!(det.engine, "circus");
        assert_eq!(det.confidence, 0.35);
    }

    #[test]
    fn unpack_writes_script_and_export() {
        let dir = tempfile::tempdir().unwrap();
        let rep = CircusAdapter
            .unpack(&fixture("circus.mes"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 2);
        let raw = std::fs::read(dir.path().join("circus.mes")).unwrap();
        assert_eq!(raw, std::fs::read(fixture("circus.mes")).unwrap());
        let dump = std::fs::read(dir.path().join("circus.export.txt")).unwrap();
        let (t, _, _) = encoding_rs::UTF_8.decode(&dump);
        assert!(t.contains("最初から始める"));
    }

    #[test]
    fn table_covers_both_layouts() {
        assert!(SCRIPT_INFOS.len() >= 70);
        assert!(SCRIPT_INFOS.iter().any(|i| i.offset == 1));
        assert!(SCRIPT_INFOS.iter().any(|i| i.offset == 2));
    }
}
