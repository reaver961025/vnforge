//! InnocentGrey engine adapter (FLOWERS series): `IGA0` archives +
//! `.s` "FlowerScript" binaries.
//!
//! Two public references by shimamura-sakura agree on both layers:
//! * `IGA0` archive — FlowerScript `iglib/igarchive.py` (writer) and
//!   zIGA `main.zig` (reader):
//! ```text
//! 0x00 "IGA0" + 12 header bytes (16 total; zIGA checks the magic and
//!      skips the rest)
//!      vlq ent_size · desc blob · vlq str_size · names blob · data
//! desc blob: [name_beg₀] then (offset, size, name_beg_{i+1}) triples;
//!      offsets are data-region-relative, sizes are STORED lengths
//! names blob: every name byte as its own VLQ; entry i's name spans
//!      [name_beg_i, name_beg_{i+1}) of the decoded byte string
//! data: entry payload XOR (i+2), plus an extra 0xFF pass for names
//!      ending in `.s` (zIGA); involutive per entry
//! VLQ: 7-bit groups, most significant first, bit0 = last-byte flag
//! ```
//! * `.s` scripts — FlowerScript `iglib/flowerscript.py`: ops are
//!   `opcode u8 | opsize u8 | fixed fields… | string bytes`, with the
//!   per-opcode field table embedded (factually) in
//!   `innocentgrey_ops.rs`. `opsize = 2 + fixed sizes` (strings are not
//!   counted). Text ops: `dlg_str` (0x00), `sel_add` (0x1d — string
//!   AFTER the label field), `add_backlog` (0x3f); cp932. `Label` fields
//!   are u32 absolute op offsets; on rebuild they are remapped through
//!   the old→new op-start table exactly like the reference assembler's
//!   `finish()` (targets that do not land on an op boundary are kept
//!   verbatim with a warning — the reference's `define_as` fallback).
//!
//! Repack: empty map ⇒ byte-identical copy. Translated rebuilds keep
//! untouched entries' stored blobs verbatim (the transform is
//! entry-relative, so blobs are position-independent) and re-emit the
//! VLQ blobs deterministically.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, EngineId, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

use crate::innocentgrey_ops::{FieldKind, OPS};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

// ------------------------------------------------------------------ IGA

fn read_vlq(data: &[u8], pos: &mut usize) -> Result<u64> {
    let mut v: u64 = 0;
    loop {
        let b = *data
            .get(*pos)
            .ok_or_else(|| bad(*pos as u64, "VLQ byte", "EOF"))?;
        *pos += 1;
        v = (v << 7) | (b >> 1) as u64;
        if b & 1 != 0 {
            return Ok(v);
        }
    }
}

fn write_vlq(out: &mut Vec<u8>, mut value: u64) {
    let mut buf = [0u8; 10];
    let mut n = 0;
    loop {
        buf[n] = ((value & 0x7F) << 1) as u8;
        value >>= 7;
        n += 1;
        if value == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        let last = i == 0;
        out.push(buf[i] | if last { 1 } else { 0 });
    }
}

/// zIGA `decrypt` / igarchive `ig_transform_data` (involutive).
fn iga_transform(data: &mut [u8], extra_ff: bool) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= ((i + 2) & 0xFF) as u8;
    }
    if extra_ff {
        for b in data.iter_mut() {
            *b ^= 0xFF;
        }
    }
}

#[derive(Debug, Clone)]
struct IgaEntry {
    name: String,
    /// Data-region-relative offset.
    offset: u64,
    stored_len: u64,
}

#[derive(Debug)]
struct IgaArc {
    entries: Vec<IgaEntry>,
    /// Absolute offset where the data region starts.
    data_base: usize,
    header: Vec<u8>,
}

fn parse_iga(data: &[u8]) -> Result<IgaArc> {
    if data.len() < 16 || &data[..4] != b"IGA0" {
        return Err(bad(0, "IGA0 magic", "other bytes"));
    }
    let mut pos = 16usize;
    let ent_size = read_vlq(data, &mut pos)? as usize;
    if pos + ent_size > data.len() {
        return Err(bad(pos as u64, "desc blob within file", "out of bounds"));
    }
    let ent = &data[pos..pos + ent_size];
    pos += ent_size;
    let str_size = read_vlq(data, &mut pos)? as usize;
    if pos + str_size > data.len() {
        return Err(bad(pos as u64, "names blob within file", "out of bounds"));
    }
    let strb = &data[pos..pos + str_size];
    pos += str_size;
    // Decode the names byte string (one VLQ per byte).
    let mut names: Vec<u8> = Vec::with_capacity(strb.len());
    let mut np = 0usize;
    while np < strb.len() {
        let v = read_vlq(strb, &mut np)?;
        if v > 0xFF {
            return Err(bad((16 + np) as u64, "name byte < 0x100", &v.to_string()));
        }
        names.push(v as u8);
    }
    // Descs: name_beg first, then (offset, size, next name_beg) triples.
    let mut dp = 0usize;
    let mut prev = read_vlq(ent, &mut dp)? as usize;
    if prev > names.len() {
        return Err(bad(16, "name_beg within names", "out of bounds"));
    }
    let mut entries = Vec::new();
    while dp < ent.len() {
        let offset = read_vlq(ent, &mut dp)?;
        let size = read_vlq(ent, &mut dp)?;
        let nend = if dp < ent.len() {
            read_vlq(ent, &mut dp)? as usize
        } else {
            names.len()
        };
        if nend > names.len() || nend < prev {
            return Err(bad(
                16 + dp as u64,
                "name span within names",
                "out of bounds",
            ));
        }
        let name = String::from_utf8_lossy(&names[prev..nend]).into_owned();
        entries.push(IgaEntry {
            name,
            offset,
            stored_len: size,
        });
        prev = nend;
    }
    if entries.is_empty() {
        return Err(bad(16, "at least one entry", "empty desc blob"));
    }
    for e in &entries {
        if e.offset + e.stored_len > (data.len() - pos) as u64 {
            return Err(bad(
                (pos as u64) + e.offset,
                "entry within data region",
                "out of bounds",
            ));
        }
    }
    Ok(IgaArc {
        entries,
        data_base: pos,
        header: data[..16].to_vec(),
    })
}

fn entry_stored<'a>(data: &'a [u8], arc: &IgaArc, e: &IgaEntry) -> Result<&'a [u8]> {
    let start = arc.data_base + e.offset as usize;
    let end = start + e.stored_len as usize;
    data.get(start..end)
        .ok_or_else(|| bad(start as u64, "entry slice", "out of bounds"))
}

fn entry_raw(data: &[u8], arc: &IgaArc, e: &IgaEntry) -> Result<Vec<u8>> {
    let mut out = entry_stored(data, arc, e)?.to_vec();
    iga_transform(&mut out, e.name.ends_with(".s"));
    Ok(out)
}

// ---------------------------------------------------------------- script

#[derive(Debug)]
struct ScriptOp {
    /// Absolute offset of the opcode byte inside the .s file.
    offset: usize,
    def_index: usize,
    /// (field offset, field size) of the StrLen field, if any.
    strlen: Option<(usize, usize)>,
    /// Absolute string offset + length (without NUL: the reference never
    /// writes one — strings are length-prefixed only).
    string: Option<(usize, usize)>,
    /// Absolute offsets of Label (u32) fields.
    labels: Vec<usize>,
    /// Total op length including string bytes.
    total_len: usize,
}

/// Parse the `.s` op stream (FlowerScript `disasm` framing).
fn parse_script(data: &[u8]) -> Result<Vec<ScriptOp>> {
    let mut ops = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let op_off = pos;
        let opcode = *data
            .get(pos)
            .ok_or_else(|| bad(pos as u64, "opcode byte", "EOF"))?;
        let opsize = *data
            .get(pos + 1)
            .ok_or_else(|| bad(pos as u64 + 1, "opsize byte", "EOF"))?;
        let def_index = OPS.iter().position(|d| d.opcode == opcode).ok_or_else(|| {
            bad(
                pos as u64,
                &format!(
                    "an opcode of the published FLOWERS-era table \
                         (unknown opcode {opcode:#04x})"
                ),
                "undocumented opcode",
            )
        })?;
        let def = &OPS[def_index];
        if opsize as usize != def.opsize() {
            return Err(bad(
                pos as u64 + 1,
                &format!("opsize {} for `{}`", def.opsize(), def.name),
                &opsize.to_string(),
            ));
        }
        pos += 2;
        let mut strlen: Option<(usize, usize)> = None;
        let mut labels = Vec::new();
        for (size, kind) in def.fields {
            match kind {
                FieldKind::StrLen => {
                    strlen = Some((pos, *size));
                    pos += size;
                }
                FieldKind::Label => {
                    labels.push(pos);
                    pos += size;
                }
                _ => pos += size,
            }
        }
        if pos > data.len() {
            return Err(bad(op_off as u64, "fields within file", "EOF"));
        }
        // The string bytes follow the LAST fixed field (FlowerScript
        // `Op.r` reads every field first, then the string).
        let fields_end = pos;
        let string = if let Some((sp, ss)) = strlen {
            let len = match ss {
                1 => *data
                    .get(sp)
                    .ok_or_else(|| bad(sp as u64, "u8 strlen", "EOF"))?
                    as usize,
                2 => u16::from_le_bytes(
                    data.get(sp..sp + 2)
                        .ok_or_else(|| bad(sp as u64, "u16 strlen", "EOF"))?
                        .try_into()
                        .unwrap(),
                ) as usize,
                _ => {
                    return Err(bad(
                        sp as u64,
                        "a 1-or-2-byte StrLen field",
                        &format!("{ss}-byte field"),
                    ))
                }
            };
            if fields_end + len > data.len() {
                return Err(bad(fields_end as u64, "string within file", "EOF"));
            }
            Some((fields_end, len))
        } else {
            None
        };
        if let Some((so, sl)) = string {
            pos = so + sl;
        }
        if pos > data.len() {
            return Err(bad(op_off as u64, "op within file", "EOF"));
        }
        ops.push(ScriptOp {
            offset: op_off,
            def_index,
            strlen,
            string,
            labels,
            total_len: pos - op_off,
        });
    }
    Ok(ops)
}

/// Text-bearing opcodes (FlowerScript table comments): dialogue,
/// selection entries, backlog text.
const TEXT_OPS: &[u8] = &[0x00, 0x1D, 0x3F];

fn op_string<'a>(data: &'a [u8], op: &ScriptOp) -> Option<&'a [u8]> {
    op.string.map(|(off, len)| &data[off..off + len])
}

fn script_text(name: &str, data: &[u8], ops: &[ScriptOp]) -> Vec<TextEntry> {
    let mut out = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        let def = &OPS[op.def_index];
        if !TEXT_OPS.contains(&def.opcode) {
            continue;
        }
        let Some(bytes) = op_string(data, op) else {
            continue;
        };
        let source = TextEncoding::ShiftJis.decode(bytes);
        if source.is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{}:{}", name, i),
            source,
            context: Some(format!("op {} `{}` in {}", i, def.name, name)),
            encoding: TextEncoding::ShiftJis,
        });
    }
    out
}

/// Rebuild a `.s` payload with translations. Phase A computes the new
/// op layout (translated strings may change every op length); phase B
/// re-emits ops, patching StrLen fields and remapping Label fields
/// through the old→new op-start table like the reference assembler's
/// `finish()` (targets that do not land on an op boundary are kept
/// verbatim with a warning — the reference's `define_as` fallback).
fn rebuild_script(
    data: &[u8],
    ops: &[ScriptOp],
    translations: &TranslationMap,
    name: &str,
) -> Result<Vec<u8>> {
    let translations_for: Vec<Option<Vec<u8>>> = ops
        .iter()
        .enumerate()
        .map(|(i, op)| {
            let def = &OPS[op.def_index];
            if !TEXT_OPS.contains(&def.opcode) {
                return Ok(None);
            }
            let id = format!("{}:{}", name, i);
            match translations.get(&id) {
                None => Ok(None),
                Some(tr) => {
                    let def_name = def.name;
                    let encoded = TextEncoding::ShiftJis.encode(tr);
                    let (_, ss) = op.strlen.ok_or_else(|| {
                        VnforgeError::engine("innocentgrey", "text op without StrLen field")
                    })?;
                    let max = match ss {
                        1 => 0xFFusize,
                        _ => 0xFFFF,
                    };
                    if encoded.len() > max {
                        return Err(VnforgeError::engine(
                            "innocentgrey",
                            format!(
                                "translation for `{id}` needs {} bytes; the `{def_name}` \
                                 StrLen field holds at most {max}",
                                encoded.len()
                            ),
                        ));
                    }
                    Ok(Some(encoded))
                }
            }
        })
        .collect::<Result<Vec<_>>>()?;

    // Phase A: new lengths and starts.
    let mut new_starts = Vec::with_capacity(ops.len());
    let mut cursor = 0usize;
    for (op, tr) in ops.iter().zip(translations_for.iter()) {
        new_starts.push(cursor);
        cursor += op.total_len - op.string.map(|(_, l)| l).unwrap_or(0)
            + tr.as_ref().map(|t| t.len()).unwrap_or(0);
    }
    let old_start = |v: u32| -> Option<usize> { ops.iter().position(|op| op.offset == v as usize) };
    // Phase B: emit.
    let mut out: Vec<u8> = Vec::with_capacity(cursor);
    for (i, op) in ops.iter().enumerate() {
        let def = &OPS[op.def_index];
        let base = new_starts[i];
        let fixed_end = op
            .string
            .map(|(so, _)| so)
            .unwrap_or(op.offset + op.total_len);
        out.extend_from_slice(&data[op.offset..fixed_end]);
        if let (Some((sp, ss)), Some(tr)) = (op.strlen, &translations_for[i]) {
            let field_at = base + (sp - op.offset);
            let val = tr.len() as u64;
            match ss {
                1 => out[field_at..field_at + 1].copy_from_slice(&(val as u8).to_le_bytes()),
                _ => out[field_at..field_at + 2].copy_from_slice(&(val as u16).to_le_bytes()),
            }
        }
        for lab in &op.labels {
            let field_at = base + (lab - op.offset);
            let v = u32::from_le_bytes(
                data[*lab..*lab + 4]
                    .try_into()
                    .map_err(|_| bad(*lab as u64, "u32 label", "EOF"))?,
            );
            match old_start(v) {
                Some(j) => {
                    let nv = new_starts[j] as u32;
                    out[field_at..field_at + 4].copy_from_slice(&nv.to_le_bytes());
                }
                None => {
                    tracing::warn!(
                        "innocentgrey: label target {v:#x} in `{name}` does not \
                         land on an op boundary; kept verbatim"
                    );
                }
            }
        }
        let _ = def;
        if let Some((so, sl)) = op.string {
            match &translations_for[i] {
                Some(tr) => out.extend_from_slice(tr),
                None => out.extend_from_slice(&data[so..so + sl]),
            }
        }
    }
    Ok(out)
}

// --------------------------------------------------------------- adapter

enum Input {
    Iga(IgaArc, Vec<u8>),
    Script(Vec<u8>, Vec<ScriptOp>),
}

fn open(input: &Path) -> Result<(Input, String)> {
    let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
    let base = input
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("script")
        .to_string();
    if data.len() >= 4 && data[..4] == *b"IGA0" {
        let arc = parse_iga(&data)?;
        return Ok((Input::Iga(arc, data), base));
    }
    // Loose .s script: validate structurally.
    let ops = parse_script(&data)?;
    Ok((Input::Script(data, ops), base))
}

/// Extract text from one `.s` payload.
fn text_of_script(name: &str, raw: &[u8]) -> Result<Vec<TextEntry>> {
    let ops = parse_script(raw)?;
    Ok(script_text(name, raw, &ops))
}

pub struct InnocentGreyAdapter;

impl EngineAdapter for InnocentGreyAdapter {
    fn id(&self) -> EngineId {
        "innocentgrey"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == b"IGA0" {
            return Some(Detection::certain(
                "innocentgrey",
                vec!["magic `IGA0` at offset 0".into()],
            ));
        }
        if path.extension().and_then(|e| e.to_str()) == Some("s") {
            return Some(Detection::heuristic(
                "innocentgrey",
                0.15,
                vec!["`.s` FlowerScript naming (opcode table validated on parse)".into()],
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
        let (opened, base) = open(input)?;
        match opened {
            Input::Iga(arc, data) => {
                let mut files = 0usize;
                let mut total_bytes = 0u64;
                for e in &arc.entries {
                    let raw = entry_raw(&data, &arc, e)?;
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
            Input::Script(data, ops) => {
                // Re-emit verbatim + a UTF-8 export for translators.
                write_entry(output_dir, &base, &data)?;
                let dump = script_text(&base, &data, &ops)
                    .into_iter()
                    .map(|e| format!("{}\t{}\n", e.id, e.source))
                    .collect::<Vec<_>>()
                    .join("");
                let dump_name = format!("{}.export.txt", base.strip_suffix(".s").unwrap_or(&base));
                write_entry(output_dir, &dump_name, &TextEncoding::Utf8.encode(&dump))?;
                Ok(UnpackReport {
                    output_dir: output_dir.to_path_buf(),
                    files: 2,
                    total_bytes: (data.len() + dump.len()) as u64,
                    entry_names: vec![base, dump_name],
                })
            }
        }
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let (opened, _) = open(input)?;
        match opened {
            Input::Iga(arc, data) => {
                let mut out = Vec::new();
                for e in &arc.entries {
                    if !e.name.ends_with(".s") {
                        continue;
                    }
                    let raw = entry_raw(&data, &arc, e)?;
                    out.extend(text_of_script(&e.name, &raw)?);
                }
                Ok(out)
            }
            Input::Script(data, _) => {
                let name = input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("script.s");
                text_of_script(name, &data)
            }
        }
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
        if data.len() >= 4 && data[..4] == *b"IGA0" {
            let arc = parse_iga(&data)?;
            let mut new_entries: Vec<(IgaEntry, Option<Vec<u8>>)> = Vec::new();
            for e in &arc.entries {
                let raw = entry_raw(&data, &arc, e)?;
                let patched = if e.name.ends_with(".s") {
                    let ops = parse_script(&raw)?;
                    let rebuilt = rebuild_script(&raw, &ops, translations, &e.name)?;
                    if rebuilt == raw {
                        None
                    } else {
                        Some(rebuilt)
                    }
                } else {
                    None
                };
                new_entries.push((e.clone(), patched));
            }
            // Rebuild: header + vlq(desc_size) + descs + vlq(names_size)
            // + names + data (igarchive.iga_create layout, verbatim names).
            let mut names_blob = Vec::new();
            for e in &new_entries {
                for b in e.0.name.as_bytes() {
                    write_vlq(&mut names_blob, *b as u64);
                }
            }
            let mut descs = Vec::new();
            let mut data_region: Vec<u8> = Vec::new();
            let mut fn_beg = 0usize;
            for (e, patched) in &new_entries {
                let stored: Vec<u8> = match patched {
                    Some(raw) => {
                        let mut stored = raw.clone();
                        iga_transform(&mut stored, e.name.ends_with(".s"));
                        stored
                    }
                    None => entry_stored(&data, &arc, e)?.to_vec(),
                };
                write_vlq(&mut descs, fn_beg as u64);
                write_vlq(&mut descs, data_region.len() as u64);
                write_vlq(&mut descs, stored.len() as u64);
                data_region.extend_from_slice(&stored);
                fn_beg += e.name.len();
            }
            let mut out =
                Vec::with_capacity(16 + 8 + descs.len() + 8 + names_blob.len() + data_region.len());
            out.extend_from_slice(&arc.header);
            write_vlq(&mut out, descs.len() as u64);
            out.extend_from_slice(&descs);
            write_vlq(&mut out, names_blob.len() as u64);
            out.extend_from_slice(&names_blob);
            out.extend_from_slice(&data_region);
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
            Ok(())
        } else {
            // Loose .s script.
            let ops = parse_script(&data)?;
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("script.s");
            let out = rebuild_script(&data, &ops, translations, name)?;
            std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
            Ok(())
        }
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
    fn parse_and_unpack_iga() {
        let dir = tempfile::tempdir().unwrap();
        let rep = InnocentGreyAdapter
            .unpack(&fixture("innocentgrey.iga"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let s1 = std::fs::read(dir.path().join("001.s")).unwrap();
        assert!(s1.starts_with(&[0x00, 0x04, 0x00]));
        let ui = std::fs::read(dir.path().join("ui.dat")).unwrap();
        assert_eq!(ui, b"INNOCENT-GREY-UI-BLOB".repeat(3).as_slice());
    }

    #[test]
    fn corrupt_magic_errors_with_offset() {
        let data = std::fs::read(fixture("innocentgrey.iga")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        let err = parse_iga(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { offset: 0, .. }));
    }

    #[test]
    fn extract_text_iga_and_loose_script() {
        let entries = InnocentGreyAdapter
            .extract_text(&fixture("innocentgrey.iga"))
            .unwrap();
        let sources: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"白い花びらが舞い落ちる。"));
        assert!(sources.contains(&"最初から見る"));
        assert!(sources.contains(&"続きから始める"));
        assert!(sources.contains(&"彼女の声が遠くで響いた。"));
        assert!(sources.contains(&"風が丘を渡っていく。"));
        // jmp_script targets are filenames, NOT text
        assert!(!sources.iter().any(|s| s.contains("002.s")));
        // loose script yields the same strings under the file's own name
        let loose = InnocentGreyAdapter
            .extract_text(&fixture("innocentgrey.s"))
            .unwrap();
        assert!(loose
            .iter()
            .any(|e| e.id == "innocentgrey.s:0" && e.source == "白い花びらが舞い落ちる。"));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for fix in ["innocentgrey.iga", "innocentgrey.s"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join(format!("out-{}", fix));
            InnocentGreyAdapter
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
    fn rebuild_iga_translates_and_reloads() {
        let mut map = TranslationMap::new();
        map.insert(
            "001.s:0".into(),
            "白い花びらが、ひらりひらりと舞い落ちる。".into(),
        );
        map.insert("001.s:4".into(), "最初から全てを見る".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.iga");
        InnocentGreyAdapter
            .repack(&fixture("innocentgrey.iga"), &map, &out)
            .unwrap();
        // Reload through unpack + extract.
        let u2 = dir.path().join("u2");
        InnocentGreyAdapter.unpack(&out, &u2).unwrap();
        let entries = InnocentGreyAdapter.extract_text(&out).unwrap();
        let sources: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"白い花びらが、ひらりひらりと舞い落ちる。"));
        assert!(sources.contains(&"最初から全てを見る"));
        // untouched strings survive
        assert!(sources.contains(&"続きから始める"));
        // non-script entry verbatim
        let ui = std::fs::read(u2.join("ui.dat")).unwrap();
        assert_eq!(ui, b"INNOCENT-GREY-UI-BLOB".repeat(3).as_slice());
        // jump targets still land on op boundaries: re-parse and check
        // the jmp label equals the sel_beg op start.
        let s1 = std::fs::read(u2.join("001.s")).unwrap();
        let ops = parse_script(&s1).unwrap();
        let jmp = ops
            .iter()
            .find(|o| OPS[o.def_index].opcode == 0x0D)
            .unwrap();
        let target =
            u32::from_le_bytes(s1[jmp.labels[0]..jmp.labels[0] + 4].try_into().unwrap()) as usize;
        assert!(ops.iter().any(|o| o.offset == target));
    }

    #[test]
    fn rebuild_loose_script_translates() {
        let mut map = TranslationMap::new();
        map.insert(
            "innocentgrey.s:0".into(),
            "白い花びらが舞い落ちて、春を告げる。".into(),
        );
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.s");
        InnocentGreyAdapter
            .repack(&fixture("innocentgrey.s"), &map, &out)
            .unwrap();
        let entries = InnocentGreyAdapter.extract_text(&out).unwrap();
        let sources: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(sources.contains(&"白い花びらが舞い落ちて、春を告げる。"));
    }

    #[test]
    fn registry_detects_iga_and_script() {
        let registry = vnforge_core::RegistryBuilder::new()
            .register(Arc::new(InnocentGreyAdapter))
            .build();
        let det = registry.detect(&fixture("innocentgrey.iga")).unwrap();
        assert_eq!(det.engine, "innocentgrey");
        assert_eq!(det.confidence, 1.0);
        let det2 = registry.detect(&fixture("innocentgrey.s")).unwrap();
        assert_eq!(det2.engine, "innocentgrey");
        assert!(det2.confidence <= 0.5);
    }

    #[test]
    fn ops_table_sanity() {
        assert_eq!(OPS.len(), 69);
        let dlg = OPS.iter().find(|d| d.opcode == 0x00).unwrap();
        assert_eq!(dlg.name, "dlg_str");
        assert_eq!(dlg.opsize(), 4);
        let sel = OPS.iter().find(|d| d.opcode == 0x1D).unwrap();
        assert_eq!(sel.opsize(), 8);
    }

    #[test]
    fn unknown_opcode_is_typed_error() {
        let data = std::fs::read(fixture("innocentgrey.s")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = 0xEE; // not in the published table
        let err = parse_script(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "{err:?}");
    }
}
