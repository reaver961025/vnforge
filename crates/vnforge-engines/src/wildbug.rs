//! WildBug engine adapter — `.WBP` archives (`ARCFORM4`) and `WBUG_SCN
//! v2.0` scenario scripts.
//!
//! Port of crskycode/WildBugTools (MIT): `ArcTool/Arc.cs` for the
//! container and `ScriptTool/Script.cs` + `CommonLib` for the script text
//! layer.
//!
//! WBP layout:
//! ```text
//! 0x00 "ARCFORM4" (8) · 0x08 u32 0x1A204755425720 · 0x0C u32 0
//! 0x10 entryCount i32 · indexPos i32 · indexLength i32 · dataPos i32 ·
//!      unk i32
//! 0x24 dirPosTable[256] i32 (first directory entry per hash byte)
//! 0x424 entryPosTable[256] i32
//! index: directory entries (hash u8 · path length u8 · id u16 ·
//!        z-string path · align 4) terminated by a length-0 record;
//!        then file entries (hash u8 · name length u8 · dirId u16 ·
//!        dataPos i32 · length i32 · filetime i64 · z-string name ·
//!        align 4) terminated the same way
//! data: payloads, each padded to a 4-byte boundary
//! hash: sum of the encoding bytes of the name/path, mod 256
//! ```
//! The writer discipline (Create): entries ordered by hash then name,
//! directories ordered by hash then path, position tables point at the
//! first record of each hash bucket, data 4-aligned.
//!
//! WBUG_SCN v2.0 scripts (port of ScriptTool): header at 0x10 (flags,
//! entry point, command/string/label/source list positions+lengths,
//! command count, features), 36-byte commands (`id i32 · argPos i32 ·
//! argCount u8 · sourceFile u8 · sourceLine u16 · -1 i32`) and an
//! LSB-first packed argument stream (`ReadByte` pulls from u32 words):
//! the low nibble of the argument code selects the value width, and the
//! high nibble `0x20` marks a constant-string reference (the u-value is
//! the pool offset). Text = the referenced constant strings; the
//! reference's own text ids are `(command << 8) | arg index`. Repack:
//! same-size splices into the constant-string region (typed error for
//! longer translations) — everything else stays byte-for-byte.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const SIGNATURE: &[u8; 8] = b"ARCFORM4";
const SCN_SIGNATURE: &[u8; 12] = b"WBUG_SCN v2.";
const SCN_SIGNATURE_FULL: &[u8; 13] = b"WBUG_SCN v2.0";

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
        .ok_or_else(|| bad(off as u64, "i64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

/// Sum of the CP932 bytes of a name/path, mod 256 (the reference hash).
fn compute_hash(text: &str) -> u8 {
    let encoded = TextEncoding::ShiftJis.encode(text);
    let mut hash: u8 = 0;
    for &b in encoded.iter() {
        hash = hash.wrapping_add(b);
    }
    hash
}

/// Directory entry: id → path (stored `\\dir\\` with both slashes).
#[derive(Debug, Clone)]
struct WbpDir {
    id: u16,
    path: String,
}

#[derive(Debug, Clone)]
struct WbpEntry {
    dir_id: u16,
    name: String,
    position: u64,
    length: usize,
    time: u64,
}

#[derive(Debug)]
#[allow(dead_code)] // index/data fields: parsed for validation, unused in unpack
struct WbpArchive {
    index_pos: usize,
    index_length: usize,
    data_pos: usize,
    dirs: Vec<WbpDir>,
    entries: Vec<WbpEntry>,
}

/// Entry path as `dir-path/name` with the reference's slash trimming.
fn entry_rel_path(dirs: &[WbpDir], e: &WbpEntry) -> String {
    let dir = dirs
        .iter()
        .find(|d| d.id == e.dir_id)
        .map(|d| d.path.trim_matches('\\'))
        .unwrap_or("");
    if dir.is_empty() {
        e.name.clone()
    } else {
        format!("{}/{}", dir.replace('\\', "/"), e.name)
    }
}

/// CP932 z-string; returns the byte length consumed INCLUDING the NUL when
/// `allow_missing_nul` is false.
fn read_zstring(data: &[u8], pos: usize) -> Result<(String, usize)> {
    let mut end = pos;
    while end < data.len() && data[end] != 0 {
        end += 1;
    }
    if end >= data.len() {
        return Err(bad(pos as u64, "NUL-terminated string", "unterminated"));
    }
    let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&data[pos..end]);
    Ok((text.into_owned(), end - pos + 1))
}

fn parse_wbp(data: &[u8]) -> Result<WbpArchive> {
    if data.len() < 0x424 {
        return Err(bad(0, "ARCFORM4 header", "short file"));
    }
    if &data[..8] != SIGNATURE {
        return Err(bad(0, "ARCFORM4", "other bytes"));
    }
    let entry_count = le32(data, 0x10)? as usize;
    let index_pos = le32(data, 0x14)? as usize;
    let index_length = le32(data, 0x18)? as usize;
    let data_pos = le32(data, 0x1C)? as usize;
    if index_pos + index_length > data.len() {
        return Err(bad(0x14, "index within file", "out of bounds"));
    }
    let index_end = index_pos + index_length;
    let mut pos = index_pos;
    // directories
    let mut dirs = Vec::new();
    while pos < index_end {
        let hash = *data.get(pos).unwrap_or(&0);
        let name_length = *data.get(pos + 1).unwrap_or(&0);
        pos += 2;
        if name_length == 0 {
            pos += 2; // terminating record's u16
            break;
        }
        let id = le16(data, pos)?;
        pos += 2;
        let (path, zlen) = read_zstring(data, pos)?;
        pos += zlen;
        pos = (pos + 3) & !3; // align 4
        let _ = hash;
        dirs.push(WbpDir { id, path });
    }
    // file entries
    let mut entries = Vec::with_capacity(entry_count);
    while pos < index_end {
        let _hash = *data.get(pos).unwrap_or(&0);
        let name_length = *data.get(pos + 1).unwrap_or(&0);
        pos += 2;
        if name_length == 0 {
            pos += 18; // terminating record's tail (stop scanning)
            break;
        }
        let dir_id = le16(data, pos)?;
        let position = le32(data, pos + 2)? as u64;
        let length = le32(data, pos + 6)? as usize;
        let time = le64(data, pos + 10)?;
        pos += 18;
        let (name, zlen) = read_zstring(data, pos)?;
        pos += zlen;
        pos = (pos + 3) & !3;
        if position + length as u64 > data.len() as u64 {
            return Err(bad(position, "entry within file", "out of bounds"));
        }
        entries.push(WbpEntry {
            dir_id,
            name,
            position,
            length,
            time,
        });
    }
    if entries.is_empty() {
        return Err(bad(0x10, "at least one entry", "empty"));
    }
    let _ = data_pos;
    Ok(WbpArchive {
        index_pos,
        index_length,
        data_pos,
        dirs,
        entries,
    })
}

// ---------------------------------------------------------------------------
// WBUG_SCN script layer
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ScnArg {
    code: u8,
    /// The value (constant-string offset when the code's high nibble is
    /// 0x20).
    value: u64,
}

#[derive(Debug)]
struct ScnCommand {
    arg_pos: u32,
    arg_count: u8,
}

#[derive(Debug)]
struct ScnScript {
    /// ConstantStringPosition (to convert relative offsets to absolute).
    string_pos: usize,
    /// (offset relative to the string region, text)
    strings: Vec<(usize, String)>,
    /// Referenced (command, arg, string offset) triples.
    refs: Vec<(usize, usize, u64)>,
}

/// LSB-first packed byte reader over the argument stream.
struct PackedBytes<'a> {
    data: &'a [u8],
    pos: usize,
    word: u32,
    remaining: u8,
}

impl<'a> PackedBytes<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            word: 0,
            remaining: 0,
        }
    }

    fn byte(&mut self) -> Result<u8> {
        if self.remaining == 0 {
            self.word = le32(self.data, self.pos)?;
            self.pos += 4;
            self.remaining = 4;
        }
        let b = (self.word & 0xFF) as u8;
        self.word >>= 8;
        self.remaining -= 1;
        Ok(b)
    }

    fn position(&self) -> usize {
        self.pos - self.remaining as usize
    }
}

fn read_scn_argument(r: &mut PackedBytes) -> Result<ScnArg> {
    let code = r.byte()?;
    let value = match code & 0x0F {
        0 => 0,
        1 => 1,
        2 => u64::from(u32::MAX), // -1
        4 => u64::from(r.byte()?),
        5 => {
            let v0 = u64::from(r.byte()?);
            let v1 = u64::from(r.byte()?);
            v1 << 8 | v0
        }
        6 => {
            let v0 = u64::from(r.byte()?);
            let v1 = u64::from(r.byte()?);
            let v2 = u64::from(r.byte()?);
            v2 << 16 | v1 << 8 | v0
        }
        7 => {
            let v = le32(r.data, r.position())?;
            r.pos += 4;
            r.remaining = 0;
            u64::from(v)
        }
        8 => u64::from(r.byte()? as u32 | 0xFFFFFF00),
        9 => {
            let v0 = u64::from(r.byte()?);
            let v1 = u64::from(r.byte()?);
            (v1 << 8 | v0) | 0xFFFF0000
        }
        10 => {
            let v0 = u64::from(r.byte()?);
            let v1 = u64::from(r.byte()?);
            let v2 = u64::from(r.byte()?);
            (v2 << 16 | v1 << 8 | v0) | 0xFF000000
        }
        other => {
            return Err(bad(
                r.position() as u64,
                "argument code nibble",
                &format!("{other:#x}"),
            ));
        }
    };
    Ok(ScnArg { code, value })
}

fn parse_scn(data: &[u8]) -> Result<ScnScript> {
    if data.len() < 0x10 + 48 || &data[..12] != SCN_SIGNATURE {
        return Err(bad(0, "WBUG_SCN v2.0 signature", "other bytes"));
    }
    let flags = le32(data, 0x10)? as u32;
    let command_list_pos = le32(data, 0x18)? as usize;
    let string_pos = le32(data, 0x20)? as usize;
    let string_length = le32(data, 0x24)? as usize;
    let command_count = le32(data, 0x38)? as usize;
    // commands
    let mut commands: Vec<ScnCommand> = Vec::with_capacity(command_count);
    let mut pos = command_list_pos;
    for _ in 0..command_count {
        let _id = le32(data, pos)?;
        let arg_pos = le32(data, pos + 4)?;
        let arg_count = *data
            .get(pos + 8)
            .ok_or_else(|| bad(pos as u64, "command", "EOF"))?;
        pos += 16; // id i32 + argPos i32 + argCount u8 + sourceFile u8 + sourceLine u16 + reserved i32
        commands.push(ScnCommand { arg_pos, arg_count });
    }
    // constant strings — offsets recorded RELATIVE to
    // ConstantStringPosition (the reference's `item.Position`), because
    // the argument values reference the pool relatively.
    let mut strings: Vec<(usize, String)> = Vec::new();
    let mut spos = string_pos;
    let string_end = string_pos + string_length;
    while spos < string_end {
        let (text, zlen) = read_zstring(data, spos)?;
        strings.push((spos - string_pos, text));
        spos += zlen;
        spos = (spos + 3) & !3;
    }
    // arguments → string references
    let mut refs = Vec::new();
    for (i, cmd) in commands.iter().enumerate() {
        let base = command_list_pos + cmd.arg_pos as usize;
        let mut r = PackedBytes::new(data, base);
        for j in 0..cmd.arg_count {
            let arg = read_scn_argument(&mut r)?;
            if arg.code & 0xF0 == 0x20 {
                refs.push((i, j as usize, arg.value));
            }
        }
    }
    let _ = flags;
    Ok(ScnScript {
        string_pos,
        strings,
        refs,
    })
}

fn scn_text(name: &str, script: &ScnScript, out: &mut Vec<TextEntry>) {
    for (k, (command, arg, value)) in script.refs.iter().enumerate() {
        let Some((_, text)) = script.strings.iter().find(|(off, _)| *off as u64 == *value) else {
            continue;
        };
        let text = text.clone();
        if text.trim().is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{}:{:X}:{:X}", name, command, arg),
            source: text.clone(),
            context: Some(format!(
                "constant string {k} in {name} (command {command}, arg {arg})"
            )),
            encoding: TextEncoding::ShiftJis,
        });
    }
}

/// Same-size splice patch of a script's constant strings.
fn patch_scn(
    data: &mut [u8],
    script: &ScnScript,
    name: &str,
    translations: &TranslationMap,
) -> Result<()> {
    let mut changed = false;
    for (command, arg, value) in script.refs.iter() {
        let id = format!("{}:{:X}:{:X}", name, command, arg);
        let Some(t) = translations.get(&id) else {
            continue;
        };
        let Some(&(offset, _)) = script.strings.iter().find(|(off, _)| *off as u64 == *value)
        else {
            continue;
        };
        // span: from the ABSOLUTE offset (string_pos + relative) to the NUL
        let offset = script.string_pos + offset;
        let mut end = offset;
        while end < data.len() && data[end] != 0 {
            end += 1;
        }
        let encoded = TextEncoding::ShiftJis.encode(t);
        let span = end - offset;
        if encoded.len() > span {
            return Err(VnforgeError::engine(
                "wildbug",
                format!(
                    "translation for {name} string at {offset} is {} bytes, the original is \
                     {span} — same-size splices only (documented limitation)",
                    encoded.len()
                ),
            ));
        }
        data[offset..offset + encoded.len()].copy_from_slice(&encoded);
        for b in &mut data[offset + encoded.len()..end] {
            *b = 0x20;
        }
        changed = true;
    }
    let _ = changed;
    Ok(())
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

pub struct WildbugAdapter;

impl EngineAdapter for WildbugAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "wildbug"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial(
                "same-size splices into the constant-string region \
(typed error for longer translations)",
            ),
            extract_text: Support::Full,
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 8);
        if head.as_slice() == SIGNATURE {
            return Some(Detection::certain(
                "wildbug",
                vec!["magic `ARCFORM4` at offset 0".into()],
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
        let arc = parse_wbp(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &arc.entries {
            let bytes = data
                .get(e.position as usize..e.position as usize + e.length)
                .ok_or_else(|| bad(e.position, "entry slice", "out of bounds"))?;
            let rel = entry_rel_path(&arc.dirs, e);
            write_entry(output_dir, &rel, bytes)?;
            files += 1;
            total_bytes += e.length as u64;
            names.push(rel);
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
        let arc = parse_wbp(&data)?;
        let mut out = Vec::new();
        for e in &arc.entries {
            let bytes = data
                .get(e.position as usize..e.position as usize + e.length)
                .ok_or_else(|| bad(e.position, "entry slice", "out of bounds"))?;
            if bytes.len() >= SCN_SIGNATURE_FULL.len()
                && &bytes[..SCN_SIGNATURE_FULL.len()] == SCN_SIGNATURE_FULL
            {
                let rel = entry_rel_path(&arc.dirs, e);
                if let Ok(script) = parse_scn(bytes) {
                    scn_text(&rel, &script, &mut out);
                }
            }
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
        let arc = parse_wbp(&data)?;
        // Patch WBUG_SCN entries in place (same-size splices); everything
        // else stays verbatim, and the entry table is rebuilt with the
        // reference Create discipline (hash-then-name ordering).
        let mut payloads: Vec<(String, Vec<u8>, String)> = Vec::new(); // (dir, payload, name)
        let mut any_patched = false;
        for e in &arc.entries {
            let rel = entry_rel_path(&arc.dirs, e);
            let mut bytes = data
                .get(e.position as usize..e.position as usize + e.length)
                .ok_or_else(|| bad(e.position, "entry slice", "out of bounds"))?
                .to_vec();
            if bytes.len() >= SCN_SIGNATURE_FULL.len()
                && &bytes[..SCN_SIGNATURE_FULL.len()] == SCN_SIGNATURE_FULL
            {
                if let Ok(script) = parse_scn(&bytes) {
                    patch_scn(&mut bytes, &script, &rel, translations)?;
                    any_patched = true;
                }
            }
            let dir = arc
                .dirs
                .iter()
                .find(|d| d.id == e.dir_id)
                .map(|d| d.path.clone())
                .unwrap_or_default();
            payloads.push((dir, bytes, e.name.clone()));
        }
        if !any_patched {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        // Rebuild per the Create discipline.
        #[derive(Debug)]
        struct Item {
            dir: String,
            name: String,
            payload: Vec<u8>,
            hash: u8,
        }
        let mut items: Vec<Item> = payloads
            .into_iter()
            .map(|(dir, payload, name)| Item {
                hash: compute_hash(&name),
                dir,
                name,
                payload,
            })
            .collect();
        items.sort_by(|a, b| a.hash.cmp(&b.hash).then(a.name.cmp(&b.name)));
        // unique directories, ordered by hash then path (reference order)
        let mut dir_paths: Vec<String> = Vec::new();
        for it in &items {
            if !dir_paths.contains(&it.dir) {
                dir_paths.push(it.dir.clone());
            }
        }
        dir_paths.sort_by(|a, b| compute_hash(a).cmp(&compute_hash(b)).then(a.cmp(b)));
        let dir_ids: Vec<(String, u16)> = dir_paths
            .iter()
            .enumerate()
            .map(|(i, p)| (p.clone(), i as u16))
            .collect();
        // header + tables
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(SIGNATURE);
        out.extend_from_slice(&0x01A2_0475_5425_7420u64.to_le_bytes());
        out.extend_from_slice(&[0u8; 20]); // 0x0C..0x20 placeholder
        out.extend(std::iter::repeat(0u32.to_le_bytes()).take(256).flatten()); // dir table
        out.extend(std::iter::repeat(0u32.to_le_bytes()).take(256).flatten()); // entry table
        let dir_table_pos = 0x24;
        let entry_table_pos = 0x24 + 0x400;
        let mut dir_pos_table = vec![0u32; 256];
        // directory records
        let index_pos = out.len();
        for (path, id) in &dir_ids {
            let hash = compute_hash(path) as usize;
            if dir_pos_table[hash] == 0 {
                dir_pos_table[hash] = out.len() as u32;
            }
            let path_bytes = TextEncoding::ShiftJis.encode(path);
            out.push(compute_hash(path));
            out.push(path_bytes.len() as u8);
            out.extend_from_slice(&id.to_le_bytes());
            out.extend_from_slice(&path_bytes);
            out.push(0);
            while out.len() & 3 != 0 {
                out.push(0);
            }
        }
        out.extend_from_slice(&[0u8; 2]); // directory terminator (len 0 + u16)
        while out.len() & 3 != 0 {
            out.push(0);
        }
        // file records
        let mut entry_pos_table = vec![0u32; 256];
        let mut record_positions: Vec<usize> = Vec::with_capacity(items.len());
        let mut data_positions: Vec<u64> = Vec::with_capacity(items.len());
        for it in &items {
            let hash = it.hash as usize;
            if entry_pos_table[hash] == 0 {
                entry_pos_table[hash] = out.len() as u32;
            }
            record_positions.push(out.len());
            let name_bytes = TextEncoding::ShiftJis.encode(&it.name);
            out.push(it.hash);
            out.push(name_bytes.len() as u8);
            let dir_id = dir_ids
                .iter()
                .find(|(p, _)| *p == it.dir)
                .map(|(_, id)| *id)
                .unwrap_or(0);
            out.extend_from_slice(&dir_id.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // position placeholder
            out.extend_from_slice(&0u32.to_le_bytes()); // length placeholder
            out.extend_from_slice(&0i64.to_le_bytes()); // time placeholder
            out.extend_from_slice(&name_bytes);
            out.push(0);
            while out.len() & 3 != 0 {
                out.push(0);
            }
        }
        out.extend_from_slice(&[0u8; 18]); // entry terminator
        while out.len() & 3 != 0 {
            out.push(0);
        }
        let index_length = out.len() - index_pos;
        // data region
        let data_region_start = out.len();
        for it in &items {
            data_positions.push(out.len() as u64);
            out.extend_from_slice(&it.payload);
            while out.len() & 3 != 0 {
                out.push(0);
            }
        }
        // patch entry records: position/length/time
        for (i, it) in items.iter().enumerate() {
            let rec = record_positions[i];
            let time = arc
                .entries
                .iter()
                .find(|e| e.name == it.name)
                .map(|e| e.time)
                .unwrap_or(0);
            out[rec + 4..rec + 8].copy_from_slice(&(data_positions[i] as u32).to_le_bytes());
            out[rec + 8..rec + 12].copy_from_slice(&(it.payload.len() as u32).to_le_bytes());
            out[rec + 12..rec + 20].copy_from_slice(&time.to_le_bytes());
        }
        // position tables
        for (i, v) in dir_pos_table.iter().enumerate() {
            let at = dir_table_pos + 4 * i;
            out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in entry_pos_table.iter().enumerate() {
            let at = entry_table_pos + 4 * i;
            out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        // header fields
        out[0x10..0x14].copy_from_slice(&(items.len() as u32).to_le_bytes());
        out[0x14..0x18].copy_from_slice(&(index_pos as u32).to_le_bytes());
        out[0x18..0x1C].copy_from_slice(&(index_length as u32).to_le_bytes());
        out[0x1C..0x20].copy_from_slice(&(data_region_start as u32).to_le_bytes());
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
    fn unpack_entries() {
        let dir = tempfile::tempdir().unwrap();
        let rep = WildbugAdapter
            .unpack(&fixture("wildbug.wbp"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let png = std::fs::read(dir.path().join("bg.png")).unwrap();
        assert_eq!(png, b"\x89PNG-wbp".to_vec());
        let scn = std::fs::read(dir.path().join("data/scenario.scn")).unwrap();
        assert!(scn.starts_with(SCN_SIGNATURE_FULL));
        let wav = std::fs::read(dir.path().join("data/voice.wav")).unwrap();
        assert_eq!(wav.len(), 12);
    }

    #[test]
    fn text_extraction_finds_constant_strings() {
        let entries = WildbugAdapter
            .extract_text(&fixture("wildbug.wbp"))
            .unwrap();
        assert!(
            entries.iter().any(|e| e.source.contains("ワイルドバグ")),
            "got {:?}",
            entries.iter().map(|e| e.source.clone()).collect::<Vec<_>>()
        );
        assert!(entries.iter().any(|e| e.source.contains("二行目")));
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.wbp");
        WildbugAdapter
            .repack(&fixture("wildbug.wbp"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("wildbug.wbp")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_repack_reparses_with_new_text() {
        let entries = WildbugAdapter
            .extract_text(&fixture("wildbug.wbp"))
            .unwrap();
        let mut map = TranslationMap::new();
        for e in &entries {
            let enc = TextEncoding::ShiftJis.encode(&e.source);
            map.insert(e.id.clone(), "め".repeat(enc.len() / 2));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.wbp");
        WildbugAdapter
            .repack(&fixture("wildbug.wbp"), &map, &out)
            .unwrap();
        let entries2 = WildbugAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        assert!(entries2.iter().all(|e| e.source.chars().all(|c| c == 'め')));
        // the archive still unpacks
        let rep = WildbugAdapter
            .unpack(&out, dir.path().join("u").as_path())
            .unwrap();
        assert_eq!(rep.files, 3);
    }

    #[test]
    fn corrupt_signature_errors_typed() {
        let data = std::fs::read(fixture("wildbug.wbp")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_wbp(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn hash_matches_reference_discipline() {
        // sum of cp932 bytes mod 256
        assert_eq!(compute_hash("bg.png"), 60); // 572 mod 256
        let _h = compute_hash("\\data\\");
    }
}
