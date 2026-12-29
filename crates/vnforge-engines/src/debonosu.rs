//! Debonosu Works `.pak` adapter with a Lua 5.1 script text layer.
//!
//! Port of Karaik/DebonosuWorks_Tools `depress.py` (container),
//! `compress.py` (writer) and `script/extract.py`/`import.py` (Lua 5.1
//! string constants).
//!
//! ```text
//! container: [0..16) "PAK\0" + header_offset u32 + version u32 + 0
//!            [header_offset..+24) ext header: idx_rel u32, unk1, root_count,
//!            raw_idx_size, comp_idx_size, unk2
//!            index at header_offset + idx_rel: raw-DEFLATE, recursive
//!            entries {offset i64, usize i64, csize i64, flags u32 (bit 0x10
//!            = directory, usize = child count), time[24], cp932 name\0};
//!            file data (each entry raw-DEFLATE, csize != usize) after the
//!            compressed index.
//! scripts  : `.scb` entries are Lua 5.1 chunks; type-4 constants carry the
//!            cp932 text. Repack re-emits the proto tree with translated
//!            constants (verbatim elsewhere) and re-deflates.
//! ```
//! Text ids are `{archive path}#{constant counter}` — the counter is the
//! sequential constant index over the whole chunk, matching the reference's
//! export order. Repack: unmodified entries keep their original stored
//! bytes; translated `.scb` entries are rebuilt and re-compressed.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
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
fn le64(b: &[u8], off: usize) -> Result<u64> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| bad(off as u64, "u64", "EOF"))?;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn inflate_raw(data: &[u8], expected: Option<usize>, offset: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(data)
        .read_to_end(&mut out)
        .map_err(|e| bad(offset, "raw DEFLATE stream", &e.to_string()))?;
    if let Some(n) = expected {
        if out.len() != n {
            return Err(bad(
                offset,
                &format!("decompressed size {n}"),
                &out.len().to_string(),
            ));
        }
    }
    Ok(out)
}

fn deflate_raw(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    let _ = z.write_all(data);
    z.finish().unwrap_or_default()
}

// ------------------------------------------------------------------ container

#[derive(Debug, Clone)]
struct PakNode {
    name: String,
    path: String,
    /// Directory child count (None = file).
    children: Option<usize>,
    uncompressed: u64,
    flags: u32,
    time: Vec<u8>,
}

#[derive(Debug)]
struct PakArc {
    /// Flat depth-first nodes; roots first-level.
    nodes: Vec<PakNode>,
    root_count: u32,
    header_offset: u32,
    idx_rel: u32,
    unk1: u32,
    unk2: u32,
    version_words: (u32, u32),
}

fn parse_index_tree(
    index: &[u8],
    pos: &mut usize,
    count: usize,
    prefix: &str,
    nodes: &mut Vec<PakNode>,
) -> Result<()> {
    for _ in 0..count {
        let at = *pos;
        let offset = le64(index, at)? as u64;
        let usize_ = le64(index, at + 8)?;
        let csize = le64(index, at + 16)?;
        let flags = le32(index, at + 24)?;
        let time = index
            .get(at + 28..at + 52)
            .ok_or_else(|| bad(at as u64, "time field", "EOF"))?
            .to_vec();
        let nul = index[at + 52..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad((at + 52) as u64, "NUL-terminated name", "EOF"))?;
        let name = TextEncoding::ShiftJis.decode(&index[at + 52..at + 52 + nul]);
        if name.is_empty() {
            return Err(bad((at + 52) as u64, "non-empty entry name", "empty"));
        }
        *pos = at + 52 + nul + 1;
        let path = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if flags & 0x10 != 0 {
            let child_count = usize_ as usize;
            if child_count > 100_000 {
                return Err(bad(at as u64, "sane child count", &child_count.to_string()));
            }
            nodes.push(PakNode {
                name,
                path: path.clone(),
                children: Some(child_count),
                uncompressed: 0,
                flags,
                time,
            });
            parse_index_tree(index, pos, child_count, &path, nodes)?;
        } else {
            nodes.push(PakNode {
                name,
                path,
                children: None,
                uncompressed: usize_,
                flags,
                time,
            });
        }
        let _ = offset;
        let _ = csize;
    }
    Ok(())
}

fn parse_pak(data: &[u8]) -> Result<(PakArc, Vec<(u64, u64)>)> {
    if data.len() < 16 {
        return Err(bad(0, "PAK header", "short file"));
    }
    if &data[..4] != b"PAK\x00" {
        return Err(bad(0, "PAK\\0", "other bytes"));
    }
    let raw_header = le32(data, 4)?;
    let header_offset = raw_header & 0xFFFF;
    let mut ext_at = header_offset as usize;
    if ext_at + 24 > data.len() {
        if raw_header as usize + 24 <= data.len() {
            ext_at = raw_header as usize;
        } else {
            return Err(bad(4, "ext header within file", "out of bounds"));
        }
    }
    let idx_rel = le32(data, ext_at)?;
    let unk1 = le32(data, ext_at + 4)?;
    let root_count = le32(data, ext_at + 8)?;
    let idx_u = le32(data, ext_at + 12)? as usize;
    let idx_c = le32(data, ext_at + 16)? as usize;
    let unk2 = le32(data, ext_at + 20)?;
    let idx_off = ext_at as u64 + idx_rel as u64;
    let data_off = idx_off + idx_c as u64;
    if idx_u == 0 || idx_c == 0 || data_off > data.len() as u64 {
        return Err(bad(ext_at as u64, "index within file", "out of bounds"));
    }
    let index = inflate_raw(
        data.get(idx_off as usize..data_off as usize).unwrap_or(&[]),
        Some(idx_u),
        idx_off,
    )?;
    let mut nodes = Vec::new();
    let mut pos = 0usize;
    parse_index_tree(&index, &mut pos, root_count as usize, "", &mut nodes)?;
    // Second pass: fill file offsets (re-walk to keep the tree order).
    let mut regions = Vec::new();
    let mut ipos = 0usize;
    collect_regions(
        &index,
        &mut ipos,
        root_count as usize,
        data_off,
        &mut regions,
    )?;
    Ok((
        PakArc {
            nodes,
            root_count,
            header_offset: ext_at as u32,
            idx_rel,
            unk1,
            unk2,
            version_words: (le32(data, 8)?, le32(data, 12)?),
        },
        regions,
    ))
}

/// Walk the index again collecting (abs_offset, csize) per file node in
/// tree order (same order as parse_index_tree pushes file nodes).
fn collect_regions(
    index: &[u8],
    pos: &mut usize,
    count: usize,
    data_off: u64,
    out: &mut Vec<(u64, u64)>,
) -> Result<()> {
    for _ in 0..count {
        let at = *pos;
        let offset = le64(index, at)?;
        let usize_ = le64(index, at + 8)?;
        let csize = le64(index, at + 16)?;
        let flags = le32(index, at + 24)?;
        let nul = index[at + 52..]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| bad((at + 52) as u64, "NUL-terminated name", "EOF"))?;
        *pos = at + 52 + nul + 1;
        if flags & 0x10 != 0 {
            collect_regions(index, pos, usize_ as usize, data_off, out)?;
        } else {
            let stored_len = if csize != usize_ { csize } else { usize_ };
            out.push((data_off + offset, stored_len));
        }
    }
    Ok(())
}

/// Decompressed payload of a file node.
fn file_bytes(data: &[u8], node: &PakNode, region: (u64, u64)) -> Result<Vec<u8>> {
    let (off, stored_len) = region;
    let stored = data
        .get(off as usize..(off + stored_len) as usize)
        .ok_or_else(|| bad(off, "entry slice", "out of bounds"))?;
    if stored_len != node.uncompressed {
        inflate_raw(stored, Some(node.uncompressed as usize), off)
    } else {
        Ok(stored.to_vec())
    }
}

// ------------------------------------------------------------------ Lua 5.1

#[derive(Debug)]
struct LuaChunk<'a> {
    int_size: usize,
    size_t_size: usize,
    #[allow(dead_code)]
    instr_size: usize,
    number_size: usize,
    data: &'a [u8],
}

#[derive(Debug, Clone)]
struct LuaStrConst {
    bytes: Vec<u8>,
}

fn parse_lua_header(data: &[u8]) -> Result<LuaChunk<'_>> {
    if data.len() < 12 {
        return Err(bad(0, "Lua 5.1 chunk header", "short file"));
    }
    if &data[..4] != b"\x1bLua" {
        return Err(bad(0, "\\x1bLua signature", "other bytes"));
    }
    if data[4] != 0x51 {
        return Err(bad(4, "Lua version 0x51", &format!("{:#x}", data[4])));
    }
    let endian_le = data[6] == 1;
    let int_size = data[7] as usize;
    let size_t_size = data[8] as usize;
    let instr_size = data[9] as usize;
    let number_size = data[10] as usize;
    if !matches!(int_size, 4 | 8) || !matches!(size_t_size, 4 | 8) || instr_size != 4 {
        return Err(bad(7, "int/size_t/instruction sizes 4 or 8", "unsupported"));
    }
    if !endian_le {
        return Err(bad(6, "little-endian chunk", "big-endian"));
    }
    let _ = number_size;
    Ok(LuaChunk {
        int_size,
        size_t_size,
        instr_size,
        number_size,
        data,
    })
}

fn lua_read_int(chunk: &LuaChunk, pos: &mut usize) -> Result<i64> {
    let s = chunk
        .data
        .get(*pos..*pos + chunk.int_size)
        .ok_or_else(|| bad(*pos as u64, "int", "EOF"))?;
    *pos += chunk.int_size;
    Ok(if chunk.int_size == 4 {
        i32::from_le_bytes(s.try_into().unwrap()) as i64
    } else {
        i64::from_le_bytes(s.try_into().unwrap())
    })
}

fn lua_read_lstring(chunk: &LuaChunk, pos: &mut usize) -> Result<Option<Vec<u8>>> {
    let s = chunk
        .data
        .get(*pos..*pos + chunk.size_t_size)
        .ok_or_else(|| bad(*pos as u64, "size_t", "EOF"))?;
    let n = if chunk.size_t_size == 4 {
        u32::from_le_bytes(s.try_into().unwrap()) as u64
    } else {
        u64::from_le_bytes(s.try_into().unwrap())
    };
    *pos += chunk.size_t_size;
    if n == 0 {
        return Ok(None);
    }
    let bytes = chunk
        .data
        .get(*pos..*pos + n as usize)
        .ok_or_else(|| bad(*pos as u64, "string bytes", "EOF"))?;
    *pos += n as usize;
    Ok(Some(bytes[..n as usize - 1].to_vec()))
}

/// Walk the proto tree; `strings` collects type-4 constants in order.
fn lua_walk_protos(
    chunk: &LuaChunk,
    pos: &mut usize,
    strings: &mut Vec<LuaStrConst>,
) -> Result<()> {
    lua_read_lstring(chunk, pos)?; // source name
    let _linedefined = lua_read_int(chunk, pos)?;
    let _lastline = lua_read_int(chunk, pos)?;
    *pos = pos
        .checked_add(4)
        .ok_or_else(|| bad(*pos as u64, "proto info bytes", "overflow"))?; // nups/numparams/is_vararg/maxstack
    let sizecode = lua_read_int(chunk, pos)?;
    *pos = pos
        .checked_add((sizecode.max(0) as usize) * 4)
        .ok_or_else(|| bad(*pos as u64, "instructions", "overflow"))?;
    let sizek = lua_read_int(chunk, pos)?;
    for _ in 0..sizek.max(0) {
        let &t = chunk
            .data
            .get(*pos)
            .ok_or_else(|| bad(*pos as u64, "constant type", "EOF"))?;
        *pos += 1;
        match t {
            0 => {}
            1 => *pos += 1,
            3 => {
                *pos = pos
                    .checked_add(chunk.number_size)
                    .ok_or_else(|| bad(*pos as u64, "number constant", "overflow"))?;
            }
            4 => {
                if let Some(bytes) = lua_read_lstring(chunk, pos)? {
                    strings.push(LuaStrConst { bytes });
                }
            }
            other => {
                return Err(bad(
                    *pos as u64,
                    "constant type 0/1/3/4",
                    &other.to_string(),
                ))
            }
        }
    }
    let sizep = lua_read_int(chunk, pos)?;
    for _ in 0..sizep.max(0) {
        lua_walk_protos(chunk, pos, strings)?;
    }
    let sizelineinfo = lua_read_int(chunk, pos)?;
    *pos = pos
        .checked_add((sizelineinfo.max(0) as usize) * chunk.int_size)
        .ok_or_else(|| bad(*pos as u64, "line info", "overflow"))?;
    let sizelocvars = lua_read_int(chunk, pos)?;
    for _ in 0..sizelocvars.max(0) {
        lua_read_lstring(chunk, pos)?; // var name
        *pos = pos
            .checked_add(chunk.int_size * 2)
            .ok_or_else(|| bad(*pos as u64, "locvar fields", "overflow"))?;
    }
    let sizeupvalues = lua_read_int(chunk, pos)?;
    for _ in 0..sizeupvalues.max(0) {
        lua_read_lstring(chunk, pos)?;
    }
    Ok(())
}

/// Re-emit the chunk with translated string constants (id-matched by the
/// sequential counter, mirroring import.py's process_proto).
fn lua_rebuild(
    chunk: &LuaChunk,
    translations: &TranslationMap,
    prefix: &str,
    counter: &mut usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(chunk.data.len());
    out.extend_from_slice(&chunk.data[..12]);
    lua_rebuild_protos(chunk, &mut 12usize, &mut out, translations, prefix, counter)?;
    Ok(out)
}

fn lua_write_lstring(out: &mut Vec<u8>, bytes: Option<&[u8]>, size_t_size: usize) {
    match bytes {
        None => out.extend(std::iter::repeat(0u8).take(size_t_size)),
        Some(b) => {
            let n = b.len() as u64 + 1;
            if size_t_size == 4 {
                out.extend_from_slice(&(n as u32).to_le_bytes());
            } else {
                out.extend_from_slice(&n.to_le_bytes());
            }
            out.extend_from_slice(b);
            out.push(0);
        }
    }
}

// 1:1 port of import.py's process_proto — the parameter set mirrors the
// reference's recursion state.
#[allow(clippy::too_many_arguments)]
fn lua_rebuild_protos(
    chunk: &LuaChunk,
    pos: &mut usize,
    out: &mut Vec<u8>,
    translations: &TranslationMap,
    prefix: &str,
    counter: &mut usize,
) -> Result<()> {
    let src = lua_read_lstring(chunk, pos)?;
    lua_write_lstring(out, src.as_deref(), chunk.size_t_size);
    let a = lua_read_int(chunk, pos)?;
    let b = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(a as i32).to_le_bytes());
    out.extend_from_slice(&(b as i32).to_le_bytes());
    out.extend_from_slice(
        chunk
            .data
            .get(*pos..*pos + 4)
            .ok_or_else(|| bad(*pos as u64, "proto info bytes", "EOF"))?,
    );
    *pos += 4;
    let sizecode = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(sizecode as i32).to_le_bytes());
    out.extend_from_slice(
        chunk
            .data
            .get(*pos..*pos + sizecode.max(0) as usize * 4)
            .ok_or_else(|| bad(*pos as u64, "instructions", "EOF"))?,
    );
    *pos += sizecode.max(0) as usize * 4;
    let sizek = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(sizek as i32).to_le_bytes());
    for _ in 0..sizek.max(0) {
        let &t = chunk
            .data
            .get(*pos)
            .ok_or_else(|| bad(*pos as u64, "constant type", "EOF"))?;
        *pos += 1;
        match t {
            0 => out.push(0),
            1 => {
                out.push(1);
                let &v = chunk
                    .data
                    .get(*pos)
                    .ok_or_else(|| bad(*pos as u64, "bool constant", "EOF"))?;
                *pos += 1;
                out.push(v);
            }
            3 => {
                out.push(3);
                out.extend_from_slice(
                    chunk
                        .data
                        .get(*pos..*pos + chunk.number_size)
                        .ok_or_else(|| bad(*pos as u64, "number constant", "EOF"))?,
                );
                *pos += chunk.number_size;
            }
            4 => {
                out.push(4);
                let bytes = lua_read_lstring(chunk, pos)?.unwrap_or_default();
                let id = format!("{prefix}#{}", *counter);
                *counter += 1;
                if let Some(new_text) = translations.get(&id) {
                    let (cow, _enc, had_errors) = encoding_rs::SHIFT_JIS.encode(new_text);
                    if had_errors {
                        return Err(VnforgeError::engine(
                            "debonosu",
                            format!("translation is not representable in cp932: {new_text:?}"),
                        ));
                    }
                    lua_write_lstring(out, Some(&cow), chunk.size_t_size);
                } else {
                    lua_write_lstring(out, Some(&bytes), chunk.size_t_size);
                }
            }
            other => {
                return Err(bad(
                    *pos as u64,
                    "constant type 0/1/3/4",
                    &other.to_string(),
                ))
            }
        }
    }
    let sizep = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(sizep as i32).to_le_bytes());
    for _ in 0..sizep.max(0) {
        lua_rebuild_protos(chunk, pos, out, translations, prefix, counter)?;
    }
    let sizelineinfo = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(sizelineinfo as i32).to_le_bytes());
    out.extend_from_slice(
        chunk
            .data
            .get(*pos..*pos + sizelineinfo.max(0) as usize * chunk.int_size)
            .ok_or_else(|| bad(*pos as u64, "line info", "EOF"))?,
    );
    *pos += sizelineinfo.max(0) as usize * chunk.int_size;
    let sizelocvars = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(sizelocvars as i32).to_le_bytes());
    for _ in 0..sizelocvars.max(0) {
        let name = lua_read_lstring(chunk, pos)?;
        lua_write_lstring(out, name.as_deref(), chunk.size_t_size);
        out.extend_from_slice(
            chunk
                .data
                .get(*pos..*pos + chunk.int_size * 2)
                .ok_or_else(|| bad(*pos as u64, "locvar fields", "EOF"))?,
        );
        *pos += chunk.int_size * 2;
    }
    let sizeupvalues = lua_read_int(chunk, pos)?;
    out.extend_from_slice(&(sizeupvalues as i32).to_le_bytes());
    for _ in 0..sizeupvalues.max(0) {
        let name = lua_read_lstring(chunk, pos)?;
        lua_write_lstring(out, name.as_deref(), chunk.size_t_size);
    }
    Ok(())
}

fn is_scb(path: &str) -> bool {
    path.to_lowercase().ends_with(".scb")
}

pub struct DebonosuAdapter;

impl EngineAdapter for DebonosuAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "debonosu"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 40);
        if head.starts_with(b"PAK\x00") && head.len() >= 40 {
            let header_offset = u32::from_le_bytes(head[4..8].try_into().unwrap()) & 0xFFFF;
            let ext = head.get(header_offset as usize..).unwrap_or(&[]);
            if ext.len() >= 24 {
                let idx_rel = u32::from_le_bytes(ext[0..4].try_into().unwrap());
                let root_count = u32::from_le_bytes(ext[8..12].try_into().unwrap());
                let idx_u = u32::from_le_bytes(ext[12..16].try_into().unwrap());
                let idx_c = u32::from_le_bytes(ext[16..20].try_into().unwrap());
                if idx_rel >= 24 && idx_u > 0 && idx_c > 0 && root_count > 0 && root_count < 100_000
                {
                    return Some(Detection::certain(
                        "debonosu",
                        vec![format!(
                            "magic `PAK\\0` + Debonosu ext header (index {idx_c} compressed bytes, {root_count} roots)"
                        )],
                    ));
                }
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
        let (arc, regions) = parse_pak(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut ri = 0usize;
        let mut names = Vec::new();
        for node in &arc.nodes {
            if node.children.is_some() {
                continue;
            }
            let bytes = file_bytes(&data, node, regions[ri])?;
            ri += 1;
            write_entry(output_dir, &node.path, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
            names.push(node.path.clone());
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
        let (arc, regions) = parse_pak(&data)?;
        let mut out = Vec::new();
        let mut ri = 0usize;
        for node in &arc.nodes {
            if node.children.is_some() {
                continue;
            }
            let region = regions[ri];
            ri += 1;
            if !is_scb(&node.path) {
                continue;
            }
            let plain = file_bytes(&data, node, region)?;
            let chunk = parse_lua_header(&plain)?;
            let mut consts = Vec::new();
            let mut pos = 12usize;
            lua_walk_protos(&chunk, &mut pos, &mut consts)?;
            if pos != plain.len() {
                return Err(bad(pos as u64, "proto tree ends at EOF", "trailing bytes"));
            }
            for (i, c) in consts.iter().enumerate() {
                if c.bytes.is_empty() {
                    continue;
                }
                out.push(TextEntry {
                    id: format!("{}#{}", node.path, i),
                    source: TextEncoding::ShiftJis.decode(&c.bytes),
                    context: Some(format!("Lua constant #{i} in {}", node.name)),
                    encoding: TextEncoding::ShiftJis,
                });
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
        let (arc, regions) = parse_pak(&data)?;
        // Rebuild file blobs: translated .scb entries are re-emitted and
        // re-deflated; everything else keeps its original stored bytes.
        let mut stored_blobs: Vec<Vec<u8>> = Vec::new();
        let mut uncompressed: Vec<u64> = Vec::new();
        let mut ri = 0usize;
        for node in &arc.nodes {
            if node.children.is_some() {
                continue;
            }
            let region = regions[ri];
            ri += 1;
            let (off, stored_len) = region;
            let stored = data
                .get(off as usize..(off + stored_len) as usize)
                .ok_or_else(|| bad(off, "entry slice", "out of bounds"))?
                .to_vec();
            if is_scb(&node.path) {
                let plain = file_bytes(&data, node, region)?;
                if let Ok(chunk) = parse_lua_header(&plain) {
                    let mut counter = 0usize;
                    let rebuilt = lua_rebuild(&chunk, translations, &node.path, &mut counter)?;
                    let comp = deflate_raw(&rebuilt);
                    stored_blobs.push(comp);
                    uncompressed.push(rebuilt.len() as u64);
                    continue;
                }
            }
            stored_blobs.push(stored);
            uncompressed.push(node.uncompressed);
        }
        // Rebuild the index in the same depth-first order.
        let mut index = Vec::new();
        let mut data_cursor = 0u64;
        let mut si = 0usize;
        // Nodes are depth-first in `arc.nodes`; emit them in order using the
        // parent/child structure implied by that order.
        #[allow(clippy::too_many_arguments)] // mirrors the reference's serializer state
        fn emit_tree(
            nodes: &[PakNode],
            pos: &mut usize,
            count: usize,
            index: &mut Vec<u8>,
            blobs: &[Vec<u8>],
            uncompressed: &[u64],
            si: &mut usize,
            data_cursor: &mut u64,
        ) {
            for _ in 0..count {
                let node = &nodes[*pos];
                *pos += 1;
                match node.children {
                    Some(n) => {
                        index.extend_from_slice(&0u64.to_le_bytes());
                        index.extend_from_slice(&(n as u64).to_le_bytes());
                        index.extend_from_slice(&0u64.to_le_bytes());
                        index.extend_from_slice(&0x10u32.to_le_bytes());
                        index.extend_from_slice(&node.time);
                        index.extend(TextEncoding::ShiftJis.encode(&node.name));
                        index.push(0);
                        emit_tree(nodes, pos, n, index, blobs, uncompressed, si, data_cursor);
                    }
                    None => {
                        index.extend_from_slice(&(*data_cursor).to_le_bytes());
                        index.extend_from_slice(&uncompressed[*si].to_le_bytes());
                        index.extend_from_slice(&(blobs[*si].len() as u64).to_le_bytes());
                        index.extend_from_slice(&node.flags.to_le_bytes());
                        index.extend_from_slice(&node.time);
                        index.extend(TextEncoding::ShiftJis.encode(&node.name));
                        index.push(0);
                        *data_cursor += blobs[*si].len() as u64;
                        *si += 1;
                    }
                }
            }
        }
        let mut pos = 0usize;
        emit_tree(
            &arc.nodes,
            &mut pos,
            arc.root_count as usize,
            &mut index,
            &stored_blobs,
            &uncompressed,
            &mut si,
            &mut data_cursor,
        );
        let comp_index = deflate_raw(&index);
        // Assemble: 16-byte header (verbatim words), ext header with new
        // sizes, compressed index, data.
        let mut out = Vec::with_capacity(data.len());
        out.extend_from_slice(b"PAK\x00");
        out.extend_from_slice(&arc.header_offset.to_le_bytes());
        out.extend_from_slice(&arc.version_words.0.to_le_bytes());
        out.extend_from_slice(&arc.version_words.1.to_le_bytes());
        let data_base = arc.header_offset as u64 + 24 + comp_index.len() as u64;
        out.extend_from_slice(&arc.idx_rel.to_le_bytes());
        out.extend_from_slice(&arc.unk1.to_le_bytes());
        out.extend_from_slice(&arc.root_count.to_le_bytes());
        out.extend_from_slice(&(index.len() as u32).to_le_bytes());
        out.extend_from_slice(&(comp_index.len() as u32).to_le_bytes());
        out.extend_from_slice(&arc.unk2.to_le_bytes());
        out.extend_from_slice(&comp_index);
        debug_assert_eq!(out.len(), data_base as usize);
        for b in &stored_blobs {
            out.extend_from_slice(b);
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
        let rep = DebonosuAdapter
            .unpack(&fixture("debonosu.pak"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 4);
        assert!(rep.entry_names.contains(&"script/script01.scb".to_string()));
        assert!(rep.entry_names.contains(&"ev/ev01.bmp".to_string()));
        let scb = std::fs::read(dir.path().join("script/script01.scb")).unwrap();
        assert_eq!(&scb[..4], b"\x1bLua");
        let txt = std::fs::read_to_string(dir.path().join("readme.txt")).unwrap();
        assert_eq!(txt, "Debonosu free fixture - plain text entry");
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("debonosu.pak")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_pak(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        // bogus compressed index size
        let mut bad_idx = data.clone();
        bad_idx[16 + 16..16 + 20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse_pak(&bad_idx),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        let det = reg.detect(&fixture("debonosu.pak")).unwrap();
        assert_eq!(det.engine, "debonosu");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = DebonosuAdapter
            .extract_text(&fixture("debonosu.pak"))
            .unwrap();
        let by_id = |id: &str| {
            entries
                .iter()
                .find(|e| e.id == id)
                .map(|e| e.source.clone())
        };
        assert_eq!(
            by_id("script/script01.scb#1").as_deref(),
            Some("第一章　幕開け")
        );
        assert_eq!(
            by_id("script/script01.scb#3").as_deref(),
            Some("デボノスのテストセリフです。")
        );
        assert_eq!(
            by_id("script/script01.scb#4").as_deref(),
            Some("二行目のセリフ。")
        );
        assert_eq!(by_id("script/script02.scb#0").as_deref(), Some("進む"));
        assert_eq!(by_id("script/script02.scb#1").as_deref(), Some("戻る"));
        // code identifiers are exported too (reference behavior)
        assert_eq!(
            by_id("script/script01.scb#0").as_deref(),
            Some("SCENE_START")
        );
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pak");
        DebonosuAdapter
            .repack(&fixture("debonosu.pak"), &TranslationMap::new(), &out)
            .unwrap();
        assert_eq!(
            std::fs::read(fixture("debonosu.pak")).unwrap(),
            std::fs::read(out).unwrap()
        );
    }

    #[test]
    fn translated_repack_loadable_and_translated() {
        let mut map = TranslationMap::new();
        map.insert(
            "script/script01.scb#3".into(),
            "翻訳済みのセリフです。".into(),
        );
        map.insert("script/script02.scb#0".into(), "進む（訳）".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new.pak");
        DebonosuAdapter
            .repack(&fixture("debonosu.pak"), &map, &out)
            .unwrap();
        let entries = DebonosuAdapter.extract_text(&out).unwrap();
        assert!(entries.iter().any(|e| e.source == "翻訳済みのセリフです。"));
        assert!(entries.iter().any(|e| e.source == "進む（訳）"));
        // untouched constants survive
        assert!(entries.iter().any(|e| e.source == "二行目のセリフ。"));
        assert!(entries.iter().any(|e| e.source == "戻る"));
        // non-script entries untouched
        let (arc, regions) = parse_pak(&std::fs::read(&out).unwrap()).unwrap();
        let readme = arc
            .nodes
            .iter()
            .position(|n| n.path == "readme.txt")
            .unwrap();
        let mut ri = 0usize;
        let mut readme_region = (0, 0);
        for (i, node) in arc.nodes.iter().enumerate() {
            if node.children.is_some() {
                continue;
            }
            if i == readme {
                readme_region = regions[ri];
            }
            ri += 1;
        }
        let bytes = file_bytes(
            &std::fs::read(&out).unwrap(),
            &arc.nodes[readme],
            readme_region,
        )
        .unwrap();
        assert_eq!(bytes, b"Debonosu free fixture - plain text entry");
    }
}
