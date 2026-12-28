//! SiglusEngine script layer: ss-era `Scene.pck` (`pack_scn`) containers and
//! the compiled `.ss` scene chunks they hold. Engine id `siglus`.
//!
//! References (which agree field-for-field):
//! * siglus_rs `crates/siglus_assets/src/scene_pck.rs` (container header,
//!   chunk crypto, LZSS), `crates/siglus_scene_vm/src/scene_stream.rs`
//!   (33×i32 scene header, string table, opcode scan),
//!   `crates/siglus_assets/src/keys.rs` (`SCENE_KEY`) and
//!   `crates/siglus_tools/src/script_compiler/compiler.rs::finish()` (the
//!   normative scene serialisation order),
//! * Inori/FuckGalEngine `SceUnPacker/Main.cpp` (`SCENEHEADER`, `decrypt_1`
//!   exe key / `decrypt_2` easy-angou table, LZSS) and `stringdump` /
//!   `stringpacker` (UTF-16 string pool, XOR key `28807 * str_id`).
//!
//! Container (`S_tnm_pack_scn_header`, 23 × i32 LE; newer builds prefix the
//! 8-byte ASCII signature `pack_scn`, older ones start at `header_size = 92`;
//! extra i32 fields beyond the 23 base ones are read and ignored):
//! ```text
//!   header_size, inc_prop(ofs,cnt), inc_prop_name_index(ofs,cnt),
//!   inc_prop_name(ofs,cnt), inc_cmd(ofs,cnt), inc_cmd_name_index(ofs,cnt),
//!   inc_cmd_name(ofs,cnt), scn_name_index(ofs,cnt), scn_name(ofs,cnt),
//!   scn_data_index(ofs,cnt), scn_data(ofs,cnt),
//!   scn_data_exe_angou_mod, original_source_header_size
//! ```
//! Scene chunks live at `scn_data_list_ofs + entry.offset`, `entry.size`
//! bytes (index entries are `i32 offset, i32 size` pairs). When
//! `original_source_header_size > 0` (compressed mode) each chunk is
//! XOR-crypted then LZSS-packed: exe key (16 bytes, only when
//! `scn_data_exe_angou_mod != 0`; per-title, via the `VNFORGE_SIGLUS_EXE_KEY`
//! option read from `OpContext`)
//! then the fixed 256-byte easy-angou table (embedded from the references;
//! overridable via the `VNFORGE_SIGLUS_SCENE_KEY` option), then Siglus LZSS
//! (`[u32 arc_size][u32 org_size]` + LSB-first flags, literal bit 1,
//! backref `offset = token >> 4`, `len = (token & 0xf) + 2`).
//! `original_source_header_size <= 0` is easy-link mode: chunks are plain
//! `.ss` bytes.
//!
//! Scene chunk (`S_tnm_scn_header`, 33 × i32 LE, `header_size == 132`;
//! field pairs are (ofs,cnt) unless noted):
//! ```text
//!   0 header_size, 1-2 scn(ofs,size), 3-4 str_index_list, 5-6 str_list,
//!   7-8 label, 9-10 z_label, 11-12 cmd_label, 13-14 scn_prop,
//!   15-16 scn_prop_name_index, 17-18 scn_prop_name, 19-20 scn_cmd,
//!   21-22 scn_cmd_name_index, 23-24 scn_cmd_name,
//!   25-26 call_prop_name_index, 27-28 call_prop_name,
//!   29-30 namae, 31-32 read_flag
//! ```
//! Strings are UTF-16LE; index entries are `[i32 offset][i32 length]` in
//! UTF-16 code units relative to `str_list_ofs`. Each unit is obfuscated as
//! `unit ^ ((28807 * str_id) as u16)` (wrapping); some titles store the pool
//! plain — the codec is the `VNFORGE_SIGLUS_STRING_CODEC` option
//! (`plain|xor`, read from `OpContext`; default: XOR, the reference
//! default). Speaker names are the
//! strings pushed before `CD_NAME` and collected in the `namae` table; body
//! text is pushed before `CD_TEXT`.
//!
//! Bytecode opcodes (u8 + operands, all i32 LE) — exact operand sizes from
//! the reference scan (`scene_stream.rs::scan_instruction` /
//! `ss_decompiler/disasm.rs`):
//! ```text
//! 0x00 NONE stop · 0x01 NL i32 · 0x02 PUSH i32,i32 · 0x03/04 POP/COPY i32
//! 0x05 PROPERTY · 0x06 COPY_ELM · 0x07 DEC_PROP i32,i32 · 0x08 ELM_POINT
//! 0x09 ARG · 0x10/11/12 GOTO*(i32) · 0x13/14 GOSUB* i32+arg_form_list
//! 0x15 RETURN arg_form_list · 0x16 EOF · 0x20 ASSIGN i32×3
//! 0x21 OPERATE_1 i32,u8 · 0x22 OPERATE_2 i32,i32,u8
//! 0x30 COMMAND i32+arg_form_list+i32 named_cnt+i32[named_cnt]+i32
//! 0x31 TEXT i32(read_flag) · 0x32 NAME · 0x33/34 SEL_BLOCK_*
//! arg_form_list = i32 count + count × arg_form; FM_LIST (-1) forms nest.
//! ```
//! Text extraction walks the stream linearly (the compiler emits
//! `ELM_POINT` + `PUSH FM_STR` + `CD_TEXT/NAME` sequentially); a `PUSH`
//! with form `FM_STR` (20) carries the string id consumed by the next
//! TEXT/NAME. An unknown opcode stops the walk (typed degradation, never a
//! guess).
//!
//! Repack: with an empty translation map the output is byte-identical.
//! Translations rebuild the string pool (ids are stable references from the
//! bytecode) and re-serialise each scene in the compiler's `finish()` order
//! (header, string index, string pool, scn code, labels, z-labels, cmd
//! labels, props, prop-name index+pool, cmd offsets, cmd-name index+pool,
//! call-name index+pool, namae, read flags), then re-chunk: easy-link mode
//! stores raw bytes, compressed mode re-encrypts (easy angou, plus exe
//! angou when enabled and the key is available) and re-packs with Siglus
//! LZSS. The optional trailing original-source archive is carried over
//! verbatim.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, KeyFormat, KeySpec, OpContext, Result,
    Support, TextEncoding, TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

fn i32_at(b: &[u8], off: usize) -> Result<i32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "i32", "EOF"))?;
    Ok(i32::from_le_bytes(s.try_into().unwrap()))
}

const PACK_HEADER_FIELDS: usize = 23;
const PACK_BASE_BYTES: usize = PACK_HEADER_FIELDS * 4;
const SCN_HEADER_BYTES: usize = 33 * 4;
const FM_STR: i32 = 20;
const FM_LIST: i32 = -1;

// Opcode constants (scene_stream.rs / runtime/constants.rs).
mod cd {
    pub const NL: u8 = 0x01;
    pub const PUSH: u8 = 0x02;
    pub const POP: u8 = 0x03;
    pub const COPY: u8 = 0x04;
    pub const PROPERTY: u8 = 0x05;
    pub const COPY_ELM: u8 = 0x06;
    pub const DEC_PROP: u8 = 0x07;
    pub const ELM_POINT: u8 = 0x08;
    pub const ARG: u8 = 0x09;
    pub const GOTO: u8 = 0x10;
    pub const GOTO_TRUE: u8 = 0x11;
    pub const GOTO_FALSE: u8 = 0x12;
    pub const GOSUB: u8 = 0x13;
    pub const GOSUBSTR: u8 = 0x14;
    pub const RETURN: u8 = 0x15;
    pub const EOF: u8 = 0x16;
    pub const ASSIGN: u8 = 0x20;
    pub const OPERATE_1: u8 = 0x21;
    pub const OPERATE_2: u8 = 0x22;
    pub const COMMAND: u8 = 0x30;
    pub const TEXT: u8 = 0x31;
    pub const NAME: u8 = 0x32;
    pub const SEL_BLOCK_START: u8 = 0x33;
    pub const SEL_BLOCK_END: u8 = 0x34;
}

// ---------------------------------------------------------------------------
// Keys (siglus_assets keys.rs SCENE_KEY, byte-identical to FuckGalEngine's
// decrypt_2 table)
// ---------------------------------------------------------------------------

/// Fixed easy-angou table (`TNM_EASY_ANGOU_CODE`).
const SCENE_KEY: [u8; 256] = [
    0x70, 0xF8, 0xA6, 0xB0, 0xA1, 0xA5, 0x28, 0x4F, 0xB5, 0x2F, 0x48, 0xFA, 0xE1, 0xE9, 0x4B, 0xDE,
    0xB7, 0x4F, 0x62, 0x95, 0x8B, 0xE0, 0x03, 0x80, 0xE7, 0xCF, 0x0F, 0x6B, 0x92, 0x01, 0xEB, 0xF8,
    0xA2, 0x88, 0xCE, 0x63, 0x04, 0x38, 0xD2, 0x6D, 0x8C, 0xD2, 0x88, 0x76, 0xA7, 0x92, 0x71, 0x8F,
    0x4E, 0xB6, 0x8D, 0x01, 0x79, 0x88, 0x83, 0x0A, 0xF9, 0xE9, 0x2C, 0xDB, 0x67, 0xDB, 0x91, 0x14,
    0xD5, 0x9A, 0x4E, 0x79, 0x17, 0x23, 0x08, 0x96, 0x0E, 0x1D, 0x15, 0xF9, 0xA5, 0xA0, 0x6F, 0x58,
    0x17, 0xC8, 0xA9, 0x46, 0xDA, 0x22, 0xFF, 0xFD, 0x87, 0x12, 0x42, 0xFB, 0xA9, 0xB8, 0x67, 0x6C,
    0x91, 0x67, 0x64, 0xF9, 0xD1, 0x1E, 0xE4, 0x50, 0x64, 0x6F, 0xF2, 0x0B, 0xDE, 0x40, 0xE7, 0x47,
    0xF1, 0x03, 0xCC, 0x2A, 0xAD, 0x7F, 0x34, 0x21, 0xA0, 0x64, 0x26, 0x98, 0x6C, 0xED, 0x69, 0xF4,
    0xB5, 0x23, 0x08, 0x6E, 0x7D, 0x92, 0xF6, 0xEB, 0x93, 0xF0, 0x7A, 0x89, 0x5E, 0xF9, 0xF8, 0x7A,
    0xAF, 0xE8, 0xA9, 0x48, 0xC2, 0xAC, 0x11, 0x6B, 0x2B, 0x33, 0xA7, 0x40, 0x0D, 0xDC, 0x7D, 0xA7,
    0x5B, 0xCF, 0xC8, 0x31, 0xD1, 0x77, 0x52, 0x8D, 0x82, 0xAC, 0x41, 0xB8, 0x73, 0xA5, 0x4F, 0x26,
    0x7C, 0x0F, 0x39, 0xDA, 0x5B, 0x37, 0x4A, 0xDE, 0xA4, 0x49, 0x0B, 0x7C, 0x17, 0xA3, 0x43, 0xAE,
    0x77, 0x06, 0x64, 0x73, 0xC0, 0x43, 0xA3, 0x18, 0x5A, 0x0F, 0x9F, 0x02, 0x4C, 0x7E, 0x8B, 0x01,
    0x9F, 0x2D, 0xAE, 0x72, 0x54, 0x13, 0xFF, 0x96, 0xAE, 0x0B, 0x34, 0x58, 0xCF, 0xE3, 0x00, 0x78,
    0xBE, 0xE3, 0xF5, 0x61, 0xE4, 0x87, 0x7C, 0xFC, 0x80, 0xAF, 0xC4, 0x8D, 0x46, 0x3A, 0x5D, 0xD0,
    0x36, 0xBC, 0xE5, 0x60, 0x77, 0x68, 0x08, 0x4F, 0xBB, 0xAB, 0xE2, 0x78, 0x07, 0xE8, 0x73, 0xBF,
];

fn xor_cycle(data: &mut [u8], key: &[u8]) {
    if key.is_empty() {
        return;
    }
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i % key.len()];
    }
}

/// The easy-angou table: the `VNFORGE_SIGLUS_SCENE_KEY` option (already
/// resolved from the OpContext) overrides the embedded reference table.
fn easy_angou_key(scene_override: Option<&str>) -> Vec<u8> {
    // Per-title tables differ between games (siglus_rs angou.rs); the
    // recovered reference table is the default.
    if let Some(key) = scene_override.and_then(|hex| parse_hex(hex, 256)) {
        return key;
    }
    SCENE_KEY.to_vec()
}

/// The per-title exe-angou key from the `VNFORGE_SIGLUS_EXE_KEY` option
/// (already resolved from the OpContext): None when unset, a typed error
/// on malformed hex.
fn exe_angou_key(value: Option<&str>) -> Result<Option<Vec<u8>>> {
    match value {
        Some(hex) => {
            let key = parse_hex(hex, 16).ok_or_else(|| {
                VnforgeError::engine(
                    "siglus",
                    "VNFORGE_SIGLUS_EXE_KEY must be 32 hex chars (16 bytes)",
                )
            })?;
            Ok(Some(key))
        }
        None => Ok(None),
    }
}

fn parse_hex(hex: &str, expected: usize) -> Option<Vec<u8>> {
    let hex = hex.trim().replace(' ', "");
    if hex.len() != expected * 2 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..expected)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

// ---------------------------------------------------------------------------
// Siglus LZSS (siglus_assets lzss.rs)
// ---------------------------------------------------------------------------

/// Decompresses a `[u32 arc_size][u32 org_size]`-framed Siglus LZSS stream.
pub fn lzss_unpack(src: &[u8]) -> Result<Vec<u8>> {
    if src.len() < 8 {
        return Err(bad(0, "LZSS header (8 bytes)", "short input"));
    }
    let arc_size = i32_at(src, 0)?.max(0) as usize;
    let org_size = i32_at(src, 4)?.max(0) as usize;
    if org_size == 0 {
        return Err(bad(4, "non-zero org_size", "0"));
    }
    let payload_end = arc_size.min(src.len());
    if arc_size < 8 || payload_end > src.len() {
        return Err(bad(0, "arc_size within input", "out of bounds"));
    }
    let mut out: Vec<u8> = Vec::with_capacity(org_size.min(src.len().saturating_mul(18)));
    let mut pos = 8usize;
    while out.len() < org_size {
        if pos >= payload_end {
            break;
        }
        let mut flags = src[pos];
        pos += 1;
        for _ in 0..8 {
            if out.len() >= org_size || pos >= payload_end {
                break;
            }
            if flags & 1 != 0 {
                out.push(src[pos]);
                pos += 1;
            } else {
                if pos + 2 > payload_end {
                    return Err(bad(pos as u64, "LZSS back-reference token", "EOF"));
                }
                let token = u16::from_le_bytes([src[pos], src[pos + 1]]);
                pos += 2;
                let offset = (token >> 4) as usize;
                let len = ((token & 0x0F) as usize) + 2;
                if offset == 0 || offset > out.len() {
                    return Err(bad(
                        pos as u64,
                        "back-reference within produced data",
                        &format!("offset {offset}, produced {}", out.len()),
                    ));
                }
                let mut src_idx = out.len() - offset;
                for _ in 0..len {
                    if out.len() >= org_size {
                        break;
                    }
                    out.push(out[src_idx]);
                    src_idx += 1;
                }
            }
            flags >>= 1;
        }
    }
    if out.len() != org_size {
        return Err(bad(
            0,
            "decompressed size",
            &format!("got {}, header claims {}", out.len(), org_size),
        ));
    }
    Ok(out)
}

/// Compresses `data` for [`lzss_unpack`] (greedy matching over a hashed
/// 2-byte chain; token layout mirrors the decoder exactly).
fn lzss_pack(data: &[u8]) -> Vec<u8> {
    // Chains of positions sharing a 2-byte prefix, for the match search.
    const HASH_SIZE: usize = 1 << 14;
    const MAX_CANDIDATES: usize = 64;
    let mut head = vec![-1i32; HASH_SIZE];
    let mut prev = vec![-1i32; data.len()];
    let hash = |a: u8, b: u8| -> usize {
        (usize::from(a).wrapping_mul(31) ^ usize::from(b).wrapping_mul(131)) & (HASH_SIZE - 1)
    };
    let mut payload: Vec<u8> = Vec::with_capacity(data.len() + 16);
    let mut flags = 0u8;
    let mut bit = 0u32;
    let mut flag_pos = payload.len();
    payload.push(0u8); // placeholder flag byte
    let mut i = 0usize;
    while i < data.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 2 <= data.len() {
            let max_dist = 0xFFF.min(i);
            let mut candidates = 0usize;
            let mut at = head[hash(data[i], data[i + 1])];
            while at >= 0 && candidates < MAX_CANDIDATES {
                let p = at as usize;
                let dist = i - p;
                if dist == 0 || dist > max_dist {
                    break;
                }
                let mut l = 0usize;
                while l < 17 && i + l < data.len() && data[p + l] == data[i + l] {
                    l += 1;
                }
                if l > best_len {
                    best_len = l;
                    best_dist = dist;
                }
                candidates += 1;
                at = prev[p];
            }
        }
        if best_len >= 2 {
            let token = ((best_dist as u16) << 4) | ((best_len - 2) as u16);
            payload.push(token as u8);
            payload.push((token >> 8) as u8);
            let len = best_len;
            for _ in 0..len {
                if i + 1 < data.len() {
                    let h = hash(data[i], data[i + 1]);
                    prev[i] = head[h];
                    head[h] = i as i32;
                }
                i += 1;
            }
        } else {
            flags |= 1 << bit; // literal
            payload.push(data[i]);
            if i + 1 < data.len() {
                let h = hash(data[i], data[i + 1]);
                prev[i] = head[h];
                head[h] = i as i32;
            }
            i += 1;
        }
        bit += 1;
        if bit == 8 {
            payload[flag_pos] = flags;
            flags = 0;
            bit = 0;
            flag_pos = payload.len();
            payload.push(0u8);
        }
    }
    if bit > 0 {
        payload[flag_pos] = flags;
    } else {
        payload.pop(); // drop the unused trailing flag placeholder
    }
    let mut out = Vec::with_capacity(payload.len() + 8);
    out.extend_from_slice(&((payload.len() as u32 + 8).to_le_bytes()));
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

// ---------------------------------------------------------------------------
// pack_scn container
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct PackHeader {
    has_signature: bool,
    header_size: usize,
    scn_name_index_ofs: usize,
    scn_name_ofs: usize,
    scn_name_cnt: usize,
    scn_data_index_ofs: usize,
    scn_data_index_cnt: usize,
    scn_data_ofs: usize,
    scn_data_cnt: usize,
    exe_angou_mod: i32,
    original_source_header_size: i32,
}

impl PackHeader {
    /// Field order (siglus_rs `PackScnHeader::read`): header_size(0),
    /// inc_prop(1,2), inc_prop_name_index(3,4), inc_prop_name(5,6),
    /// inc_cmd(7,8), inc_cmd_name_index(9,10), inc_cmd_name(11,12),
    /// scn_name_index(13,14), scn_name(15,16), scn_data_index(17,18),
    /// scn_data(19,20), scn_data_exe_angou_mod(21),
    /// original_source_header_size(22).
    fn parse(data: &[u8]) -> Result<Self> {
        let has_signature = data.len() >= 8 && &data[..8] == b"pack_scn";
        let start = if has_signature { 8 } else { 0 };
        if data.len() < start + 4 {
            return Err(bad(0, "pack header", "short file"));
        }
        let header_size = i32_at(data, start)? as usize;
        if header_size < PACK_BASE_BYTES {
            return Err(bad(
                start as u64,
                &format!("header_size >= {PACK_BASE_BYTES}"),
                &header_size.to_string(),
            ));
        }
        let fields = header_size / 4;
        if start + fields * 4 > data.len() {
            return Err(bad(0, "header within file", "out of bounds"));
        }
        let field = |idx: usize| -> Result<i32> { i32_at(data, start + idx * 4) };
        let usize_field = |idx: usize| -> Result<usize> { Ok(field(idx)?.max(0) as usize) };
        let scn_name_index_ofs = usize_field(13)?;
        let scn_name_ofs = usize_field(15)?;
        let scn_name_cnt = usize_field(16)?;
        let scn_data_index_ofs = usize_field(17)?;
        let scn_data_index_cnt = usize_field(18)?;
        let scn_data_ofs = usize_field(19)?;
        let scn_data_cnt = usize_field(20)?;
        for (ofs, what) in [
            (scn_name_index_ofs, "scn_name_index"),
            (scn_name_ofs, "scn_name"),
            (scn_data_index_ofs, "scn_data_index"),
            (scn_data_ofs, "scn_data"),
        ] {
            if ofs > data.len() {
                return Err(bad(
                    ofs as u64,
                    &format!("{what} offset within file"),
                    "out of bounds",
                ));
            }
        }
        Ok(Self {
            has_signature,
            header_size,
            scn_name_index_ofs,
            scn_name_ofs,
            scn_name_cnt,
            scn_data_index_ofs,
            scn_data_index_cnt,
            scn_data_ofs,
            scn_data_cnt,
            exe_angou_mod: field(21)?,
            original_source_header_size: field(22)?,
        })
    }

    fn compressed(&self) -> bool {
        self.original_source_header_size > 0
    }

    fn scene_count(&self) -> usize {
        if self.scn_data_cnt > 0 {
            self.scn_data_cnt
        } else {
            self.scn_data_index_cnt
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ChunkRef {
    offset: usize,
    size: usize,
}

fn read_chunk_refs(data: &[u8], header: &PackHeader) -> Result<Vec<ChunkRef>> {
    let count = header.scene_count();
    let mut refs = Vec::with_capacity(count);
    for i in 0..count {
        let at = header.scn_data_index_ofs + i * 8;
        let ofs = i32_at(data, at)?.max(0) as usize;
        let size = i32_at(data, at + 4)?.max(0) as usize;
        let start = header
            .scn_data_ofs
            .checked_add(ofs)
            .ok_or_else(|| bad(at as u64, "scene chunk offset", "overflow"))?;
        let end = start + size;
        if size > 0 && end > data.len() {
            return Err(bad(
                at as u64,
                "scene chunk within file",
                &format!("end {end}, file {}", data.len()),
            ));
        }
        refs.push(ChunkRef {
            offset: start,
            size,
        });
    }
    Ok(refs)
}

/// Decodes a stored chunk: exe angou → easy angou → LZSS (compressed mode),
/// or pass-through (easy-link mode).
fn decode_chunk(
    header: &PackHeader,
    chunk: &[u8],
    scene_key: Option<&str>,
    exe_key: Option<&str>,
) -> Result<Vec<u8>> {
    if !header.compressed() {
        return Ok(chunk.to_vec());
    }
    let mut buf = chunk.to_vec();
    if header.exe_angou_mod != 0 {
        if let Some(exe) = exe_angou_key(exe_key)? {
            xor_cycle(&mut buf, &exe);
        }
    }
    xor_cycle(&mut buf, &easy_angou_key(scene_key));
    lzss_unpack(&buf)
}

/// Encodes a scene for storage (inverse of [`decode_chunk`]; XOR layers
/// commute so the application order only needs to be consistent).
fn encode_chunk(
    header: &PackHeader,
    scene: &[u8],
    scene_key: Option<&str>,
    exe_key: Option<&str>,
) -> Result<Vec<u8>> {
    if !header.compressed() {
        return Ok(scene.to_vec());
    }
    let mut buf = lzss_pack(scene);
    xor_cycle(&mut buf, &easy_angou_key(scene_key));
    if header.exe_angou_mod != 0 {
        match exe_angou_key(exe_key)? {
            Some(exe) => xor_cycle(&mut buf, &exe),
            None => {
                return Err(VnforgeError::missing_key(
                    "siglus",
                    "VNFORGE_SIGLUS_EXE_KEY",
                    "pack uses the exe angou layer; the per-title key is \
                     32 hex chars (16 bytes)",
                ))
            }
        }
    }
    Ok(buf)
}

/// UTF-16LE string at `list_ofs + offset` (units), obfuscated with
/// `unit ^ ((28807 * id) as u16)` when `xored`, stopping at a zero unit.
fn utf16_string(
    data: &[u8],
    list_ofs: usize,
    offset: usize,
    len: usize,
    xored: bool,
    id: usize,
) -> String {
    let mut units = Vec::with_capacity(len);
    for j in 0..len {
        let at = list_ofs + (offset + j) * 2;
        if at + 2 > data.len() {
            break;
        }
        let mut unit = u16::from_le_bytes([data[at], data[at + 1]]);
        if xored {
            unit ^= (28807u32.wrapping_mul(id as u32)) as u16;
        }
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16_lossy(&units)
}

/// Scene names from the pack-level name tables (plain UTF-16LE).
fn scene_names(data: &[u8], header: &PackHeader) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..header.scn_name_cnt {
        let at = header.scn_name_index_ofs + i * 8;
        let ofs = match i32_at(data, at) {
            Ok(v) => v.max(0) as usize,
            Err(_) => break,
        };
        let len = match i32_at(data, at + 4) {
            Ok(v) => v.max(0) as usize,
            Err(_) => break,
        };
        let name = utf16_string(data, header.scn_name_ofs, ofs, len, false, 0);
        out.push(name);
    }
    out
}

// ---------------------------------------------------------------------------
// Scene chunks (.ss)
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Scene {
    /// The 33 header i32 values (ofs,cnt pairs as documented above).
    header: Vec<i32>,
    /// The whole original chunk (string pool and section regions are copied
    /// from it during repack).
    raw: Vec<u8>,
    scn_ofs: usize,
    scn_size: usize,
    str_index_ofs: usize,
    str_index_cnt: usize,
    str_list_ofs: usize,
    str_cnt: usize,
    /// Whether the string pool is XOR-obfuscated (`VNFORGE_SIGLUS_STRING_CODEC`
    /// resolved once at parse time).
    strings_xored: bool,
}

/// String table codec from the `VNFORGE_SIGLUS_STRING_CODEC` option:
/// XOR by default (reference default), `plain` opt-in.
fn strings_xored(codec: Option<&str>) -> bool {
    codec != Some("plain")
}

fn parse_scene(chunk: &[u8], strings_xored: bool) -> Result<Scene> {
    if chunk.len() < SCN_HEADER_BYTES {
        return Err(bad(0, "scene header (132 bytes)", "short file"));
    }
    let header_size = i32_at(chunk, 0)? as usize;
    if header_size != SCN_HEADER_BYTES {
        return Err(bad(
            0,
            "S_tnm_scn_header size 132",
            &header_size.to_string(),
        ));
    }
    let mut header = Vec::with_capacity(33);
    for i in 0..33 {
        header.push(i32_at(chunk, i * 4)?);
    }
    let pos = |idx: usize| -> usize { header[idx].max(0) as usize };
    let scn_ofs = pos(1);
    let scn_size = pos(2);
    let str_index_ofs = pos(3);
    let str_index_cnt = pos(4);
    let str_list_ofs = pos(5);
    let str_cnt = pos(6);
    if scn_ofs + scn_size > chunk.len() {
        return Err(bad(
            scn_ofs as u64,
            "scn stream within chunk",
            "out of bounds",
        ));
    }
    if str_index_ofs + str_index_cnt * 8 > chunk.len() || str_list_ofs > chunk.len() {
        return Err(bad(
            str_index_ofs as u64,
            "string tables within chunk",
            "out of bounds",
        ));
    }
    Ok(Scene {
        header,
        raw: chunk.to_vec(),
        scn_ofs,
        scn_size,
        str_index_ofs,
        str_index_cnt,
        str_list_ofs,
        str_cnt,
        strings_xored,
    })
}

impl Scene {
    fn code(&self) -> &[u8] {
        &self.raw[self.scn_ofs..self.scn_ofs + self.scn_size]
    }

    /// String id → text (XOR key `28807 * id` per unit, stop at zero unit).
    fn get_string(&self, id: usize) -> Option<String> {
        if id >= self.str_index_cnt {
            return None;
        }
        let at = self.str_index_ofs + id * 8;
        let ofs = i32_at(&self.raw, at).ok()?.max(0) as usize;
        let len = i32_at(&self.raw, at + 4).ok()?.max(0) as usize;
        Some(utf16_string(
            &self.raw,
            self.str_list_ofs,
            ofs,
            len,
            self.strings_xored,
            id,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanKind {
    Other,
    /// `PUSH`: carries the pushed form; the second i32 is the value.
    Push(i32),
    /// `CD_TEXT`.
    Text,
    /// `CD_NAME`.
    Name,
}

/// Linear opcode scan (operand sizes from the reference `scan_instruction`).
/// Returns the next pc, or None on an unknown/invalid opcode.
fn scan_instruction(scn: &[u8], pc: usize) -> Option<(usize, ScanKind)> {
    let opcode = *scn.get(pc)?;
    let mut pos = pc + 1;
    fn read_i32(scn: &[u8], pos: &mut usize) -> Option<i32> {
        let end = pos.checked_add(4)?;
        let bytes = scn.get(*pos..end)?;
        *pos = end;
        Some(i32::from_le_bytes(bytes.try_into().unwrap()))
    }
    fn skip_arg_form(scn: &[u8], pos: &mut usize, depth: usize) -> bool {
        if depth > 64 {
            return false;
        }
        let form = match read_i32(scn, pos) {
            Some(v) => v,
            None => return false,
        };
        if form != FM_LIST {
            return true;
        }
        skip_arg_form_list(scn, pos, depth + 1)
    }
    fn skip_arg_form_list(scn: &[u8], pos: &mut usize, depth: usize) -> bool {
        let count = match read_i32(scn, pos) {
            Some(v) => v,
            None => return false,
        };
        if count < 0 {
            return false;
        }
        for _ in 0..count {
            if !skip_arg_form(scn, pos, depth) {
                return false;
            }
        }
        true
    }
    let kind = match opcode {
        cd::NL => {
            read_i32(scn, &mut pos)?;
            ScanKind::Other
        }
        cd::PUSH => {
            let form = read_i32(scn, &mut pos)?;
            read_i32(scn, &mut pos)?;
            ScanKind::Push(form)
        }
        cd::POP | cd::COPY => {
            read_i32(scn, &mut pos)?;
            ScanKind::Other
        }
        cd::PROPERTY
        | cd::COPY_ELM
        | cd::ELM_POINT
        | cd::ARG
        | cd::EOF
        | cd::SEL_BLOCK_START
        | cd::SEL_BLOCK_END => ScanKind::Other,
        cd::NAME => ScanKind::Name,
        cd::DEC_PROP => {
            read_i32(scn, &mut pos)?;
            read_i32(scn, &mut pos)?;
            ScanKind::Other
        }
        cd::GOTO | cd::GOTO_TRUE | cd::GOTO_FALSE => {
            read_i32(scn, &mut pos)?;
            ScanKind::Other
        }
        cd::GOSUB | cd::GOSUBSTR => {
            read_i32(scn, &mut pos)?;
            if !skip_arg_form_list(scn, &mut pos, 0) {
                return None;
            }
            ScanKind::Other
        }
        cd::RETURN => {
            if !skip_arg_form_list(scn, &mut pos, 0) {
                return None;
            }
            ScanKind::Other
        }
        cd::ASSIGN => {
            read_i32(scn, &mut pos)?;
            read_i32(scn, &mut pos)?;
            read_i32(scn, &mut pos)?;
            ScanKind::Other
        }
        cd::OPERATE_1 => {
            read_i32(scn, &mut pos)?;
            scn.get(pos)?;
            pos += 1;
            ScanKind::Other
        }
        cd::OPERATE_2 => {
            read_i32(scn, &mut pos)?;
            read_i32(scn, &mut pos)?;
            scn.get(pos)?;
            pos += 1;
            ScanKind::Other
        }
        cd::COMMAND => {
            read_i32(scn, &mut pos)?;
            if !skip_arg_form_list(scn, &mut pos, 0) {
                return None;
            }
            let named = read_i32(scn, &mut pos)?;
            if named < 0 {
                return None;
            }
            pos = pos.checked_add(named as usize * 4)?;
            if pos > scn.len() {
                return None;
            }
            read_i32(scn, &mut pos)?;
            ScanKind::Other
        }
        cd::TEXT => {
            read_i32(scn, &mut pos)?;
            ScanKind::Text
        }
        _ => return None,
    };
    Some((pos, kind))
}

/// One extracted line: (bytecode offset of the TEXT/NAME opcode, string id,
/// is_text).
#[derive(Debug)]
struct SceneLine {
    pc: usize,
    str_id: usize,
    is_text: bool,
}

/// Walks the scn stream and returns every TEXT/NAME line with the string id
/// pushed immediately before it (`PUSH FM_STR, id`).
fn scene_lines(scene: &Scene) -> Vec<SceneLine> {
    let scn = scene.code();
    let mut out = Vec::new();
    let mut pc = 0usize;
    let mut pending: Option<i32> = None;
    while pc < scn.len() {
        let Some((next, kind)) = scan_instruction(scn, pc) else {
            // Unknown opcode / truncated stream: stop scanning (typed
            // degradation, never a guess).
            break;
        };
        match kind {
            ScanKind::Push(form) => {
                // The second operand of this PUSH carries the string id.
                pending = if form == FM_STR {
                    scn.get(pc + 5..pc + 9)
                        .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
                        .filter(|v| *v >= 0)
                } else {
                    None
                };
            }
            ScanKind::Text | ScanKind::Name => {
                if let Some(str_id) = pending.take() {
                    out.push(SceneLine {
                        pc,
                        str_id: str_id as usize,
                        is_text: kind == ScanKind::Text,
                    });
                }
            }
            ScanKind::Other => {}
        }
        pc = next;
    }
    out
}

// ---------------------------------------------------------------------------
// Scene re-serialisation (compiler.rs `finish()` order)
// ---------------------------------------------------------------------------

/// Copies `count` records of `item` bytes at header index `ofs_idx` from the
/// original chunk.
fn copy_records(scene: &Scene, ofs_idx: usize, item: usize) -> Vec<u8> {
    let ofs = scene.header[ofs_idx].max(0) as usize;
    let cnt = scene.header[ofs_idx + 1].max(0) as usize;
    let end = ofs + cnt * item;
    if ofs <= end && end <= scene.raw.len() {
        scene.raw[ofs..end].to_vec()
    } else {
        Vec::new()
    }
}

/// Copies a plain UTF-16 name pool: `cnt` units at header index `ofs_idx`.
fn copy_pool(scene: &Scene, ofs_idx: usize) -> Vec<u8> {
    let ofs = scene.header[ofs_idx].max(0) as usize;
    let cnt = scene.header[ofs_idx + 1].max(0) as usize;
    let end = ofs + cnt * 2;
    if ofs <= end && end <= scene.raw.len() {
        scene.raw[ofs..end].to_vec()
    } else {
        Vec::new()
    }
}

/// Rebuilds a scene chunk with a replaced string pool, following the
/// reference compiler's `finish()` order exactly: header, string index,
/// string pool, scn code, labels, z-labels, cmd labels, scn props,
/// prop-name index+pool, scn cmds, cmd-name index+pool, call-name
/// index+pool, namae, read flags.
fn rebuild_scene(
    scene: &Scene,
    translations: &TranslationMap,
    entry_name: &str,
) -> Result<Vec<u8>> {
    // Translation ids are the bytecode offsets extract_text emits
    // (`{entry}:{pc:#x}`); map each referenced string id to its pc.
    let mut pc_by_str: std::collections::BTreeMap<usize, usize> = std::collections::BTreeMap::new();
    for line in scene_lines(scene) {
        pc_by_str.entry(line.str_id).or_insert(line.pc);
    }
    // 1-2: string index + pool (translated; ids are stable).
    let mut index: Vec<(u32, u32)> = Vec::with_capacity(scene.str_cnt);
    let mut pool: Vec<u8> = Vec::new();
    let key = |id: usize| (28807u32.wrapping_mul(id as u32)) as u16;
    for id in 0..scene.str_cnt {
        let current = scene.get_string(id).unwrap_or_default();
        let translation_key = pc_by_str.get(&id).map(|pc| format!("{entry_name}:{pc:#x}"));
        let text = translation_key
            .and_then(|k| translations.get(&k).cloned())
            .unwrap_or(current);
        let units: Vec<u16> = text.encode_utf16().collect();
        index.push(((pool.len() / 2) as u32, units.len() as u32));
        for unit in units {
            let stored = if scene.strings_xored {
                unit ^ key(id)
            } else {
                unit
            };
            pool.extend_from_slice(&stored.to_le_bytes());
        }
    }
    // Copied verbatim from the source chunk.
    let labels = copy_records(scene, 7, 4);
    let z_labels = copy_records(scene, 9, 4);
    let cmd_labels = copy_records(scene, 11, 8);
    let scn_props = copy_records(scene, 13, 8);
    let prop_name_index = copy_records(scene, 15, 8);
    let prop_names = copy_pool(scene, 17);
    let scn_cmds = copy_records(scene, 19, 4);
    let cmd_name_index = copy_records(scene, 21, 8);
    let cmd_names = copy_pool(scene, 23);
    let call_name_index = copy_records(scene, 25, 8);
    let call_names = copy_pool(scene, 27);
    let namae = copy_records(scene, 29, 4);
    let read_flags = copy_records(scene, 31, 4);

    let mut out = vec![0u8; SCN_HEADER_BYTES];
    let mut header = [0i32; 33];
    header[0] = SCN_HEADER_BYTES as i32;
    // String index (ofs in units, len in units) + pool.
    header[3] = out.len() as i32;
    header[4] = scene.str_cnt as i32;
    for (ofs, len) in &index {
        out.extend_from_slice(&ofs.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
    }
    header[5] = out.len() as i32;
    header[6] = scene.str_cnt as i32;
    out.extend_from_slice(&pool);
    // scn stream.
    header[1] = out.len() as i32;
    header[2] = scene.scn_size as i32;
    out.extend_from_slice(scene.code());
    // Remaining sections in the compiler's order.
    macro_rules! place_records {
        ($ofs:expr, $cnt:expr, $region:expr, $item:expr) => {{
            header[$ofs] = out.len() as i32;
            header[$cnt] = ($region.len() / $item) as i32;
            out.extend_from_slice(&$region);
        }};
    }
    place_records!(7, 8, labels, 4);
    place_records!(9, 10, z_labels, 4);
    place_records!(11, 12, cmd_labels, 8);
    place_records!(13, 14, scn_props, 8);
    header[15] = out.len() as i32;
    header[16] = (prop_name_index.len() / 8) as i32;
    out.extend_from_slice(&prop_name_index);
    header[17] = out.len() as i32;
    header[18] = (prop_names.len() / 2) as i32;
    out.extend_from_slice(&prop_names);
    place_records!(19, 20, scn_cmds, 4);
    header[21] = out.len() as i32;
    header[22] = (cmd_name_index.len() / 8) as i32;
    out.extend_from_slice(&cmd_name_index);
    header[23] = out.len() as i32;
    header[24] = (cmd_names.len() / 2) as i32;
    out.extend_from_slice(&cmd_names);
    header[25] = out.len() as i32;
    header[26] = (call_name_index.len() / 8) as i32;
    out.extend_from_slice(&call_name_index);
    header[27] = out.len() as i32;
    header[28] = (call_names.len() / 2) as i32;
    out.extend_from_slice(&call_names);
    place_records!(29, 30, namae, 4);
    place_records!(31, 32, read_flags, 4);
    for (i, value) in header.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Adapter
// ---------------------------------------------------------------------------

fn parse_input(
    data: &[u8],
    scene_key: Option<&str>,
    exe_key: Option<&str>,
) -> Result<(PackHeader, Vec<Vec<u8>>)> {
    let header = PackHeader::parse(data)?;
    if header.scene_count() == 0 {
        return Err(bad(0, "at least one scene", "empty pack"));
    }
    let refs = read_chunk_refs(data, &header)?;
    let mut scenes = Vec::with_capacity(refs.len());
    for (i, r) in refs.iter().enumerate() {
        if r.size == 0 {
            scenes.push(Vec::new());
            continue;
        }
        let chunk = &data[r.offset..r.offset + r.size];
        scenes.push(
            decode_chunk(&header, chunk, scene_key, exe_key)
                .map_err(|e| VnforgeError::engine("siglus", format!("scene {i}: {e}")))?,
        );
    }
    Ok((header, scenes))
}

fn header_size_is_132(data: &[u8]) -> bool {
    data.len() >= SCN_HEADER_BYTES
        && matches!(i32_at(data, 0), Ok(v) if v as usize == SCN_HEADER_BYTES)
}

fn entry_name_for(index: usize, names: &[String]) -> String {
    names
        .get(index)
        .filter(|n| !n.is_empty())
        .map(|n| format!("{n}.ss"))
        .unwrap_or_else(|| format!("scene{index:05}.ss"))
}

pub struct SiglusAdapter;

impl EngineAdapter for SiglusAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "siglus"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Full,
            extract_text: Support::Full,
            required_keys: vec![
                KeySpec {
                    name: "VNFORGE_SIGLUS_EXE_KEY",
                    description: "32-hex-char (16-byte) per-title exe angou key, needed only \
for compressed packs with scn_data_exe_angou_mod != 0",
                    format: KeyFormat::HexBytes,
                },
                KeySpec {
                    name: "VNFORGE_SIGLUS_SCENE_KEY",
                    description: "512-hex-char replacement of the embedded 256-byte \
easy-angou table, needed only for titles whose per-title table differs \
(the recovered reference table is the default)",
                    format: KeyFormat::HexBytes,
                },
                KeySpec {
                    name: "VNFORGE_SIGLUS_STRING_CODEC",
                    description: "how the .ss UTF-16 string pool is obfuscated; default xor",
                    format: KeyFormat::Choice(vec!["xor", "plain"]),
                },
            ],
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 0x100);
        if head.len() < 8 {
            return None;
        }
        // Newer packs carry the ASCII signature.
        if &head[..8] == b"pack_scn" {
            let data = std::fs::read(path).ok()?;
            if PackHeader::parse(&data).is_ok() {
                return Some(Detection::certain(
                    "siglus",
                    vec!["`pack_scn` signature at offset 0".to_string()],
                ));
            }
            return None;
        }
        if header_size_is_132(&head) {
            return Some(Detection::heuristic(
                "siglus",
                0.45,
                vec![format!(
                    "S_tnm_scn_header (132 bytes) at offset 0, scn stream len {}",
                    i32_at(&head, 2).unwrap_or(0)
                )],
            ));
        }
        // Signature-less pack: the reference discriminator is
        // header_size == 92 (older builds start straight at the field list).
        let first = i32_at(&head, 0).ok()?;
        if first as usize == PACK_BASE_BYTES {
            let data = std::fs::read(path).ok()?;
            if let Ok(header) = PackHeader::parse(&data) {
                if !header.has_signature
                    && header.scn_data_ofs <= data.len()
                    && header.scene_count() > 0
                    && header.scn_data_index_ofs + header.scene_count() * 8 <= data.len()
                {
                    return Some(Detection::heuristic(
                        "siglus",
                        0.45,
                        vec![format!(
                            "signature-less pack header ({} bytes), {} scenes",
                            header.header_size,
                            header.scene_count()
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
        ctx: &OpContext,
    ) -> Result<UnpackReport> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let scene_key = ctx.options.get("VNFORGE_SIGLUS_SCENE_KEY");
        let exe_key = ctx.options.get("VNFORGE_SIGLUS_EXE_KEY");
        if header_size_is_132(&data) {
            // A single scene chunk: write it through (already decoded).
            let name = input
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("scene.ss")
                .to_string();
            write_entry(output_dir, &name, &data)?;
            return Ok(UnpackReport {
                output_dir: output_dir.to_path_buf(),
                files: 1,
                total_bytes: data.len() as u64,
                entry_names: vec![name],
            });
        }
        let (header, scenes) = parse_input(&data, scene_key, exe_key)?;
        let names = scene_names(&data, &header);
        let mut files = 0usize;
        let mut total = 0u64;
        let mut written = Vec::new();
        for (i, scene) in scenes.iter().enumerate() {
            if scene.is_empty() {
                continue;
            }
            let name = entry_name_for(i, &names);
            write_entry(output_dir, &name, scene)?;
            files += 1;
            total += scene.len() as u64;
            written.push(name);
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes: total,
            entry_names: written,
        })
    }

    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let scene_key = ctx.options.get("VNFORGE_SIGLUS_SCENE_KEY");
        let exe_key = ctx.options.get("VNFORGE_SIGLUS_EXE_KEY");
        let xored = strings_xored(ctx.options.get("VNFORGE_SIGLUS_STRING_CODEC"));
        let mut out = Vec::new();
        if header_size_is_132(&data) {
            let scene = parse_scene(&data, xored)?;
            push_scene_lines(&scene, "scene", &mut out)?;
            return Ok(out);
        }
        let (header, scenes) = parse_input(&data, scene_key, exe_key)?;
        let names = scene_names(&data, &header);
        for (i, scene_bytes) in scenes.iter().enumerate() {
            if scene_bytes.is_empty() {
                continue;
            }
            let scene = parse_scene(scene_bytes, xored)
                .map_err(|e| VnforgeError::engine("siglus", format!("scene {i}: {e}")))?;
            let entry = entry_name_for(i, &names);
            push_scene_lines(&scene, &entry, &mut out)?;
        }
        Ok(out)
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
        let scene_key = ctx.options.get("VNFORGE_SIGLUS_SCENE_KEY");
        let exe_key = ctx.options.get("VNFORGE_SIGLUS_EXE_KEY");
        let xored = strings_xored(ctx.options.get("VNFORGE_SIGLUS_STRING_CODEC"));
        if header_size_is_132(&data) {
            let scene = parse_scene(&data, xored)?;
            let rebuilt = rebuild_scene(&scene, translations, "scene")?;
            std::fs::write(output, rebuilt).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        let (header, scenes) = parse_input(&data, scene_key, exe_key)?;
        let names = scene_names(&data, &header);
        let mut encoded: Vec<Vec<u8>> = Vec::with_capacity(scenes.len());
        for (i, scene_bytes) in scenes.iter().enumerate() {
            if scene_bytes.is_empty() {
                encoded.push(Vec::new());
                continue;
            }
            let scene = parse_scene(scene_bytes, xored)
                .map_err(|e| VnforgeError::engine("siglus", format!("scene {i}: {e}")))?;
            let entry = entry_name_for(i, &names);
            let rebuilt = rebuild_scene(&scene, translations, &entry)?;
            encoded.push(encode_chunk(&header, &rebuilt, scene_key, exe_key)?);
        }
        // Rebuild the pack: header + name tables + patched scene index (all
        // before scn_data_list_ofs) copied from the source, then the chunks,
        // then the optional original-source archive tail verbatim.
        let refs = read_chunk_refs(&data, &header)?;
        let mut out: Vec<u8> = data[..header.scn_data_ofs].to_vec();
        let mut offset = 0usize;
        for (i, blob) in encoded.iter().enumerate() {
            let at = header.scn_data_index_ofs + i * 8;
            if at + 8 > out.len() {
                return Err(bad(at as u64, "scene index within prefix", "out of bounds"));
            }
            out[at..at + 4].copy_from_slice(&(offset as i32).to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&(blob.len() as i32).to_le_bytes());
            out.resize(header.scn_data_ofs + offset + blob.len(), 0);
            out[header.scn_data_ofs + offset..header.scn_data_ofs + offset + blob.len()]
                .copy_from_slice(blob);
            offset += blob.len();
        }
        if header.original_source_header_size > 0 {
            if let Some(last) = refs.last() {
                let tail_at = last.offset + last.size;
                if tail_at <= data.len() {
                    out.extend_from_slice(&data[tail_at..]);
                }
            }
        }
        std::fs::write(output, out).map_err(|e| VnforgeError::io(output, e))?;
        Ok(())
    }
}

fn push_scene_lines(scene: &Scene, entry: &str, out: &mut Vec<TextEntry>) -> Result<()> {
    for line in scene_lines(scene) {
        let Some(text) = scene.get_string(line.str_id) else {
            continue;
        };
        if text.is_empty() {
            continue;
        }
        out.push(TextEntry {
            id: format!("{entry}:{:#x}", line.pc),
            source: text,
            context: Some(format!(
                "CD_{} string #{} in {entry} (pc {:#x})",
                if line.is_text { "TEXT" } else { "NAME" },
                line.str_id,
                line.pc
            )),
            encoding: TextEncoding::Utf16Le,
        });
    }
    Ok(())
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
    fn extracts_text_from_easy_link_pack() {
        let entries = SiglusAdapter.extract_text(&fixture("scene.pck")).unwrap();
        assert!(entries
            .iter()
            .any(|e| e.context.as_deref().unwrap_or("").contains("TEXT")));
        assert!(entries
            .iter()
            .any(|e| e.context.as_deref().unwrap_or("").contains("NAME")));
        assert!(entries.iter().any(|e| e.source.contains('\u{30B9}')));
    }

    #[test]
    fn compressed_pack_decodes_with_easy_angou() {
        let entries = SiglusAdapter
            .extract_text(&fixture("scene_compressed.pck"))
            .unwrap();
        assert!(!entries.is_empty());
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["scene.pck", "scene_compressed.pck", "scene_single.ss"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.bin");
            SiglusAdapter
                .repack(&fixture(name), &TranslationMap::new(), &out)
                .unwrap();
            assert_eq!(
                std::fs::read(fixture(name)).unwrap(),
                std::fs::read(out).unwrap(),
                "{name} roundtrip"
            );
        }
    }

    #[test]
    fn translated_repack_is_loadable_and_translated() {
        let entries = SiglusAdapter.extract_text(&fixture("scene.pck")).unwrap();
        let mut map = TranslationMap::new();
        for entry in &entries {
            map.insert(entry.id.clone(), format!("ES·{}", entry.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pck");
        SiglusAdapter
            .repack(&fixture("scene.pck"), &map, &out)
            .unwrap();
        let entries2 = SiglusAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            assert_eq!(b.source, format!("ES·{}", a.source), "id {}", a.id);
        }
    }

    #[test]
    fn lzss_roundtrip_including_overlapping_matches() {
        let payload: Vec<u8> = b"abababab".repeat(4);
        let packed = lzss_pack(&payload);
        assert_eq!(lzss_unpack(&packed).unwrap(), payload);
        let random: Vec<u8> = (0..4096u32).map(|i| (i * 31 % 253) as u8).collect();
        let packed = lzss_pack(&random);
        assert_eq!(lzss_unpack(&packed).unwrap(), random);
    }

    #[test]
    fn translated_compressed_repack_is_loadable() {
        let entries = SiglusAdapter
            .extract_text(&fixture("scene_compressed.pck"))
            .unwrap();
        let mut map = TranslationMap::new();
        for entry in &entries {
            map.insert(entry.id.clone(), format!("ES·{}", entry.source));
        }
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("out.pck");
        SiglusAdapter
            .repack(&fixture("scene_compressed.pck"), &map, &out)
            .unwrap();
        let entries2 = SiglusAdapter.extract_text(&out).unwrap();
        assert_eq!(entries.len(), entries2.len());
        for (a, b) in entries.iter().zip(entries2.iter()) {
            assert_eq!(b.source, format!("ES·{}", a.source), "id {}", a.id);
        }
    }

    #[test]
    fn corrupt_scene_errors_typed() {
        let mut data = std::fs::read(fixture("scene_single.ss")).unwrap();
        data[0] = 0; // header_size 0 ≠ 132
        let err = parse_scene(&data, true).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn scene_key_matches_reference_head() {
        // Embedded table must equal the reference SCENE_KEY head/tail bytes.
        assert_eq!(SCENE_KEY[0], 0x70);
        assert_eq!(SCENE_KEY[1], 0xF8);
        assert_eq!(SCENE_KEY[255], 0xBF);
    }
}
