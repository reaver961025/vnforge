//! DDSystem engine adapter: `DDP2`/`DDP3` archives + HXB script text layer.
//!
//! Port of Cosetto/DDSystem `ddp.py` (containers, DDP-LZSS, hxb crypto) and
//! `hxb.py` (script text export/import with pointer relocation).
//!
//! ```text
//! DDP2: "DDP2" + count u32 + data_offset u32 + pad to 0x20 +
//!       count x {offset u32, uncomprlen u32, comprlen u32, unk u32} +
//!       data (comprlen != 0 -> DDP-LZSS) + u32 total file size.
//!       Entries unnamed: "%08d" + sniffed extension.
//! DDP3: "DDP3" + block_count u32 + data_offset u32 + pad to 0x20 +
//!       blocks x {pack_size u32, pack_offset u32}; each pack: entries
//!       {u8 entry_len, offset u32, uncomprlen u32, comprlen u32, unk u32,
//!       cp932 name (entry_len - 17 bytes, NUL padded)} until the pack size
//!       is consumed; data; u32 total file size.
//! HXB :  "DDSxHXB\0" (or DDWuHXB/DDSxSpt) + u24be length at 8..10 + 5
//!       unknown bytes + instructions from 0x10; body XOR-encrypted from
//!       0x10 to the length with a key derived from the length field.
//! ```
//! HXB text: script calls `03 0D <sid> FF` carry argument lists
//! (`01 00 <cp932> 00` items); sid 0x35 = dialogue [voice, name, message],
//! 0x36 = choices, 0x32 = name set. Import splices replacements, relocates
//! the 3-byte big-endian pointers, and updates the length field — the
//! reference leaves the length update commented out, which corrupts the
//! decryption tail for grown scripts, so we apply it (documented fix).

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

// ------------------------------------------------------------- DDP LZSS

/// ddp.py ddp_uncompress, ported verbatim (offset/distance semantics).
fn ddp_uncompress(compressed: &[u8], uncompressed_len: usize) -> Result<Vec<u8>> {
    let mut out = vec![0u8; uncompressed_len];
    let mut written = 0usize;
    let mut cur = 0usize;
    while written < uncompressed_len && cur < compressed.len() {
        let flag = compressed[cur];
        cur += 1;
        #[allow(unused_assignments)] // flag-dependent branches reassign
        let mut copy_len = 0usize;
        let mut offset = 0usize;

        if flag < 0x1D {
            copy_len = flag as usize + 1;
        } else if flag == 0x1D {
            copy_len = *compressed
                .get(cur)
                .ok_or_else(|| bad(cur as u64, "len byte", "EOF"))? as usize
                + 0x1E;
            cur += 1;
        } else if flag == 0x1E {
            let s = compressed
                .get(cur..cur + 2)
                .ok_or_else(|| bad(cur as u64, "len u16", "EOF"))?;
            copy_len = (((s[0] as usize) << 8) | s[1] as usize) + 0x11E;
            cur += 2;
        } else if flag == 0x1F {
            let s = compressed
                .get(cur..cur + 4)
                .ok_or_else(|| bad(cur as u64, "len u32", "EOF"))?;
            copy_len = (s[0] as usize) << 24
                | (s[1] as usize) << 16
                | (s[2] as usize) << 8
                | s[3] as usize;
            cur += 4;
        } else if flag < 0x80 {
            if flag & 0x60 == 0x20 {
                copy_len = (flag & 3) as usize;
                offset = ((flag >> 2) & 7) as usize;
            } else if flag & 0x60 == 0x40 {
                copy_len = (flag & 0x1F) as usize + 4;
                offset = *compressed
                    .get(cur)
                    .ok_or_else(|| bad(cur as u64, "offset byte", "EOF"))?
                    as usize;
                cur += 1;
            } else {
                let s = compressed
                    .get(cur..cur + 2)
                    .ok_or_else(|| bad(cur as u64, "offset pair", "EOF"))?;
                offset = (((flag & 0x1F) as usize) << 8) | s[0] as usize;
                cur += 1;
                let flag2 = s[1];
                if flag2 == 0xFE {
                    let t = compressed
                        .get(cur..cur + 2)
                        .ok_or_else(|| bad(cur as u64, "len u16", "EOF"))?;
                    copy_len = (((t[0] as usize) << 8) | t[1] as usize) + 0x102;
                    cur += 2;
                } else if flag2 == 0xFF {
                    let t = compressed
                        .get(cur..cur + 4)
                        .ok_or_else(|| bad(cur as u64, "len u32", "EOF"))?;
                    copy_len = (t[0] as usize) << 24
                        | (t[1] as usize) << 16
                        | (t[2] as usize) << 8
                        | t[3] as usize;
                    cur += 4;
                } else {
                    copy_len = flag2 as usize + 4;
                }
            }
            offset += 1;
            copy_len += 3;
        } else {
            copy_len = ((flag >> 5) & 3) as usize;
            let s = compressed
                .get(cur..cur + 1)
                .ok_or_else(|| bad(cur as u64, "offset byte", "EOF"))?;
            offset = (((flag & 0x1F) as usize) << 8) | s[0] as usize;
            cur += 1;
            offset += 1;
            copy_len += 3;
        }

        if offset > 0 {
            for _ in 0..copy_len {
                if written >= uncompressed_len {
                    break;
                }
                let src = written
                    .checked_sub(offset)
                    .ok_or_else(|| bad(cur as u64, "back-reference within output", "underflow"))?;
                let b = *out.get(src).ok_or_else(|| {
                    bad(cur as u64, "back-reference within output", "out of bounds")
                })?;
                out[written] = b;
                written += 1;
            }
        } else {
            for _ in 0..copy_len {
                let &b = compressed
                    .get(cur)
                    .ok_or_else(|| bad(cur as u64, "literal byte", "EOF"))?;
                if written >= uncompressed_len {
                    break;
                }
                out[written] = b;
                written += 1;
                cur += 1;
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------- HXB crypto

fn hxb_crypto(data: &mut [u8]) {
    if data.len() < 0x10 {
        return;
    }
    let seed = ((data[8] as u32) << 16) | ((data[9] as u32) << 8) | data[10] as u32;
    let key = (((seed << 5) ^ 0xA5).wrapping_mul(seed.wrapping_add(0x6F349))) ^ 0x34A9_B129;
    let key_bits = key.to_le_bytes();
    let limit = data.len().min(seed as usize);
    for (i, b) in data.iter_mut().enumerate().take(limit).skip(0x10) {
        *b ^= key_bits[i % 4];
    }
}

// ------------------------------------------------------------- HXB script

/// ddsys_code operand formats: op -> nibble-packed handler list (LSB first).
fn ddsys_code(op: u8) -> Option<u32> {
    Some(match op {
        0x00 | 0x05 | 0x07 | 0x09 | 0x0B | 0x19 | 0x1A | 0x1B | 0x1D | 0x23 | 0x24 | 0x25
        | 0x33 | 0x3C | 0x40 | 0x4F | 0x5C => 0x1,
        0x02 => 0x43,
        0x03 => 0x31,
        0x06 => 0x3112,
        0x0F | 0x31 | 0x48 | 0x63 => 0x7,
        0x10 => 0x7121,
        0x11 => 0x12121,
        0x12 | 0x60 => 0x71,
        0x0E | 0x15 => 0x77,
        0x16 => 0x777,
        0x17 => 0x72111,
        0x26 | 0x27 => 0x41,
        0x28 => 0x441,
        0x29 => 0x4,
        0x2A => 0x51,
        0x2C | 0x2D | 0x59 => 0x1121,
        0x2E => 0x121,
        0x32 => 0x712,
        0x36 => 0x61,
        0x0D | 0x14 | 0x18 | 0x2F | 0x3A | 0x3B | 0x44 | 0x4B | 0x4C | 0x5F => 0x111,
        0x45 => 0x211,
        0x4D => 0x222,
        0x55 => 0x1112,
        0x41 | 0x58 | 0x64 => 0x12,
        0x42 | 0x53 | 0x5E => 0x22,
        0x01 | 0x04 | 0x0C | 0x1C | 0x1F | 0x35 | 0x38 | 0x43 | 0x46 | 0x47 | 0x49 | 0x4A
        | 0x4E | 0x50 => 0x11,
        0x13 | 0x3E | 0x52 | 0x54 | 0x56 | 0x5A | 0x61 | 0x65 => 0x21,
        0x08 | 0x2B | 0x34 | 0x37 | 0x3D | 0x57 | 0x62 => 0x2,
        0x5B => 0x711,
        _ => return None,
    })
}

#[derive(Debug, Clone)]
struct HxbString {
    offset: usize,
    length: usize,
    text: String,
    script_id: u16,
    inst_offset: usize,
    /// Argument index within the instruction's string list.
    arg: usize,
    /// clean_string decomposition (leading 0x80, trailing @word+ markers).
    prefix: Vec<u8>,
    suffix: Vec<u8>,
}

#[derive(Debug, Default)]
struct HxbParse {
    strings: Vec<HxbString>,
    /// Offsets of 3-byte big-endian pointers.
    pointers: Vec<usize>,
}

/// ddsys_exp: skip one expression (terminator 0xFF).
fn ddsys_exp(data: &[u8], pos: &mut usize) -> Result<()> {
    loop {
        let &a = data
            .get(*pos)
            .ok_or_else(|| bad(*pos as u64, "expression byte", "EOF"))?;
        *pos += 1;
        if a == 0xFF {
            return Ok(());
        }
        if a >= 0x40 {
            continue;
        }
        let mut n = (a & 0xF) as i32;
        if a & 0x30 != 0 {
            n -= 0xD;
        } else {
            n -= 0xC;
            if n == 3 {
                n += 1;
            }
        }
        if n > 0 {
            *pos += n as usize;
        }
    }
}

/// ddsys_print_str: one string argument (0x00 prefix -> read to NUL;
/// bytes >= 0x20 form an inline string). Only cp932-decodable runs become
/// strings (matching the reference's UnicodeDecodeError skip).
fn ddsys_print_str(
    data: &[u8],
    pos: &mut usize,
    out: &mut HxbParse,
    script_id: u16,
    inst_offset: usize,
) -> Result<()> {
    let &a = data
        .get(*pos)
        .ok_or_else(|| bad(*pos as u64, "string argument", "EOF"))?;
    *pos += 1;
    // Reference: `0 < a < 0x20` — a 0x00 byte is the string prefix, not a
    // control code.
    if (1..0x20).contains(&a) {
        if a < 6 {
            *pos += 1;
        } else if a < 0xC {
            *pos += 2;
        } else {
            ddsys_exp(data, pos)?;
        }
        return Ok(());
    }
    let start = *pos - 1;
    let mut buf = Vec::new();
    if a != 0 {
        buf.push(a);
    }
    loop {
        let &c = data
            .get(*pos)
            .ok_or_else(|| bad(*pos as u64, "string terminator", "EOF"))?;
        *pos += 1;
        if c == 0 {
            break;
        }
        buf.push(c);
    }
    let decoded = TextEncoding::ShiftJis.decode(&buf);
    // The reference decodes strictly and skips undecodable runs (voice ids
    // start with a lone 0x80, which WHATWG shift_jis maps to U+0080 instead
    // of failing). 0x80 is not a valid cp932 lead or single byte, and the
    // decode/encode round trip catches other invalid runs.
    if buf.is_empty()
        || buf.first() == Some(&0x80)
        || TextEncoding::ShiftJis.encode(&decoded) != buf
    {
        return Ok(());
    }
    let (text, prefix, suffix) = clean_string(&decoded);
    out.strings.push(HxbString {
        offset: start,
        length: *pos - start,
        text,
        script_id,
        inst_offset,
        arg: 0, // fixed up by the caller
        prefix: TextEncoding::ShiftJis.encode(&prefix),
        suffix: TextEncoding::ShiftJis.encode(&suffix),
    });
    Ok(())
}

/// hxb.py clean_string: strip a leading \x80 and trailing @Word+ markers.
fn clean_string(text: &str) -> (String, String, String) {
    let mut prefix = String::new();
    let mut body = text.to_string();
    if let Some(rest) = body.strip_prefix('\u{80}') {
        prefix = "\u{80}".to_string();
        body = rest.to_string();
    }
    let mut suffix = String::new();
    let mut end = body.len();
    let bytes = body.as_bytes();
    while end > 0 && bytes[end - 1].is_ascii_alphabetic() {
        // walk back a full @Word group
        let mut start = end;
        while start > 0 && bytes[start - 1].is_ascii_alphabetic() {
            start -= 1;
        }
        if start > 0 && bytes[start - 1] == b'@' {
            start -= 1;
        } else {
            break;
        }
        end = start;
    }
    if end < body.len() {
        suffix = body[end..].to_string();
        body.truncate(end);
    }
    (body, prefix, suffix)
}

fn parse_hxb(data: &[u8]) -> Result<HxbParse> {
    let magic = data
        .get(..8)
        .ok_or_else(|| bad(0, "HXB magic", "short file"))?;
    let magic_str = String::from_utf8_lossy(magic);
    if !["DDSxHXB", "DDSxSpt", "DDWuHXB"].contains(&magic_str.trim_end_matches('\0')) {
        return Err(bad(0, "DDSxHXB / DDSxSpt / DDWuHXB", &magic_str));
    }
    let mut out = HxbParse::default();
    let mut pos = 0x10usize;
    while pos < data.len() {
        let inst_offset = pos;
        let &op = data
            .get(pos)
            .ok_or_else(|| bad(pos as u64, "opcode", "EOF"))?;
        pos += 1;
        let mut script_id = 0u16;
        if op == 0x03 {
            if let Some(&p0) = data.get(pos) {
                if p0 == 0x0D {
                    script_id = data.get(pos + 1).copied().unwrap_or(0) as u16;
                } else if p0 == 0x0E {
                    script_id = ((data.get(pos + 1).copied().unwrap_or(0) as u16) << 8)
                        | data.get(pos + 2).copied().unwrap_or(0) as u16;
                }
            }
        }
        let Some(fmt) = ddsys_code(op) else {
            continue;
        };
        let mut fmt = fmt;
        while fmt > 0 {
            let nibble = fmt & 0xF;
            fmt >>= 4;
            match nibble {
                1 => ddsys_exp(data, &mut pos)?,
                2 => {
                    let arg = out.strings.len();
                    ddsys_print_str(data, &mut pos, &mut out, script_id, inst_offset)?;
                    if out.strings.len() > arg {
                        out.strings.last_mut().expect("just pushed").arg = arg;
                    }
                }
                3 => loop {
                    let &a = data
                        .get(pos)
                        .ok_or_else(|| bad(pos as u64, "argument list", "EOF"))?;
                    if a == 0 {
                        pos += 1;
                        break;
                    }
                    pos += 1;
                    if a == 1 {
                        let arg = out.strings.len();
                        ddsys_print_str(data, &mut pos, &mut out, script_id, inst_offset)?;
                        if out.strings.len() > arg {
                            out.strings.last_mut().expect("just pushed").arg = arg;
                        }
                    } else if a == 2 {
                        ddsys_exp(data, &mut pos)?;
                    }
                },
                4 => {
                    if data.get(pos + 3).is_some() {
                        out.pointers.push(pos);
                    }
                    pos = pos
                        .checked_add(3)
                        .ok_or_else(|| bad(pos as u64, "pointer", "overflow"))?;
                }
                5 => {
                    let s = data
                        .get(pos..pos + 2)
                        .ok_or_else(|| bad(pos as u64, "pointer count", "EOF"))?;
                    let count = ((s[0] as usize) << 8) | s[1] as usize;
                    pos += 2;
                    for _ in 0..count {
                        if data.get(pos + 3).is_some() {
                            out.pointers.push(pos);
                        }
                        pos = pos
                            .checked_add(3)
                            .ok_or_else(|| bad(pos as u64, "pointer", "overflow"))?;
                    }
                }
                6 => {
                    let &a = data
                        .get(pos)
                        .ok_or_else(|| bad(pos as u64, "conditional", "EOF"))?;
                    pos += 1;
                    if a != 0 {
                        let arg = out.strings.len();
                        ddsys_print_str(data, &mut pos, &mut out, script_id, inst_offset)?;
                        if out.strings.len() > arg {
                            out.strings.last_mut().expect("just pushed").arg = arg;
                        }
                    } else {
                        ddsys_exp(data, &mut pos)?;
                    }
                }
                7 => {
                    for _ in 0..4 {
                        ddsys_exp(data, &mut pos)?;
                    }
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

/// hxb.py process_export selection: strings of calls 0x32/0x35/0x36.
fn hxb_is_translatable(s: &HxbString) -> bool {
    matches!(s.script_id, 0x32 | 0x35 | 0x36)
}

/// Splice translated strings + relocate pointers (process_import), and
/// update the u24be length field (the reference's commented-out fix).
fn repack_hxb(decrypted: &[u8], translations: &TranslationMap, prefix: &str) -> Result<Vec<u8>> {
    let parsed = parse_hxb(decrypted)?;
    // Replacements in file order.
    let mut replacements: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    for s in &parsed.strings {
        if !hxb_is_translatable(s) {
            continue;
        }
        let id = format!("{prefix}#{}:{}", s.inst_offset, s.arg);
        if let Some(new_text) = translations.get(&id) {
            if new_text.is_empty() {
                continue;
            }
            let (cow, _enc, had_errors) = encoding_rs::SHIFT_JIS.encode(new_text);
            if had_errors {
                return Err(VnforgeError::engine(
                    "ddsystem",
                    format!("translation is not representable in cp932: {new_text:?}"),
                ));
            }
            let mut bytes = s.prefix.clone();
            bytes.extend_from_slice(&cow);
            bytes.extend_from_slice(&s.suffix);
            bytes.push(0);
            replacements.push((s.offset, s.length, bytes));
        }
    }
    replacements.sort_by_key(|(off, _, _)| *off);
    let mut out: Vec<u8> = Vec::with_capacity(decrypted.len());
    let mut reloc: Vec<(usize, i64)> = Vec::new(); // (old end offset, delta)
    let mut cur = 0usize;
    let mut delta: i64 = 0;
    for (off, len, bytes) in &replacements {
        if *off < cur {
            return Err(VnforgeError::engine(
                "ddsystem",
                "overlapping string replacements",
            ));
        }
        out.extend_from_slice(&decrypted[cur..*off]);
        out.extend_from_slice(bytes);
        cur = off + len;
        delta += bytes.len() as i64 - *len as i64;
        reloc.push((cur, delta));
    }
    out.extend_from_slice(&decrypted[cur..]);
    let new_addr = |old: usize| -> usize {
        let mut d = 0i64;
        for (end, delta) in &reloc {
            if old >= *end {
                d = *delta;
            } else {
                break;
            }
        }
        (old as i64 + d).max(0) as usize
    };
    for &ptr in &parsed.pointers {
        let old_target = ((decrypted[ptr] as usize) << 16)
            | ((decrypted[ptr + 1] as usize) << 8)
            | decrypted[ptr + 2] as usize;
        let new_target = new_addr(old_target);
        let new_ptr = new_addr(ptr);
        if new_ptr + 3 > out.len() {
            continue;
        }
        out[new_ptr] = (new_target >> 16) as u8;
        out[new_ptr + 1] = (new_target >> 8) as u8;
        out[new_ptr + 2] = new_target as u8;
    }
    // Update the u24be length field so the decryption covers the new body.
    let total = out.len();
    out[8] = (total >> 16) as u8;
    out[9] = (total >> 8) as u8;
    out[10] = total as u8;
    hxb_crypto(&mut out);
    Ok(out)
}

// ------------------------------------------------------------- containers

#[derive(Debug, Clone)]
struct DdpEntry {
    name: String,
    offset: u64,
    uncompressed_len: u32,
    compressed_len: u32,
}

#[derive(Debug)]
struct DdpArc {
    version: u8, // 2 | 3
    entries: Vec<DdpEntry>,
    /// DDP3: (pack_size, pack_offset) per block.
    blocks: Vec<(u32, u32)>,
}

fn sniff_ext(data: &[u8]) -> &'static str {
    if data.len() >= 8 && (&data[..7] == b"DDWuHXB" || &data[..7] == b"DDSxHXB") {
        ".hxb"
    } else if data.starts_with(b"BM") {
        ".bmp"
    } else if data.starts_with(b"\x89PNG") {
        ".png"
    } else if data.len() >= 3 && &data[..2] == b"\x00\x00" && (data[2] == 0x0A || data[2] == 0x02) {
        ".tga"
    } else {
        ".bin"
    }
}

fn entry_blob<'a>(data: &'a [u8], e: &DdpEntry) -> Result<&'a [u8]> {
    // Stored size: comprlen for compressed entries, uncomprlen when raw.
    let stored = if e.compressed_len != 0 {
        e.compressed_len
    } else {
        e.uncompressed_len
    } as u64;
    let end = e
        .offset
        .checked_add(stored)
        .ok_or_else(|| VnforgeError::engine("ddsystem", "entry size overflow"))?;
    data.get(e.offset as usize..end as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))
}

/// Decoded (decompressed, HXB-decrypted) entry bytes.
fn decode_entry(data: &[u8], e: &DdpEntry) -> Result<Vec<u8>> {
    let stored = entry_blob(data, e)?;
    let plain = if e.compressed_len != 0 {
        ddp_uncompress(stored, e.uncompressed_len as usize)?
    } else {
        stored.to_vec()
    };
    if sniff_ext(&plain) == ".hxb" {
        let mut buf = plain;
        hxb_crypto(&mut buf);
        return Ok(buf);
    }
    Ok(plain)
}

fn parse_ddp(data: &[u8]) -> Result<DdpArc> {
    if data.len() < 0x20 {
        return Err(bad(0, "DDP header", "short file"));
    }
    let version = match &data[..4] {
        b"DDP2" => 2,
        b"DDP3" => 3,
        _ => return Err(bad(0, "DDP2 or DDP3", "other bytes")),
    };
    let count = le32(data, 4)? as usize;
    if count == 0 || count > 100_000 {
        return Err(bad(4, "sane count", &count.to_string()));
    }
    let data_offset = le32(data, 8)?;
    if data_offset < 0x20 || data_offset as usize > data.len() {
        return Err(bad(8, "data offset within file", &data_offset.to_string()));
    }
    let _ = data_offset; // validated; the entry offsets are absolute
    let mut entries = Vec::new();
    let mut blocks = Vec::new();
    if version == 2 {
        for i in 0..count {
            let at = 0x20 + 16 * i;
            let offset = le32(data, at)? as u64;
            let uncomprlen = le32(data, at + 4)?;
            let comprlen = le32(data, at + 8)?;
            let stored = if comprlen != 0 { comprlen } else { uncomprlen } as u64;
            let end = offset
                .checked_add(stored)
                .ok_or_else(|| VnforgeError::engine("ddsystem", "entry size overflow"))?;
            if end > data.len() as u64 {
                return Err(bad(at as u64, "entry within file", "out of bounds"));
            }
            entries.push(DdpEntry {
                name: format!("{i:08}"),
                offset,
                uncompressed_len: uncomprlen,
                compressed_len: comprlen,
            });
        }
    } else {
        for i in 0..count {
            let at = 0x20 + 8 * i;
            let pack_size = le32(data, at)?;
            let pack_offset = le32(data, at + 4)?;
            if pack_offset as usize >= data.len() {
                return Err(bad(at as u64, "pack within file", "out of bounds"));
            }
            blocks.push((pack_size, pack_offset));
        }
        for (pack_size, pack_offset) in &blocks {
            if *pack_size == 0 {
                continue;
            }
            let mut pos = *pack_offset as usize;
            let mut getsize = 0u32;
            while getsize < pack_size.saturating_sub(1) {
                let at = pos;
                let entry_len = *data
                    .get(at)
                    .ok_or_else(|| bad(at as u64, "entry length", "EOF"))?
                    as usize;
                if entry_len < 17 {
                    return Err(bad(at as u64, "entry length >= 17", &entry_len.to_string()));
                }
                let offset = le32(data, at + 1)? as u64;
                let uncomprlen = le32(data, at + 5)?;
                let comprlen = le32(data, at + 9)?;
                let name_len = entry_len - 17;
                let name_bytes = data
                    .get(at + 17..at + 17 + name_len)
                    .ok_or_else(|| bad(at as u64, "entry name", "EOF"))?;
                let nul = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                let name = TextEncoding::ShiftJis.decode(&name_bytes[..nul]);
                let stored = if comprlen != 0 { comprlen } else { uncomprlen } as u64;
                let end = offset
                    .checked_add(stored)
                    .ok_or_else(|| VnforgeError::engine("ddsystem", "entry size overflow"))?;
                if end > data.len() as u64 {
                    return Err(bad(at as u64, "entry within file", "out of bounds"));
                }
                entries.push(DdpEntry {
                    name,
                    offset,
                    uncompressed_len: uncomprlen,
                    compressed_len: comprlen,
                });
                pos += entry_len;
                getsize += entry_len as u32;
            }
        }
    }
    if entries.is_empty() {
        return Err(bad(4, "at least one entry", "none parsed"));
    }
    Ok(DdpArc {
        version,
        entries,
        blocks,
    })
}

fn is_hxb_entry(e: &DdpEntry, data: &[u8]) -> bool {
    let stored = match entry_blob(data, e) {
        Ok(s) => s,
        Err(_) => return false,
    };
    stored.len() >= 8 && (&stored[..7] == b"DDWuHXB" || &stored[..7] == b"DDSxHXB")
}

/// Rebuild a DDP archive from stored-form blobs (same version/layout as
/// the original, pack_dd2/pack_dd3 writer discipline; unmodified entries
/// keep their original stored bytes — compressed ones stay compressed).
fn build_ddp(arc: &DdpArc, blobs: &[Vec<u8>]) -> Vec<u8> {
    assert_eq!(blobs.len(), arc.entries.len());
    if arc.version == 2 {
        let mut out = Vec::new();
        out.extend_from_slice(b"DDP2");
        let file_offset_start = 0x20 + 16 * blobs.len();
        out.extend_from_slice(&(blobs.len() as u32).to_le_bytes());
        out.extend_from_slice(&(file_offset_start as u32).to_le_bytes());
        out.resize(0x20, 0);
        let mut offsets = Vec::with_capacity(blobs.len());
        for b in blobs {
            offsets.push(out.len() as u32);
            out.extend_from_slice(b);
        }
        for ((e, b), off) in arc.entries.iter().zip(blobs.iter()).zip(offsets.iter()) {
            let comprlen = if e.compressed_len != 0 {
                b.len() as u32
            } else {
                0
            };
            let uncomprlen = if comprlen != 0 {
                e.uncompressed_len
            } else {
                b.len() as u32
            };
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&uncomprlen.to_le_bytes());
            out.extend_from_slice(&comprlen.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        let total = out.len() + 4;
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out
    } else {
        // Data offsets: sequential after the (16-aligned) pack region.
        let pack_offset = 0x20 + 8 * arc.blocks.len();
        // Split entries per block using the same consumption walk as the
        // parser (entries per block = how many fit before pack_size-1).
        let mut block_entries: Vec<Vec<usize>> = vec![Vec::new(); arc.blocks.len()];
        {
            let mut idx = 0usize;
            for (bi, (pack_size, _)) in arc.blocks.iter().enumerate() {
                if *pack_size == 0 {
                    continue;
                }
                let mut getsize = 0u32;
                while getsize < pack_size.saturating_sub(1) && idx < arc.entries.len() {
                    let name_bytes = TextEncoding::ShiftJis.encode(&arc.entries[idx].name);
                    let entry_len = (17 + name_bytes.len() + 1) as u32;
                    block_entries[bi].push(idx);
                    idx += 1;
                    getsize += entry_len;
                }
            }
        }
        let pack_bytes: usize = block_entries
            .iter()
            .map(|es| {
                es.iter()
                    .map(|&i| {
                        let n = TextEncoding::ShiftJis.encode(&arc.entries[i].name);
                        17 + n.len() + 1
                    })
                    .sum::<usize>()
            })
            .sum();
        let file_offset_start = (pack_offset + pack_bytes + 15) & !15;
        let mut data_offsets = Vec::with_capacity(blobs.len());
        let mut acc = file_offset_start as u32;
        for b in blobs {
            data_offsets.push(acc);
            acc += b.len() as u32;
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"DDP3");
        out.extend_from_slice(&(arc.blocks.len() as u32).to_le_bytes());
        out.extend_from_slice(&(file_offset_start as u32).to_le_bytes());
        out.resize(0x20, 0);
        let mut running_pack = pack_offset as u32;
        for (es, (pack_size, _)) in block_entries.iter().zip(arc.blocks.iter()) {
            let pack_len: usize = es
                .iter()
                .map(|&i| {
                    let n = TextEncoding::ShiftJis.encode(&arc.entries[i].name);
                    17 + n.len() + 1
                })
                .sum();
            out.extend_from_slice(&(pack_len as u32).to_le_bytes());
            out.extend_from_slice(&running_pack.to_le_bytes());
            running_pack += pack_len as u32;
            let _ = pack_size;
        }
        for (bi, es) in block_entries.iter().enumerate() {
            let _ = bi;
            for &i in es {
                let e = &arc.entries[i];
                let b = &blobs[i];
                let name_bytes = TextEncoding::ShiftJis.encode(&e.name);
                let entry_len = 17 + name_bytes.len() + 1;
                let comprlen = if e.compressed_len != 0 {
                    b.len() as u32
                } else {
                    0
                };
                let uncomprlen = if comprlen != 0 {
                    e.uncompressed_len
                } else {
                    b.len() as u32
                };
                out.push(entry_len as u8);
                out.extend_from_slice(&data_offsets[i].to_le_bytes());
                out.extend_from_slice(&uncomprlen.to_le_bytes());
                out.extend_from_slice(&comprlen.to_le_bytes());
                out.extend_from_slice(&0u32.to_le_bytes());
                out.extend_from_slice(&name_bytes);
                out.push(0);
            }
        }
        out.resize(file_offset_start, 0);
        for b in blobs {
            out.extend_from_slice(b);
        }
        let total = out.len() + 4;
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out
    }
}

pub struct DdSystemAdapter;

impl EngineAdapter for DdSystemAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "ddsystem"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::full()
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 4);
        if head.as_slice() == b"DDP2" {
            return Some(Detection::certain(
                "ddsystem",
                vec!["magic `DDP2` at offset 0".into()],
            ));
        } else if head.as_slice() == b"DDP3" {
            return Some(Detection::certain(
                "ddsystem",
                vec!["magic `DDP3` at offset 0".into()],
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
        let arc = parse_ddp(&data)?;
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        let mut names = Vec::new();
        for e in &arc.entries {
            let plain = decode_entry(&data, e)?;
            let name = format!("{}{}", e.name, sniff_ext(&plain));
            write_entry(output_dir, &name, &plain)?;
            files += 1;
            total_bytes += plain.len() as u64;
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
        let arc = parse_ddp(&data)?;
        let mut out = Vec::new();
        for e in &arc.entries {
            if !is_hxb_entry(e, &data) {
                continue;
            }
            let plain = decode_entry(&data, e)?;
            let parsed = parse_hxb(&plain)?;
            let prefix = e.name.clone();
            for s in &parsed.strings {
                if !hxb_is_translatable(s) || s.text.trim().is_empty() {
                    continue;
                }
                out.push(TextEntry {
                    id: format!("{prefix}#{}:{}", s.inst_offset, s.arg),
                    source: s.text.clone(),
                    context: Some(format!("script call {:#06x} arg {}", s.script_id, s.arg)),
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
        let arc = parse_ddp(&data)?;
        // Stored-form blobs: verbatim unless a translated HXB entry.
        let mut blobs = Vec::with_capacity(arc.entries.len());
        for e in &arc.entries {
            let stored = entry_blob(&data, e)?.to_vec();
            if e.compressed_len != 0 {
                blobs.push(stored);
            } else if is_hxb_entry(e, &data) {
                let mut plain = stored.clone();
                hxb_crypto(&mut plain);
                let rebuilt = repack_hxb(&plain, translations, &e.name)?;
                blobs.push(rebuilt);
            } else {
                blobs.push(stored);
            }
        }
        let out = build_ddp(&arc, &blobs);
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
    fn ddp_lzss_roundtrip_against_reference_vectors() {
        // Literal runs + back-references, hand-encoded per ddp.py semantics.
        // "abcabcabcX" via: 3 literals, then match (len 6, dist 3).
        let data = b"abcabcabcX";
        let stream = [
            0x02,
            b'a',
            b'b',
            b'c',                            // flag 2 -> 3 literals
            0x20 | ((3 - 1) << 2) | (6 - 3), // short match: len 6, dist 3
            0x00,
            b'X', // 1 literal
        ];
        assert_eq!(ddp_uncompress(&stream, data.len()).unwrap(), data);
        // error on truncated stream
        assert!(ddp_uncompress(&[0x05], 10).is_err());
    }

    #[test]
    fn parse_and_unpack_ddp2() {
        let dir = tempfile::tempdir().unwrap();
        let rep = DdSystemAdapter
            .unpack(&fixture("ddsystem_ddp2.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert_eq!(rep.entry_names[0], "00000000.hxb");
        // HXB decrypted: the script-call pattern is visible again
        let hxb = std::fs::read(dir.path().join("00000000.hxb")).unwrap();
        assert_eq!(&hxb[..8], b"DDSxHXB\x00");
        assert!(hxb[0x10..].starts_with(&[0x03, 0x0D, 0x32, 0xFF]));
        // compressed entry round-trips through the reference compressor
        let comp = std::fs::read(dir.path().join("00000001.bin")).unwrap();
        assert_eq!(comp, (0..=255u8).collect::<Vec<u8>>().repeat(8));
    }

    #[test]
    fn parse_and_unpack_ddp3() {
        let dir = tempfile::tempdir().unwrap();
        let rep = DdSystemAdapter
            .unpack(&fixture("ddsystem_ddp3.dat"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        assert_eq!(rep.entry_names[0], "script01.hxb");
        assert_eq!(rep.entry_names[1], "ev01.bmp");
        assert_eq!(rep.entry_names[2], "bgm01.tga");
    }

    #[test]
    fn corrupt_magic_errors_typed() {
        let data = std::fs::read(fixture("ddsystem_ddp2.dat")).unwrap();
        let mut bad_data = data.clone();
        bad_data[0] = b'X';
        assert!(matches!(
            parse_ddp(&bad_data),
            Err(VnforgeError::Parse { .. })
        ));
        let mut bad_hxb = std::fs::read(fixture("ddsystem_ddp2.dat")).unwrap();
        // corrupt entry count
        bad_hxb[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            parse_ddp(&bad_hxb),
            Err(VnforgeError::Parse { .. })
        ));
    }

    #[test]
    fn detection_via_registry() {
        let reg = crate::default_registry();
        for name in ["ddsystem_ddp2.dat", "ddsystem_ddp3.dat"] {
            let det = reg.detect(&fixture(name)).unwrap();
            assert_eq!(det.engine, "ddsystem");
            assert_eq!(det.confidence, 1.0);
        }
    }

    #[test]
    fn extract_text_finds_dialogue() {
        let entries = DdSystemAdapter
            .extract_text(&fixture("ddsystem_ddp2.dat"))
            .unwrap();
        let by_text: Vec<&str> = entries.iter().map(|e| e.source.as_str()).collect();
        assert!(by_text.contains(&"春日"), "{by_text:?}");
        assert!(by_text.contains(&"DDシステムのテストセリフです。"));
        assert!(by_text.contains(&"はい"));
        assert!(by_text.contains(&"いいえ"));
        // voice id (0x80-prefixed) is not exported
        assert!(!entries.iter().any(|e| e.source.contains("v_0001")));
        // ids carry inst offset + arg index
        let name_id = entries
            .iter()
            .find(|e| e.source == "DDシステムのテストセリフです。")
            .unwrap();
        assert!(name_id.id.starts_with("00000000#"));
        assert!(name_id.id.ends_with(":2")); // arg 2 = message
    }

    #[test]
    fn roundtrip_empty_is_byte_identical() {
        for name in ["ddsystem_ddp2.dat", "ddsystem_ddp3.dat"] {
            let dir = tempfile::tempdir().unwrap();
            let out = dir.path().join("out.dat");
            DdSystemAdapter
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
        let entries = DdSystemAdapter
            .extract_text(&fixture("ddsystem_ddp3.dat"))
            .unwrap();
        let msg = entries
            .iter()
            .find(|e| e.source == "DDシステムのテストセリフです。")
            .unwrap()
            .id
            .clone();
        let mut map = TranslationMap::new();
        map.insert(msg, "これは翻訳済みのセリフです。".into());
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("new.dat");
        DdSystemAdapter
            .repack(&fixture("ddsystem_ddp3.dat"), &map, &out)
            .unwrap();
        let reloaded = DdSystemAdapter.extract_text(&out).unwrap();
        assert!(reloaded
            .iter()
            .any(|e| e.source == "これは翻訳済みのセリフです。"));
        // untouched strings survive
        assert!(reloaded.iter().any(|e| e.source == "はい"));
        // the length field was updated: decrypt covers the whole body
        let arc = parse_ddp(&std::fs::read(&out).unwrap()).unwrap();
        let plain = decode_entry(&std::fs::read(&out).unwrap(), &arc.entries[0]).unwrap();
        let len_field =
            ((plain[8] as usize) << 16) | ((plain[9] as usize) << 8) | plain[10] as usize;
        assert_eq!(len_field, plain.len());
    }
}
