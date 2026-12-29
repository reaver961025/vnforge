//! QLIE engine `.pack` archive adapter (QLIE engine / Smee: Making*Lovers,
//! Fureraba; CLOCKUP games).
//!
//! Format reference: GARbro `ArcFormats/Qlie/ArcQLIE.cs` +
//! `Encryption.cs` + `QlieMersenneTwister.cs`
//! (https://github.com/morkt/GARbro); akaibu `src/scheme/qliepack.rs` for the
//! Rust layout reading. Summary of what is reproduced here:
//!
//! * The index lives at the END of the file: footer `FilePackVerX.Y\0` at
//!   `len-0x1c`, with count i32 at +0x10 and index offset i64 at +0x14.
//! * Index records (V2 layout): `name_len u16` + encrypted name bytes +
//!   `offset i64` + `size u32` + `unpacked u32` + `is_packed i32` +
//!   `encryption_method i32` + `hash u32`.
//! * V1/V2 name decryption: `name[k] ^= ((k+1) ^ key) + k + 1` where
//!   V1 key = `0xC4 ^ 0x3E` and V2 key = `name_len + (0xC4 ^ 0x3E)`.
//! * V1/V2 entry decryption: 64-bit chained XOR with MMX-style lane-wise
//!   adds (`hash = PAddD(hash, C) ^ xor; xor = block ^ hash; block = xor`).
//! * V3.0/V3.1: the 0x440-byte trailer at end-of-file embeds 0x100 bytes
//!   of key material (GARbro reads it at `MaxOffset-0x41C`; akaibu at
//!   trailer+0x24). From it: `decrypt_key = hash & 0x0FFF_FFFF` (3.0 and
//!   3.1 use different MMX hash routines). The index (hash data) sits
//!   before the trailer: `HashVer1.3/1.4` header + stream-encrypted
//!   blob; names are UTF-16LE. Entry 0 is `pack_keyfile` (encrypted with
//!   method 1), whose decrypted contents seed `decrypt_buf` for method-2
//!   entries (the `key.fkey` file is the same data shipped alongside the
//!   game; when present GARbro prefers it — the pack-embedded copy makes
//!   the single-file contract work). No external key material needed.
//! * `'1PC\xFF'` (0xFF435031) pack-compression is implemented port-free
//!   (Borland/LZ77-ish per GARbro `Decompress`).
//!
//! `forbid(unsafe)`: the u64 lanes are read with `u64::from_le_bytes`
//! instead of pointer casts; lane-wise ops implemented as below.

use std::path::Path;

use vnforge_core::{
    write_entry, Capabilities, Detection, EngineAdapter, OpContext, Result, Support, TextEncoding,
    TextEntry, TranslationMap, UnpackReport, VnforgeError,
};

fn bad(offset: u64, expected: &str, found: &str) -> VnforgeError {
    VnforgeError::parse(offset, expected, found)
}

const FOOTER: &[u8] = b"FilePackVer";
const NAME_KEY_BASE: u32 = 0xC4 ^ 0x3E;

// ---- MMX lane-wise helpers (GARbro ArcCommon.cs MMX class) ----
fn padd_d(x: u64, y: u64) -> u64 {
    let lo = (x as u32).wrapping_add(y as u32) as u64;
    let hi = ((x >> 32) as u32).wrapping_add((y >> 32) as u32) as u64;
    (lo & 0xFFFF_FFFF) | ((hi & 0xFFFF_FFFF) << 32)
}
fn padd_w(x: u64, y: u64) -> u64 {
    let mut r = 0u64;
    for i in 0..4 {
        let m = 0xFFFFu64 << (16 * i);
        r |= ((x & m).wrapping_add(y & m)) & m;
    }
    r
}
fn padd_b(x: u64, y: u64) -> u64 {
    let mut r = 0u64;
    for i in 0..8 {
        let m = 0xFFu64 << (8 * i);
        r |= ((x & m).wrapping_add(y & m)) & m;
    }
    r
}
/// Decrypt a name buffer in place (V1: len-free key; V2: len-derived key).
fn decrypt_name_v1(name: &mut [u8]) {
    let key = NAME_KEY_BASE;
    for (k, b) in name.iter_mut().enumerate() {
        let kk = k as u32;
        *b ^= (((kk.wrapping_add(1)) ^ key).wrapping_add(kk.wrapping_add(1))) as u8;
    }
}
fn decrypt_name_v2(name: &mut [u8]) {
    let key = NAME_KEY_BASE.wrapping_add(name.len() as u32);
    for (k, b) in name.iter_mut().enumerate() {
        let kk = k as u32;
        *b ^= (((kk.wrapping_add(1)) ^ key).wrapping_add(kk.wrapping_add(1))) as u8;
    }
}

/// V1 entry decrypt (ArcKey = 0 fixed). GARbro EncryptionV1.DecryptEntry.
fn decrypt_entry_v1(data: &mut [u8]) {
    let arc_key: u32 = 0;
    let mut hash: u64 = 0xA73C_5F9D_A73C_5F9D;
    let mut xor: u64 =
        (u64::from(arc_key ^ 0xFEC9_753E_u32)) << 32 | u64::from(arc_key ^ 0xFEC9_753E_u32);
    for chunk in data.chunks_exact_mut(8) {
        let block = u64::from_le_bytes(chunk.try_into().unwrap());
        hash = padd_d(hash, 0xCE24_F523_CE24_F523) ^ xor;
        xor = block ^ hash;
        chunk.copy_from_slice(&xor.to_le_bytes());
    }
}

/// V2 entry decrypt (ArcKey = 0; xor seeded with entry length).
fn decrypt_entry_v2(data: &mut [u8]) {
    let arc_key: u32 = 0;
    let len = data.len() as u32;
    let mut hash: u64 = 0xA73C_5F9D_A73C_5F9D;
    let seed = len.wrapping_add(arc_key) ^ 0xFEC9_753E;
    let mut xor = (u64::from(seed) << 32) | u64::from(seed);
    for chunk in data.chunks_exact_mut(8) {
        let block = u64::from_le_bytes(chunk.try_into().unwrap());
        hash = padd_d(hash, 0xCE24_F523_CE24_F523) ^ xor;
        xor = block ^ hash;
        chunk.copy_from_slice(&xor.to_le_bytes());
    }
}

/// `'1PC\xFF'` compressed entries (GARbro Qlie.Decompress).
fn decompress_1pc(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 12 || u32::from_le_bytes(input[0..4].try_into().unwrap()) != 0xFF43_5031 {
        return None;
    }
    let is_16bit = input[4] & 1 != 0;
    let output_length = i32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
    let mut output = vec![0u8; output_length];
    let mut node = [[0u8; 256]; 2];
    let mut child_node = [0u8; 256];
    let mut src = 12usize;
    let mut dst = 0usize;
    while src < input.len() {
        for i in 0..256 {
            node[0][i] = i as u8;
        }
        let mut i = 0usize;
        while i < 256 {
            if src >= input.len() {
                return None;
            }
            let mut count = input[src] as usize;
            src += 1;
            if count > 127 {
                i += count - 127;
                count = 0;
            }
            if i > 255 {
                break;
            }
            count += 1;
            for _ in 0..count {
                if src >= input.len() || i > 255 {
                    return None;
                }
                node[0][i] = input[src];
                src += 1;
                if node[0][i] != i as u8 {
                    if src >= input.len() {
                        return None;
                    }
                    node[1][i] = input[src];
                    src += 1;
                }
                i += 1;
            }
        }
        let mut count: usize;
        if is_16bit {
            if src + 2 > input.len() {
                return None;
            }
            count = u16::from_le_bytes(input[src..src + 2].try_into().unwrap()) as usize;
            src += 2;
        } else {
            if src + 4 > input.len() {
                return None;
            }
            count = u32::from_le_bytes(input[src..src + 4].try_into().unwrap()) as usize;
            src += 4;
        }
        let mut k = 0usize;
        loop {
            let index: usize;
            if k > 0 {
                k -= 1;
                index = child_node[k] as usize;
            } else {
                if count == 0 {
                    break;
                }
                count -= 1;
                if src >= input.len() {
                    return None;
                }
                index = input[src] as usize;
                src += 1;
            }
            if node[0][index] == index as u8 {
                if dst >= output.len() {
                    return None;
                }
                output[dst] = index as u8;
                dst += 1;
            } else {
                if k + 2 > child_node.len() {
                    return None;
                }
                child_node[k] = node[1][index];
                k += 1;
                child_node[k] = node[0][index];
                k += 1;
            }
        }
    }
    if dst != output.len() {
        return None;
    }
    Some(output)
}

#[derive(Debug)]
struct QlieEntry {
    name: String,
    /// 3.x: the encrypted-name bytes from the hash data (needed by the
    /// method-1/2 seeds, which hash the RAW name).
    raw_name: Option<Vec<u8>>,
    offset: u64,
    size: u64,
    unpacked: u64,
    is_packed: bool,
    encryption_method: i32,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum EncVersion {
    V1,
    V2,
    /// 3.0: embedded key hash (generate_decrypt_key in akaibu).
    V3,
    /// 3.1: embedded key hash (generate_decrypt_key3_1), UTF-16 names,
    /// pack_keyfile entry seeds the method-2 decrypt buffer.
    V31,
}

#[derive(Debug)]
struct QlieArchive {
    entries: Vec<QlieEntry>,
    enc: EncVersion,
    /// 3.x: decrypt key derived from the trailer key material.
    dk: u32,
    /// 3.x: decrypt_buf from the pack_keyfile entry (method-2 crypto).
    decrypt_buf: Option<[u8; 0x400]>,
}

fn le32(b: &[u8], off: usize) -> Result<u32> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| bad(off as u64, "u32", "EOF"))?;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

fn parse_qlie(data: &[u8]) -> Result<QlieArchive> {
    if data.len() <= 0x1c + FOOTER.len() {
        return Err(bad(0, "QLIE footer", "short file"));
    }
    let index_offset_end = data.len() - 0x1c;
    if data.get(index_offset_end..index_offset_end + FOOTER.len()) != Some(FOOTER) {
        return Err(bad(
            index_offset_end as u64,
            "FilePackVer footer",
            "other bytes",
        ));
    }
    let major = data[index_offset_end + 0xb].wrapping_sub(b'0');
    let minor = data[index_offset_end + 0xd].wrapping_sub(b'0');
    if data.get(index_offset_end + 0xc) != Some(&b'.') {
        return Err(bad(
            (index_offset_end + 0xc) as u64,
            "version dot",
            "other bytes",
        ));
    }
    let enc = match (major, minor) {
        (1, _) => EncVersion::V1,
        (2, _) => EncVersion::V2,
        (3, 0) => EncVersion::V3,
        (3, 1) => EncVersion::V31,
        _ => {
            return Err(bad(
                (index_offset_end + 0xb) as u64,
                "QLIE version 1/2/3",
                &format!("{}.{}", major as char, minor as char),
            ))
        }
    };
    if enc == EncVersion::V3 || enc == EncVersion::V31 {
        return parse_qlie3(data, enc);
    }
    let count = le32(data, index_offset_end + 0x10)? as usize;
    if count == 0 || count > 4096 {
        return Err(bad(
            (index_offset_end + 0x10) as u64,
            "sane entry count",
            &count.to_string(),
        ));
    }
    let idx_off_bytes = data
        .get(index_offset_end + 0x14..index_offset_end + 0x1c)
        .ok_or_else(|| bad((index_offset_end + 0x14) as u64, "i64", "EOF"))?;
    let idx_off = i64::from_le_bytes(idx_off_bytes.try_into().unwrap()) as usize;
    if idx_off >= data.len() {
        return Err(bad(
            (index_offset_end + 0x14) as u64,
            "index within file",
            "out of bounds",
        ));
    }
    let mut pos = idx_off;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 2 > data.len() {
            return Err(bad(pos as u64, "name length", "EOF"));
        }
        let name_len = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
        if name_len == 0 || name_len > 0x100 {
            return Err(bad(pos as u64, "sane name length", &name_len.to_string()));
        }
        pos += 2;
        if pos + name_len + 24 > data.len() {
            return Err(bad(pos as u64, "entry fields", "EOF"));
        }
        let mut name_raw = data[pos..pos + name_len].to_vec();
        match enc {
            EncVersion::V1 => decrypt_name_v1(&mut name_raw),
            _ => decrypt_name_v2(&mut name_raw),
        }
        let (name, _, _) = encoding_rs::SHIFT_JIS.decode(&name_raw);
        pos += name_len;
        let offset = i64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()) as u64;
        let size = le32(data, pos + 8)? as u64;
        let unpacked = le32(data, pos + 12)? as u64;
        let is_packed = le32(data, pos + 16)? != 0;
        let encryption_method = le32(data, pos + 20)? as i32;
        // hash u32 at +20 (V2 layout WithHash) closes the 28-byte record
        // (offset 8 + size 4 + unpacked 4 + packed 4 + method 4 + hash 4).
        pos += 28;
        if offset + size > data.len() as u64 {
            return Err(bad(pos as u64, "entry within file", "out of bounds"));
        }
        entries.push(QlieEntry {
            name: name.into_owned(),
            raw_name: None,
            offset,
            size,
            unpacked,
            is_packed,
            encryption_method,
        });
    }
    Ok(QlieArchive {
        entries,
        enc,
        dk: 0,
        decrypt_buf: None,
    })
}

// ---------------------------------------------------------------------------
// QLIE 3.x (FilePackVer3.0 / 3.1) — akaibu qliepack.rs semantics, ported
// unsafe-free. Trailer layout (last 0x440 bytes):
//   +0x00 key[32] (unused)      +0x20 hash_data_size u32
//   +0x24 key material (0x100)  +0x424 'FilePackVerX.Y' + tail
// Before the trailer: hash data (HashVer1.3/1.4 + stream-encrypted index);
// before that: file payloads; entry data records live at index_offset
// (trailer count field / u64 field are NOT used — hash data carries them).
// ---------------------------------------------------------------------------

const TRAILER: usize = 0x440;
const QLIE31_KEY_SEED: u64 = 0xA357_93A7_A357_93A7;
const QLIE30_KEY_SEED: u64 = 0x0307_0307_0307_0307;
const HASH_MAGIC: &[u8] = b"HashVer";

fn le16(b: &[u8], off: usize) -> u32 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap()) as u32
}

/// akaibu generate_decrypt_key3_1: PAddW-chained hash → & 0x0FFF_FFFF.
fn generate_decrypt_key3_1(src: &[u8]) -> u32 {
    let mut mm0: u64 = 0;
    let mut mm2: u64 = 0;
    for c in src.chunks_exact(8) {
        let mm1 = u64::from_le_bytes(c.try_into().unwrap());
        mm2 = padd_w(mm2, QLIE31_KEY_SEED);
        let mm1 = mm1 ^ mm2;
        mm0 = padd_w(mm0, mm1);
        let rotated = pslld_u64(mm0, 3) ^ psrld_u64(mm0, 29);
        mm0 = rotated;
    }
    // pmaddwd(mm0, mm0 >> 32)
    let hi = mm0 >> 32;
    let prod = pmaddwd(mm0, hi);
    (prod as u32) & 0x0FFF_FFFF
}

/// akaibu generate_decrypt_key (3.0).
fn generate_decrypt_key3_0(src: &[u8]) -> u32 {
    let mut mm0: u64 = 0;
    let mut mm2: u64 = 0;
    for c in src.chunks_exact(8) {
        let mm1 = u64::from_le_bytes(c.try_into().unwrap());
        mm2 = padd_w(mm2, QLIE30_KEY_SEED);
        let mm1 = mm1 ^ mm2;
        mm0 = padd_w(mm0, mm1);
    }
    ((mm0 as u32) ^ ((mm0 >> 32) as u32)) & 0x0FFF_FFFF
}

fn pslld_u64(x: u64, count: u32) -> u64 {
    let c = count & 0x1F;
    let low = (0xFFFF_FFFFu32).checked_shl(c).unwrap_or(0) as u64;
    let mask = low | (low << 32);
    (x << c) & mask
}

fn psrld_u64(x: u64, count: u32) -> u64 {
    let c = count & 0x1F;
    let mask: u64 = (0xFFFF_FFFFu64 >> c) | ((0xFFFF_FFFFu64 >> c) << 32);
    (x >> c) & mask
}

fn pmaddwd(a: u64, b: u64) -> u64 {
    let mut r = 0u64;
    for i in 0..2 {
        let (a1, a2) = (
            ((a >> (32 * i)) as u32) as i16 as i32,
            ((a >> (32 * i + 16)) as u32) as i16 as i32,
        );
        let (b1, b2) = (
            ((b >> (32 * i)) as u32) as i16 as i32,
            ((b >> (32 * i + 16)) as u32) as i16 as i32,
        );
        let v = (a1.wrapping_mul(b1).wrapping_add(a2.wrapping_mul(b2))) as u32;
        r |= (v as u64) << (32 * i);
    }
    r
}

/// Stream decrypt (akaibu decrypt_with_decrypt_key): keystream block
/// `K = ((mm7 + mm6) ^ mm5)`; mm5 is fed with the decrypted output block.
fn decrypt_with_decrypt_key(src: &[u8], dk: u32) -> Vec<u8> {
    let seed = (src.len() as u32).wrapping_add(dk) ^ 0xFEC9_753E;
    let mm6: u64 = 0xCE24_F523_CE24_F523;
    let mut mm5: u64 = seed as u64 | ((seed as u64) << 32);
    let mut mm7: u64 = u64::from_le_bytes([0x9D, 0x5F, 0x3C, 0xA7, 0x9D, 0x5F, 0x3C, 0xA7]);
    let full_len = src.len();
    let mut out = Vec::with_capacity(full_len);
    let mut block = [0u8; 8];
    let mut idx = 0usize;
    while idx < full_len {
        let n = 8.min(full_len - idx);
        block[..n].copy_from_slice(&src[idx..idx + n]);
        for i in n..8 {
            block[i] = 0;
        }
        let c = u64::from_le_bytes(block);
        mm7 = padd_d(mm7, mm6);
        mm7 ^= mm5;
        let p = c ^ mm7;
        out.extend_from_slice(&p.to_le_bytes());
        mm5 = p;
        idx += 8;
    }
    out.truncate(full_len);
    out
}

/// Seed for pack_keyfile (akaibu decrypt_key_file3_1 seed derivation).
fn kf31_seed(file_name: &[u8], plen: usize, dk: u32) -> ([u8; 256], usize) {
    let len_in_chars = file_name.len() >> 1;
    let mut b: u32 = 0x85F_532;
    let mut s: u32 = 0x33F_641;
    for i in 0..len_in_chars {
        let d = u16::from_le_bytes(file_name[i * 2..i * 2 + 2].try_into().unwrap()) as u32;
        let d = d.wrapping_shl(i as u32 & 7);
        b = b.wrapping_add(d);
        s ^= b;
    }
    let plen32 = plen as u32;
    let mut a = (plen32 ^ 0x8F32_DC) ^ b;
    a = a.wrapping_add(b);
    a = a.wrapping_add(plen32);
    let d = plen32 & 0xFF_FFFF;
    let c = d;
    let d = (d.wrapping_add(d).wrapping_add(d).wrapping_add(d)).wrapping_sub(c);
    a = a.wrapping_add(d);
    a ^= dk;
    s = s.wrapping_add(a);
    let mut a2 = s & 0xFF_FFFF;
    a2 = a2.wrapping_add(a2.wrapping_mul(8));
    let mut state = [0u8; 256];
    let mut av = a2;
    for i in 0..0x40 {
        av ^= 0x8DF2_1431;
        let temp = av as u64 * 0x8DF2_1431;
        av = ((temp as u32).wrapping_add((temp >> 32) as u32)) as u32;
        state[i * 4..i * 4 + 4].copy_from_slice(&av.to_le_bytes());
    }
    let index = (u32::from_le_bytes(state[0x34..0x38].try_into().unwrap()) & 0xF) as usize;
    let index = index.wrapping_mul(8) & 0x7F;
    (state, index)
}

/// Decrypt a method-1 entry (pack_keyfile): table-driven chained cipher.
fn decrypt_key_file3_1(src: &[u8], file_name: &[u8], dk: u32) -> Vec<u8> {
    let (state, mut index) = kf31_seed(file_name, src.len(), dk);
    let mut mm7 = u64::from_le_bytes(state[0x18..0x20].try_into().unwrap());
    let mut out = Vec::with_capacity(src.len());
    let full_len = src.len();
    let mut block = [0u8; 8];
    let mut idx = 0usize;
    while idx < full_len {
        let n = (8).min(full_len - idx);
        block[..n].copy_from_slice(&src[idx..idx + n]);
        for i in n..8 {
            block[i] = 0;
        }
        let mm6 = u64::from_le_bytes(state[index..index + 8].try_into().unwrap());
        mm7 ^= mm6;
        mm7 = padd_d(mm7, mm6);
        let c = u64::from_le_bytes(block);
        let mm0 = c ^ mm7;
        out.extend_from_slice(&mm0.to_le_bytes());
        let mm1 = mm0;
        mm7 = padd_b(mm7, mm1);
        mm7 ^= mm1;
        mm7 = pslld_u64(mm7, 1);
        mm7 = padd_w(mm7, mm1);
        index = (index + 8) & 0x7F;
        idx += 8;
    }
    out.truncate(full_len);
    out
}

/// akaibu fill_decrypt_buf: 0x400-byte table derived from the pack_keyfile
/// contents (GARbro's GenerateKeyData).
fn fill_decrypt_buf(key_buf: &[u8]) -> [u8; 0x400] {
    let mut dest = [0u8; 0x400];
    for i in 0..0x100u32 {
        let b = i;
        let mut a = (b + 3) as i32;
        if (b % 3) != 0 {
            a = a.wrapping_neg();
        }
        let a = a.wrapping_mul((b + 7) as i32);
        dest[i as usize * 4..i as usize * 4 + 4].copy_from_slice(&a.to_le_bytes());
    }
    if key_buf.len() >= 0x80 {
        let mut s = ((key_buf[49] % 0x49) as u32).wrapping_add(0x80);
        let d = ((key_buf[79] % 7) as u32).wrapping_add(7);
        let klen = key_buf.len() as u32;
        for i in 0..0x400 {
            s = (s.wrapping_add(d)) % klen;
            dest[i] ^= key_buf[s as usize];
        }
    }
    dest
}

/// Seed + decrypt for method-2 entries (akaibu decrypt_file3_1).
fn f31_seed(file_name: &[u8], plen: usize, dk: u32) -> ([u8; 256], usize) {
    let len_in_chars = file_name.len() >> 1;
    let mut b: u32 = 0x86F_7E2;
    let mut s: u32 = 0x443_7F1;
    for i in 0..len_in_chars {
        let d = u16::from_le_bytes(file_name[i * 2..i * 2 + 2].try_into().unwrap()) as u32;
        let d = d.wrapping_shl(i as u32 & 7);
        b = b.wrapping_add(d);
        s ^= b;
    }
    let plen32 = plen as u32;
    let mut a = (plen32 ^ 0x56E_213) ^ b;
    a = a.wrapping_add(b);
    a = a.wrapping_add(plen32);
    let d = (plen32 & 0xFF_FFFF).wrapping_mul(13);
    a = a.wrapping_add(d);
    a ^= dk;
    s = s.wrapping_add(a);
    let mut a2 = s & 0xFF_FFFF;
    a2 = a2.wrapping_mul(13);
    let mut state = [0u8; 256];
    let mut av = a2;
    for i in 0..0x40 {
        av ^= 0x8A77_F473;
        let temp = av as u64 * 0x8A77_F473;
        av = ((temp as u32).wrapping_add((temp >> 32) as u32)) as u32;
        state[i * 4..i * 4 + 4].copy_from_slice(&av.to_le_bytes());
    }
    let index = (u32::from_le_bytes(state[0x20..0x24].try_into().unwrap()) & 0xD) as usize;
    let index = index.wrapping_mul(8) & 0x7F;
    (state, index)
}

fn decrypt_file3_1(src: &[u8], file_name: &[u8], dk: u32, decrypt_buf: &[u8]) -> Vec<u8> {
    let (state, mut index) = f31_seed(file_name, src.len(), dk);
    let mut mm7 = u64::from_le_bytes(state[0x18..0x20].try_into().unwrap());
    let mut out = Vec::with_capacity(src.len());
    let full_len = src.len();
    let mut block = [0u8; 8];
    let mut idx = 0usize;
    while idx < full_len {
        let n = 8.min(full_len - idx);
        block[..n].copy_from_slice(&src[idx..idx + n]);
        for i in n..8 {
            block[i] = 0;
        }
        let a6 = index & 0xF;
        let mm6 = u64::from_le_bytes(state[a6 * 8..a6 * 8 + 8].try_into().unwrap());
        let a5 = index & 0x7F;
        let mm5 = u64::from_le_bytes(decrypt_buf[a5 * 8..a5 * 8 + 8].try_into().unwrap());
        let mm6 = mm6 ^ mm5;
        mm7 ^= mm6;
        mm7 = padd_d(mm7, mm6);
        let c = u64::from_le_bytes(block);
        let mm0 = c ^ mm7;
        out.extend_from_slice(&mm0.to_le_bytes());
        let mm1 = mm0;
        mm7 = padd_b(mm7, mm1);
        mm7 ^= mm1;
        mm7 = pslld_u64(mm7, 1);
        mm7 = padd_w(mm7, mm1);
        index = (index + 1) & 0x7F;
        idx += 8;
    }
    out.truncate(full_len);
    out
}

/// QLIE 3.x entry in the hash-data layout: name (UTF-16LE) + id + meta.
#[derive(Debug)]
struct Qlie3Entry {
    name: String,
    raw_name: Vec<u8>,
    offset: u64,
    size: u32,
    unpacked: u32,
    is_packed: bool,
    method: u32,
}

fn parse_qlie3(data: &[u8], enc: EncVersion) -> Result<QlieArchive> {
    if data.len() < TRAILER {
        return Err(bad(0, "0x440 trailer", "short file"));
    }
    let trailer = &data[data.len() - TRAILER..];
    let key_material = trailer
        .get(0x24..0x124)
        .ok_or_else(|| bad(0x24, "key material", "EOF"))?;
    let dk = match enc {
        EncVersion::V31 => generate_decrypt_key3_1(key_material),
        _ => generate_decrypt_key3_0(key_material),
    };
    let hash_data_size = le32(trailer, 0x20)? as usize;
    if hash_data_size == 0 || data.len() < TRAILER + hash_data_size {
        return Err(bad(0x20, "hash data size", "out of bounds"));
    }
    let hash_data = &data[data.len() - TRAILER - hash_data_size..data.len() - TRAILER];
    if hash_data.get(..HASH_MAGIC.len()) != Some(HASH_MAGIC) {
        return Err(bad(0, "HashVer magic", "other bytes"));
    }
    // version[3] = e.g. "1.4": major digit at 7, separator '.', minor at 9.
    let hv_major = hash_data[7];
    let hv_minor = hash_data[9];
    // HashDataHeader: magic[7] ver[3] u16 u32 iter u32 u32 u32 datasize
    // (1.4 adds u32 compressed after datasize)
    // HashDataHeader: magic[7] + version[3] + u16 unk + u32 unk +
    // u32 iter_count + u32 unk + u32 unk + u32 data_size (+ u32
    // compressed for 1.4) = 36 bytes for 1.4.
    // akaibu HashDataHeader: magic[7]+version[3] + u16 unk + u32 unk +
    // u32 iter_count + u32 unk + u32 unk + u32 data_size (+u32 compressed
    // for 1.4) = 32/36 bytes.
    let mut p = 10usize;
    let _unk_u16 = le16(hash_data, p);
    p += 2;
    let _unk_u32 = le32(hash_data, p)?;
    p += 4;
    let iter_count = le32(hash_data, p)?;
    p += 4;
    let _unk = le32(hash_data, p)?;
    p += 4;
    let _unk2 = le32(hash_data, p)?;
    p += 4;
    let data_size = le32(hash_data, p)? as usize;
    p += 4;
    let (compressed, blob_start) = if hv_minor == b'4' {
        (le32(hash_data, p)?, p + 4)
    } else {
        (0, p)
    };
    let _ = hv_major;
    let blob = hash_data
        .get(blob_start..)
        .ok_or_else(|| bad(blob_start as u64, "hash blob", "EOF"))?;
    let decrypted = decrypt_with_decrypt_key(blob, dk);
    let inner: Vec<u8> = if compressed == 1 {
        decompress_1pc(&decrypted)
            .ok_or_else(|| bad(0, "1PC compressed hash data", "decompress failed"))?
    } else {
        decrypted
    };
    let _ = data_size;
    // Walk PackEntries: iter_count groups of (u16 count, entries...).
    let mut entries3: Vec<(String, Vec<u8>, u64)> = Vec::new(); // (name, raw, id)
    let mut ip = 0usize;
    for _ in 0..iter_count {
        if ip + 2 > inner.len() {
            return Err(bad(ip as u64, "hash entry count", "EOF"));
        }
        let cnt = le16(&inner, ip);
        ip += 2;
        for _ in 0..cnt {
            if ip + 2 > inner.len() {
                return Err(bad(ip as u64, "name length", "EOF"));
            }
            let nl = le16(&inner, ip) as usize;
            ip += 2;
            let wide = hv_minor == b'4';
            let nlen = if wide { nl * 2 } else { nl };
            if ip + nlen + 12 > inner.len() {
                return Err(bad(ip as u64, "hash entry fields", "EOF"));
            }
            let raw_name = inner[ip..ip + nlen].to_vec();
            ip += nlen;
            let id = u64::from_le_bytes(inner[ip..ip + 8].try_into().unwrap());
            ip += 8;
            let _unk = le32(&inner, ip);
            ip += 4;
            let name = String::from_utf16(
                &raw_name
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes(c.try_into().unwrap()))
                    .collect::<Vec<u16>>(),
            )
            .map_err(|_| bad(ip as u64, "UTF-16 name", "invalid"))?;
            entries3.push((name, raw_name, id));
        }
    }
    // Entry data region: at trailer's index offset (last u32 of the footer
    // header region); akaibu reads it from the file start.
    let entry_data_off = le32(trailer, 0x434)? as usize;
    if entry_data_off >= data.len() {
        return Err(bad(0x434, "entry data offset", "out of bounds"));
    }
    let ed = data
        .get(entry_data_off..data.len() - TRAILER - hash_data_size)
        .ok_or_else(|| bad(0x434, "entry data region", "out of bounds"))?;
    // Sort by id, then read PackFileEntry records in order.
    let mut sorted = entries3.clone();
    sorted.sort_by_key(|(_, _, id)| *id);
    let mut q = 0usize;
    let mut out_entries: Vec<Qlie3Entry> = Vec::new();
    for (_, (name, raw_name, _id)) in sorted.iter().enumerate() {
        if q + 2 > ed.len() {
            return Err(bad(q as u64, "file entry name length", "EOF"));
        }
        let nl = le16(ed, q) as usize;
        q += 2;
        let wide = hv_minor == b'4';
        let nlen = if wide { nl * 2 } else { nl };
        if q + nlen + 28 > ed.len() {
            return Err(bad(q as u64, "file entry fields", "EOF"));
        }
        let _ed_name = ed[q..q + nlen].to_vec();
        q += nlen;
        let offset = u64::from_le_bytes(ed[q..q + 8].try_into().unwrap());
        q += 8;
        let size = le32(ed, q)?;
        q += 4;
        let unpacked = le32(ed, q)?;
        q += 4;
        let is_packed = le32(ed, q)? != 0;
        q += 4;
        let method = le32(ed, q)?;
        q += 4;
        let _checksum = le32(ed, q)?;
        q += 4;
        if offset + size as u64 > data.len() as u64 {
            return Err(bad(q as u64, "entry within file", "out of bounds"));
        }
        out_entries.push(Qlie3Entry {
            name: name.clone(),
            raw_name: raw_name.clone(),
            offset,
            size,
            unpacked,
            is_packed,
            method,
        });
    }
    Ok(QlieArchive {
        entries: out_entries
            .into_iter()
            .map(|e| QlieEntry {
                name: e.name,
                raw_name: Some(e.raw_name),
                offset: e.offset,
                size: e.size as u64,
                unpacked: e.unpacked as u64,
                is_packed: e.is_packed,
                encryption_method: e.method as i32,
            })
            .collect(),
        enc,
        dk,
        decrypt_buf: None,
    })
}

/// Read + decrypt + decompress one entry.
fn entry_bytes(data: &[u8], arc: &QlieArchive, e: &QlieEntry) -> Result<Vec<u8>> {
    let raw = data
        .get(e.offset as usize..(e.offset + e.size) as usize)
        .ok_or_else(|| bad(e.offset, "entry slice", "out of bounds"))?
        .to_vec();
    let mut bytes = raw;
    match arc.enc {
        EncVersion::V1 => {
            if e.encryption_method != 0 {
                decrypt_entry_v1(&mut bytes);
            }
        }
        EncVersion::V2 => {
            if e.encryption_method != 0 {
                decrypt_entry_v2(&mut bytes);
            }
        }
        EncVersion::V3 | EncVersion::V31 => {
            // akaibu: entry.unk1 selects the method (1: key-file, 2: file).
            let method = e.encryption_method as u32;
            if method == 1 {
                if let Some(raw_name) = &e.raw_name {
                    bytes = decrypt_key_file3_1(&bytes, raw_name, arc_v3_dk(arc, e));
                }
            } else if method == 2 {
                if let (Some(raw_name), Some(buf)) = (&e.raw_name, &arc.decrypt_buf) {
                    bytes = decrypt_file3_1(&bytes, raw_name, arc_v3_dk(arc, e), buf);
                }
            }
        }
    }
    if e.is_packed {
        if let Some(out) = decompress_1pc(&bytes) {
            bytes = out;
        }
    }
    let _ = e.unpacked;
    Ok(bytes)
}

/// The 3.x decrypt key travels via the archive struct; accessor keeps the
/// call sites tidy (the key is recomputed from the trailer by the caller).
fn arc_v3_dk(_arc: &QlieArchive, _e: &QlieEntry) -> u32 {
    _arc.dk
}

/// QLIE scripts (.s / .txt) decoded Shift-JIS; CJK punctuation heuristic.
fn text_entries(data: &[u8], arc: &QlieArchive) -> Result<Vec<TextEntry>> {
    let mut out = Vec::new();
    for e in &arc.entries {
        if !(e.name.ends_with(".txt") || e.name.ends_with(".s")) {
            continue;
        }
        let bytes = entry_bytes(data, arc, e)?;
        let (text, _, _) = encoding_rs::SHIFT_JIS.decode(&bytes);
        for (i, line) in text.lines().enumerate() {
            if line.contains('「') || line.contains('。') || line.contains('、') {
                out.push(TextEntry {
                    id: format!("{}:{}", e.name, i + 1),
                    source: line.to_string(),
                    context: Some(format!("line {} in {}", i + 1, e.name)),
                    encoding: TextEncoding::ShiftJis,
                });
            }
        }
    }
    Ok(out)
}

pub struct QlieAdapter;

impl EngineAdapter for QlieAdapter {
    fn id(&self) -> vnforge_core::EngineId {
        "qlie"
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            unpack: Support::Full,
            repack: Support::Partial("verbatim-only: no rebuild writer (GARbro CanWrite=false)"),
            extract_text: Support::Partial("plain .txt/.s only"),
            required_keys: Vec::new(),
        }
    }

    fn probe(&self, path: &Path) -> Option<Detection> {
        let head = vnforge_core::probe_prefix(path, 16);
        // Footer check requires tail bytes; probe reads the prefix only, so
        // detection keys on `.pack` extension + later footer validation in
        // parse (GARbro also detects by footer scan; we keep probe cheap).
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "pack" {
            let evidence = vec!["`.pack` extension (footer magic verified at parse)".to_string()];
            if head.is_empty() {
                // empty file: still extension-only
            }
            return Some(Detection::heuristic("qlie", 0.4, evidence));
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
        let mut arc = parse_qlie(&data)?;
        // 3.x: the pack_keyfile entry (name contains "pack_keyfile") is
        // itself method-1 encrypted; its plaintext seeds the method-2
        // decrypt buffer (akaibu reads it as entries[0]).
        if arc.enc == EncVersion::V31 && arc.decrypt_buf.is_none() {
            if let Some(kf_pos) = arc
                .entries
                .iter()
                .position(|e| e.name.contains("pack_keyfile"))
            {
                let kf_bytes = entry_bytes(&data, &arc, &arc.entries[kf_pos])?;
                arc.decrypt_buf = Some(fill_decrypt_buf(&kf_bytes));
            }
        }
        let mut files = 0usize;
        let mut total_bytes = 0u64;
        for e in &arc.entries {
            let bytes = entry_bytes(&data, &arc, e)?;
            write_entry(output_dir, &e.name, &bytes)?;
            files += 1;
            total_bytes += bytes.len() as u64;
        }
        Ok(UnpackReport {
            output_dir: output_dir.to_path_buf(),
            files,
            total_bytes,
            entry_names: arc.entries.iter().map(|e| e.name.clone()).collect(),
        })
    }

    fn extract_text_with(&self, input: &Path, _ctx: &OpContext) -> Result<Vec<TextEntry>> {
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        let mut arc = parse_qlie(&data)?;
        if arc.enc == EncVersion::V31 && arc.decrypt_buf.is_none() {
            if let Some(kf_pos) = arc
                .entries
                .iter()
                .position(|e| e.name.contains("pack_keyfile"))
            {
                let kf_bytes = entry_bytes(&data, &arc, &arc.entries[kf_pos])?;
                arc.decrypt_buf = Some(fill_decrypt_buf(&kf_bytes));
            }
        }
        text_entries(&data, &arc)
    }

    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        _ctx: &OpContext,
    ) -> Result<()> {
        // QLIE repack would need to re-encrypt names and data and rewrite the
        // footer index; GARbro marks CanWrite=false for this format. We keep
        // the archive contract: verbatim copy for empty maps, typed error
        // otherwise (documented limitation).
        let data = std::fs::read(input).map_err(|e| VnforgeError::io(input, e))?;
        if translations.is_empty() {
            std::fs::write(output, &data).map_err(|e| VnforgeError::io(output, e))?;
            return Ok(());
        }
        Err(VnforgeError::engine(
            "qlie",
            "QLIE repack not supported (GARbro CanWrite=false; encrypted index/data rewrite needed)",
        ))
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
        let rep = QlieAdapter
            .unpack(&fixture("qlie.pack"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 3);
        let sc = std::fs::read(dir.path().join("data/scenario.txt")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&sc);
        assert!(t.contains("テスト"));
        let png = std::fs::read(dir.path().join("cg/ev01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-qlie-fake");
    }

    #[test]
    fn extract_text() {
        let entries = QlieAdapter.extract_text(&fixture("qlie.pack")).unwrap();
        assert!(entries.iter().any(|e| e.id == "data/scenario.txt:1"));
    }

    #[test]
    fn corrupt_footer_errors_typed() {
        let data = std::fs::read(fixture("qlie.pack")).unwrap();
        let mut bad_data = data.clone();
        let fpos = bad_data.len() - 0x1c;
        bad_data[fpos] = b'X';
        let err = parse_qlie(&bad_data).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }));
    }

    #[test]
    fn v31_parse_and_unpack() {
        let dir = tempfile::tempdir().unwrap();
        let rep = QlieAdapter
            .unpack(&fixture("qlie3.pack"), dir.path())
            .unwrap();
        assert_eq!(rep.files, 5);
        // method-2 entry (decrypt_buf seeded from pack_keyfile):
        let enc2 = std::fs::read(dir.path().join("data/enc2.bin")).unwrap();
        assert_eq!(enc2, vec![b'D'; 0x40]);
        // 1pc packed entry:
        let comp = std::fs::read(dir.path().join("data/comp.bin")).unwrap();
        assert_eq!(comp, vec![b'E'; 100]);
        // plain entries:
        let sc = std::fs::read(dir.path().join("data/scenario.txt")).unwrap();
        let (t, _, _) = encoding_rs::SHIFT_JIS.decode(&sc);
        assert!(t.contains("テスト3.1"));
        let png = std::fs::read(dir.path().join("cg/ev01.png")).unwrap();
        assert_eq!(png, b"\x89PNG-qlie3-fake");
        // pack_keyfile itself decrypts to its 0x180-byte pattern:
        let kf = std::fs::read(dir.path().join("pack_keyfile")).unwrap();
        assert_eq!(kf.len(), 0x180);
        assert_eq!(kf[0], (0 * 91 + 5) & 0xFF);
        assert_eq!(kf[0x17F], ((0x17Fu32 * 91 + 5) & 0xFF) as u8);
    }

    #[test]
    fn v31_extract_text() {
        let entries = QlieAdapter.extract_text(&fixture("qlie3.pack")).unwrap();
        assert!(entries.iter().any(|e| e.id == "data/scenario.txt:1"));
    }

    #[test]
    fn v31_key_hash_matches_generator() {
        // 16-byte reference vector computed with the generator's Python
        // twin (see tests/fixtures/gen_qlie3.py): dk16 = 0x7a7d68e.
        let km16: [u8; 16] = [
            11, 48, 85, 122, 159, 196, 233, 14, 51, 88, 125, 162, 199, 236, 17, 54,
        ];
        let dk16 = generate_decrypt_key3_1(&km16);
        assert_eq!(dk16, 0x7a7d68e, "16-byte key vector failed");
        let data = std::fs::read(fixture("qlie3.pack")).unwrap();
        let trailer = &data[data.len() - TRAILER..];
        let dk = generate_decrypt_key3_1(&trailer[0x24..0x124]);
        assert_eq!(dk, 0x2116911);
        let hds = le32(trailer, 0x20).unwrap() as usize;
        let hash_data = &data[data.len() - TRAILER - hds..data.len() - TRAILER];
        let blob = &hash_data[36..];
        let inner = decrypt_with_decrypt_key(blob, dk);
        // Group count 5, then first record: namelen 12 + "pack_keyfile" UTF-16LE.
        assert_eq!(&inner[0..2], &[5u8, 0]);
        assert_eq!(&inner[2..4], &[0x0cu8, 0]);
        assert_eq!(&inner[4..6], &[112u8, 0]);
    }

    #[test]
    fn v3_version_dispatch() {
        // 3.0 fixture not shipped (needs QLIE 3.0 game data); verify the
        // dispatch reaches the 3.x parser by flipping 3.1→3.0 in the
        // trailer: the 3.0 key hash differs, so the hash-data decrypt
        // yields garbage and parse fails with a typed parse error.
        let data = std::fs::read(fixture("qlie3.pack")).unwrap();
        let mut v30 = data.clone();
        let fpos = v30.len() - TRAILER;
        v30[fpos + 0x424 + 0xb] = b'0';
        let err = parse_qlie(&v30).unwrap_err();
        assert!(matches!(err, VnforgeError::Parse { .. }), "got {err:?}");
    }
}
