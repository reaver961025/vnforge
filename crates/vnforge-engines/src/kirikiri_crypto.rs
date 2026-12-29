//! KiriKiri XP3 per-entry encryption (GARbro `ArcFormats/KiriKiri/
//! CryptAlgorithms.cs` `ICrypt` family, ported unsafe-free).
//!
//! krkr2's engine (`XP3Archive.cpp`) never decrypts anything itself: the
//! `protect` flag (bit 31 of the `info` chunk's first u32) only marks
//! entries as protected, and each game ships its own byte-level cipher
//! applied to the *decompressed* entry stream. GARbro implements ~30
//! such ciphers behind `ICrypt`; they are keyed off the entry's adler32
//! hash (`adlr` chunk) plus per-game constants.
//!
//! vnforge exposes the self-contained subset — schemes whose constants
//! are fully embedded — selected via `VNFORGE_KIRIKIRI_CRYPT`:
//!
//! | name             | GARbro class        | key material                     |
//! |------------------|---------------------|---------------------------------|
//! | `fate`           | FateCrypt           | 0x36 XOR + 2 patch offsets      |
//! | `hash`           | HashCrypt           | adler32 low byte                 |
//! | `mizukake`       | MizukakeCrypt       | 0xB6 XOR + 3 patch offsets       |
//! | `flyingshine`    | FlyingShineCrypt    | hash-derived xor+rot             |
//! | `okiba`          | OkibaCrypt          | hash-swap                        |
//! | `dieselmine`     | DieselmineCrypt     | 4-zone hash ops                  |
//! | `damegane`       | DameganeCrypt       | odd: hash / even: offset         |
//! | `nephrite`       | NephriteCrypt       | odd: offset / even: hash         |
//! | `alteredpink`    | AlteredPinkCrypt    | embedded 256-byte table          |
//! | `natsupochi`     | NatsupochiCrypt     | hash >> 3                        |
//! | `poringsoft`     | PoringSoftCrypt     | ~(hash+1)                        |
//! | `applique`       | AppliqueCrypt       | hash >> 12, first 5 bytes raw    |
//! | `sourire`        | SourireCrypt        | hash ^ 0xCD                      |
//! | `hibiki`         | HibikiCrypt         | hash >> 5 / >> 8                 |
//! | `haikuo`         | HaikuoCrypt         | hash ^ hash>>8                   |
//! | `exa`            | ExaCrypt            | hash >> ((off)%5)                |
//! | `yuzu`           | YuzuCrypt           | hash ^ 0x1DDB6E7A fold           |
//! | `highrunning`    | HighRunningCrypt    | hash, skip aligned positions     |
//! | `kiss`           | KissCrypt           | hash^19^0x4A9EEFF0, 16-step      |
//! | `festival`       | FestivalCrypt       | ~(hash >> 7)                     |
//! | `pinpoint`       | PinPointCrypt       | rotate by popcount (no key)      |
//! | `hybrid`         | HybridCrypt         | hash >> 5                        |
//! | `mado`           | MadoCrypt           | Akabei stream, mod 0x1F          |
//! | `akabei`         | AkabeiCrypt         | LCG stream keyed hash^seed       |
//!
//! Not implemented (need per-game external material, documented): CzCrypt
//! (AES-CBC + custom IV LCG), RhapsodyCrypt (external name lists), PuCa
//! (external tables), Gensou (external keys), Smx (key sequences from the
//! game exe), Senren/ChainReaction/Croix (RC4/Blowfish with game keys),
//! Tokidoki (extension-derived, needs entry name tables) — plus the
//! `ObfuscatedIndex` variants. When the flag is set but no scheme env is
//! provided, a typed Engine error names the variable.

use vnforge_core::{Result, VnforgeError};

/// Entry material every scheme needs (GARbro `Xp3Entry.Hash` + name).
pub(crate) struct EntryKey {
    pub hash: u32,
    #[allow(dead_code)]
    pub name: String,
}

fn rot_r(v: u8, shift: u32) -> u8 {
    v.rotate_right(shift & 7)
}
fn rot_l(v: u8, shift: u32) -> u8 {
    v.rotate_left(shift & 7)
}

fn popcount(x: u8) -> u32 {
    x.count_ones()
}

/// The embedded AlteredPinkCrypt 256-byte key table (GARbro
/// CryptAlgorithms.cs, verbatim).
const ALTERED_PINK_TABLE: [u8; 256] = [
    0x43, 0xF8, 0xAD, 0x08, 0xDF, 0xB7, 0x26, 0x44, 0xF0, 0xD9, 0xE9, 0x24, 0x1A, 0xC1, 0xEE, 0xB4,
    0x11, 0x4B, 0xE4, 0xAF, 0x01, 0x5B, 0xF0, 0xAB, 0x6A, 0x70, 0x78, 0x84, 0xB0, 0x78, 0x4F, 0xED,
    0x39, 0x52, 0x69, 0xAF, 0xC4, 0x92, 0x2A, 0x21, 0xDE, 0xDC, 0x6E, 0x63, 0x9D, 0x9B, 0x63, 0xE1,
    0xB1, 0x94, 0x40, 0x6E, 0x3A, 0x52, 0x5A, 0x28, 0x08, 0x4D, 0xFB, 0x22, 0x18, 0xEB, 0xBA, 0x98,
    0x49, 0x77, 0xBF, 0xAA, 0x43, 0x75, 0xF5, 0xD3, 0x83, 0x71, 0x58, 0xA4, 0xAF, 0x1B, 0x53, 0x99,
    0x8A, 0x27, 0x5B, 0xC2, 0x7F, 0x7A, 0xCD, 0x8D, 0x33, 0x59, 0xEB, 0xA6, 0xFA, 0x7C, 0x00, 0x19,
    0xC4, 0xAA, 0x24, 0xF8, 0x84, 0xCD, 0xF7, 0x20, 0x4B, 0xAB, 0xF1, 0xD5, 0x01, 0x6F, 0x7C, 0x91,
    0x08, 0x7D, 0x8D, 0x89, 0x7C, 0x71, 0x65, 0x99, 0x9B, 0x6F, 0x3A, 0x1C, 0x49, 0xE3, 0xAF, 0x1F,
    0xC6, 0xA5, 0x79, 0xFE, 0xAE, 0xA1, 0xCA, 0x59, 0x3C, 0xEE, 0xC1, 0x02, 0xBD, 0x2B, 0x8E, 0xC5,
    0x7D, 0x38, 0x80, 0x8F, 0x72, 0xF3, 0x86, 0x5D, 0xF4, 0x20, 0x0A, 0x5B, 0xA0, 0xE3, 0x85, 0xB5,
    0x67, 0x43, 0x96, 0xBB, 0x75, 0x86, 0x8D, 0x7E, 0x7E, 0xE6, 0xAA, 0x18, 0x57, 0xC4, 0xAA, 0x87,
    0xDC, 0x74, 0x05, 0xAA, 0xBD, 0x5E, 0x4F, 0xA9, 0xB5, 0x5E, 0xC5, 0xE8, 0x11, 0x6D, 0x68, 0x89,
    0x17, 0x7C, 0x10, 0x05, 0xA2, 0xBA, 0x43, 0x01, 0xD6, 0xFD, 0x26, 0x19, 0x57, 0xFA, 0x4D, 0x01,
    0xB0, 0xED, 0x3A, 0x55, 0xEB, 0x65, 0x8E, 0xD1, 0x58, 0x27, 0xAD, 0xA1, 0x5E, 0x57, 0x3F, 0xA0,
    0xEF, 0x59, 0x3E, 0xA4, 0xEB, 0x12, 0x15, 0x60, 0xBE, 0x95, 0x61, 0x0B, 0x98, 0xF5, 0xF4, 0x12,
    0x1C, 0xD8, 0x62, 0x3F, 0xFD, 0xCF, 0x01, 0x3A, 0xE7, 0xC2, 0x19, 0x38, 0x6C, 0xC3, 0x90, 0x3E,
];

/// Akabei/Mado LCG keystream: 32 bytes from the folded hash.
fn akabei_stream(hash: u32, seed: u32) -> [u8; 32] {
    let mut h = (hash ^ seed) & 0x7FFF_FFFF;
    h = h << 31 | h;
    let mut out = [0u8; 32];
    for v in out.iter_mut() {
        *v = h as u8;
        h = (h & 0xFFFF_FFFE) << 23 | h >> 8;
    }
    out
}

/// Decrypt (and re-encrypt — all ported schemes are symmetric) one
/// decompressed entry stream with the named scheme.
pub(crate) fn decrypt_entry(
    scheme: &str,
    key: &EntryKey,
    offset: u64,
    data: &mut [u8],
) -> Result<()> {
    let hash = key.hash;
    match scheme {
        "fate" => {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= 0x36;
                let off = offset + i as u64;
                if off == 0x13 {
                    *b ^= 1;
                } else if off == 0x2EA29 {
                    *b ^= 3;
                }
            }
        }
        "hash" | "natsupochi" | "poringsoft" | "sourire" | "haikuo" | "festival" | "hybrid" => {
            let k: u8 = match scheme {
                "hash" => hash as u8,
                "natsupochi" => (hash >> 3) as u8,
                "poringsoft" => !((hash.wrapping_add(1)) as u8),
                "sourire" => (hash ^ 0xCD) as u8,
                "haikuo" => (hash ^ (hash >> 8)) as u8,
                "festival" => !((hash >> 7) as u8),
                _ => (hash >> 5) as u8, // hybrid
            };
            for b in data.iter_mut() {
                *b ^= k;
            }
        }
        "mizukake" => {
            let base = offset;
            for (_i, b) in data.iter_mut().enumerate() {
                *b ^= 0xB6;
            }
            for (i, b) in data.iter_mut().enumerate() {
                let off = base + i as u64;
                if off == 0x103 {
                    *b = b.wrapping_sub(1);
                }
                if off == 0x3F82 {
                    *b ^= 1;
                }
                if off == 0x83 {
                    *b ^= 3;
                }
            }
        }
        "flyingshine" => {
            let mut shift = hash & 0xFF;
            if shift == 0 {
                shift = 0x0F;
            }
            let xor = ((hash >> 8) & 0xFF) as u8;
            let xor = if xor == 0 { 0xF0 } else { xor };
            for b in data.iter_mut() {
                *b = rot_r(*b ^ xor, shift);
            }
        }
        "okiba" => {
            let swapped = ((hash & 0xFF0000) << 8)
                | ((hash & 0xFF000000) >> 8)
                | ((hash & 0xFF00) >> 8)
                | ((hash & 0xFF) << 8);
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                if off < 0x65 {
                    *b ^= (hash >> 4) as u8;
                } else {
                    let k = swapped >> (8 * ((off - 0x65) as u32 & 3));
                    *b ^= k as u8;
                }
            }
        }
        "dieselmine" => {
            let k = hash as u8;
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                if off < 123 {
                    *b ^= 21u8.wrapping_mul(k);
                } else if off < 246 {
                    *b = b.wrapping_add(-(32i32 * k as i32) as u8);
                } else if off < 369 {
                    *b ^= 43u8.wrapping_mul(k);
                } else {
                    *b = b.wrapping_add(-(54i32 * k as i32) as u8);
                }
            }
        }
        "damegane" | "nephrite" => {
            for (i, b) in data.iter_mut().enumerate() {
                let off = (offset + i as u64) as u32;
                let odd = off & 1 != 0;
                let k = match (scheme, odd) {
                    ("damegane", true) => hash as u8,
                    ("damegane", false) => off as u8,
                    (_, true) => off as u8,
                    _ => hash as u8,
                };
                *b ^= k;
            }
        }
        "alteredpink" => {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= ALTERED_PINK_TABLE[((offset + i as u64) & 0xFF) as usize];
            }
        }
        "applique" => {
            let k = (hash >> 12) as u8;
            for (i, b) in data.iter_mut().enumerate() {
                if offset + i as u64 >= 5 {
                    *b ^= k;
                }
            }
        }
        "hibiki" => {
            let k1 = (hash >> 5) as u8;
            let k2 = (hash >> 8) as u8;
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                if off & 4 != 0 || off <= 0x64 {
                    *b ^= k1;
                } else {
                    *b ^= k2;
                }
            }
        }
        "exa" => {
            let base_shift = offset % 5;
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= (hash >> ((base_shift + i as u64) % 5)) as u8;
            }
        }
        "yuzu" => {
            let h = hash ^ 0x1DDB6E7Au32;
            let mut k = (h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) as u8;
            if k == 0 {
                k = 0xD0;
            }
            for b in data.iter_mut() {
                *b ^= k;
            }
        }
        "highrunning" => {
            let k = hash as u8;
            if k != 0 {
                for (i, b) in data.iter_mut().enumerate() {
                    if (offset + i as u64) % k as u64 != 0 {
                        *b ^= k;
                    }
                }
            }
        }
        "kiss" => {
            let k = hash ^ (hash >> 19) ^ 0x4A9EEFF0u32;
            let mut i = 0usize;
            while (offset + i as u64) & 0xF != 0 {
                i += 1;
            }
            while i < data.len() {
                data[i] ^= (k ^ (offset + i as u64) as u32) as u8;
                i += 0x10;
            }
        }
        "pinpoint" => {
            for b in data.iter_mut() {
                let bits = popcount(*b);
                if bits > 0 {
                    *b = rot_l(*b, bits);
                }
            }
        }
        s if s.starts_with("akabei") || s.starts_with("mado") => {
            // Seed per title (GARbro AkabeiCrypt/MadoCrypt constructors);
            // `@Title` looks it up in the embedded tables, `:seed` overrides,
            // bare name = seed 0 (GARbro MadoCrypt default for most titles).
            let seed = resolve_seed(scheme, crate::kirikiri_scheme_tables::AKABEI_SEEDS)
                .or_else(|| resolve_seed(scheme, crate::kirikiri_scheme_tables::MADO_SEEDS))
                .ok_or_else(|| bad_scheme(scheme))?;
            let stream = akabei_stream(hash, seed);
            let mask = 0x1Fu64;
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= stream[((offset + i as u64) % mask) as usize];
            }
        }
        s if s.starts_with("smx") => {
            // SmxCrypt: first 101 bytes XOR hash>>key_seq[0], then the
            // generated key indexed by (offset & mask).
            let (mask, seq) = resolve_smx(scheme).ok_or_else(|| bad_scheme(scheme))?;
            let start_key = (hash >> seq[0]) as u8;
            let key: Vec<u8> = seq[1..].iter().map(|&sh| (hash >> sh) as u8).collect();
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                if off <= 100 {
                    *b ^= start_key;
                } else {
                    *b ^= key[(off & mask as u64) as usize];
                }
            }
        }
        s if s.starts_with("smile") => {
            // SmileCrypt(key_xor, first_xor, zero_xor).
            let (kxor, first, zero) = resolve_smile(scheme).ok_or_else(|| bad_scheme(scheme))?;
            let h = hash ^ kxor;
            let mut k = (h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) as u8;
            if k == 0 {
                k = zero;
            }
            let mut iter = data.iter_mut();
            if offset == 0 {
                if let Some(b) = iter.next() {
                    let mut hh = h;
                    if hh & 0xFF == 0 {
                        hh = first as u32;
                    }
                    *b ^= hh as u8;
                }
            }
            for b in iter {
                *b ^= k;
            }
        }
        s if s.starts_with("stripe") => {
            // StripeCrypt(key): (v ^ key) + 1.
            let k = resolve_stripe(scheme).ok_or_else(|| bad_scheme(scheme))?;
            for b in data.iter_mut() {
                *b = (*b ^ k).wrapping_add(1);
            }
        }
        s if s.starts_with("xor") => {
            // XorCrypt(byte key).
            let k = resolve_xor(scheme).ok_or_else(|| bad_scheme(scheme))?;
            for b in data.iter_mut() {
                *b ^= k;
            }
        }
        s if s.starts_with("puca") => {
            // PuCaCrypt: title tables override (hash→key byte) pairs; the
            // fallback derives 32×32 tables from the hash itself.
            for (h, k) in crate::kirikiri_scheme_tables::PUCA_HASH_TABLE
                .iter()
                .zip(crate::kirikiri_scheme_tables::PUCA_KEY_TABLE.iter())
            {
                if *h == hash {
                    for b in data.iter_mut() {
                        *b ^= *k;
                    }
                    return Ok(());
                }
            }
            // Derived fallback (GARbro algorithm).
            let mut hash_table = [0u8; 32];
            let mut h = hash;
            for chunk in hash_table.chunks_mut(4) {
                if h & 1 != 0 {
                    h |= 0x8000_0000;
                } else {
                    h &= 0x7FFF_FFFF;
                }
                chunk.copy_from_slice(&h.to_le_bytes());
                h >>= 1;
            }
            let mut key_table = [0u8; 0x400];
            for l in 0..32 {
                for m in 0..32 {
                    key_table[32 * l + m] = !hash_table[l] ^ hash_table[m];
                }
            }
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= key_table[((offset + i as u64) & 0x3FF) as usize];
            }
        }
        s if s.starts_with("gensou") => {
            // GensouCrypt(Key1: byte[], Key2: uint[]). Both keys are
            // per-game material; passed as `gensou:<key1-hex>:<k2a,k2b,...>`
            // (GARbro Init also leaves btext.dll / initialize.tjs
            // plaintext — the adapter skips those names).
            let (key1, key2) = resolve_gensou(scheme).ok_or_else(|| bad_scheme(scheme))?;
            for (i, b) in data.iter_mut().enumerate() {
                let off16 = ((offset + i as u64) & 0xFFFF) as u32;
                let row = key2[(off16 >> 3) as usize % key2.len()];
                let idx = ((row >> ((off16 & 7) << 2)) & 0xF) as usize;
                let k = key1[idx & (key1.len() - 1)] ^ (((row ^ hash) >> ((off16 & 3) << 3)) as u8);
                *b ^= k;
            }
        }
        other => {
            return Err(VnforgeError::engine(
                "kirikiri",
                format!(
                    "unknown XP3 crypt scheme `{other}` (set \
                     VNFORGE_KIRIKIRI_CRYPT to one of the supported names)"
                ),
            ));
        }
    }
    Ok(())
}

/// Encrypt one entry stream. Symmetric schemes share the decrypt path;
/// the asymmetric ones (per GARbro's separate `Encrypt` overrides) are
/// inverted explicitly.
pub(crate) fn encrypt_entry(
    scheme: &str,
    key: &EntryKey,
    offset: u64,
    data: &mut [u8],
) -> Result<()> {
    match scheme {
        // Symmetric families: identical to decrypt.
        "hash" | "natsupochi" | "poringsoft" | "sourire" | "haikuo" | "festival" | "hybrid"
        | "fate" | "okiba" | "damegane" | "nephrite" | "alteredpink" | "applique" | "hibiki"
        | "exa" | "yuzu" | "highrunning" | "kiss" | "mado" | "akabei" => {
            decrypt_entry(scheme, key, offset, data)
        }
        s if s.starts_with("smx")
            || s.starts_with("smile")
            || s.starts_with("puca")
            || s.starts_with("gensou") =>
        {
            decrypt_entry(s, key, offset, data)
        }
        s if s.starts_with("stripe") => {
            // StripeCrypt encrypt: (v - 1) ^ key.
            let k = resolve_stripe(s).ok_or_else(|| bad_scheme(s))?;
            for b in data.iter_mut() {
                *b = b.wrapping_sub(1) ^ k;
            }
            Ok(())
        }
        s if s.starts_with("xor") => decrypt_entry(s, key, offset, data),
        "mizukake" => {
            // GARbro MizukakeCrypt.Encrypt: xor, then patches at 0x3f82/0x83,
            // then decrement at 0x103 (decrypt applies them in reverse order).
            for b in data.iter_mut() {
                *b ^= 0xB6;
            }
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                if off == 0x3F82 {
                    *b ^= 1;
                }
                if off == 0x83 {
                    *b ^= 3;
                }
                if off == 0x103 {
                    *b = b.wrapping_sub(1);
                }
            }
            Ok(())
        }
        "flyingshine" => {
            let hash = key.hash;
            let mut shift = hash & 0xFF;
            if shift == 0 {
                shift = 0x0F;
            }
            let xor = ((hash >> 8) & 0xFF) as u8;
            let xor = if xor == 0 { 0xF0 } else { xor };
            for b in data.iter_mut() {
                *b = rot_l(*b, shift) ^ xor;
            }
            Ok(())
        }
        "dieselmine" => {
            let k = hash_u8(key);
            for (i, b) in data.iter_mut().enumerate() {
                let off = offset + i as u64;
                if off < 123 {
                    *b ^= 21u8.wrapping_mul(k);
                } else if off < 246 {
                    *b = b.wrapping_sub(-(32i32 * k as i32) as u8);
                } else if off < 369 {
                    *b ^= 43u8.wrapping_mul(k);
                } else {
                    *b = b.wrapping_sub(-(54i32 * k as i32) as u8);
                }
            }
            Ok(())
        }
        "pinpoint" => {
            for b in data.iter_mut() {
                let bits = popcount(*b);
                if bits > 0 {
                    *b = rot_r(*b, bits);
                }
            }
            Ok(())
        }
        other => Err(VnforgeError::engine(
            "kirikiri",
            format!("unknown XP3 crypt scheme `{other}`"),
        )),
    }
}

fn hash_u8(key: &EntryKey) -> u8 {
    key.hash as u8
}

// ----- parameterized scheme resolution -----
//
// `VNFORGE_KIRIKIRI_CRYPT` accepts either a plain scheme name (`hash`),
// `name@Title` (parameters looked up in the embedded GARbro scheme
// database) or `name:params` (explicit parameters, no external data):
//   smx@Bura Bura            smx:3:3,5,4,3,8
//   akabei@Inochi no Spare    akabei:771534797
//   smile@Imouto no Seiiki    smile:552518022:134:60
//   stripe@Specialite!        stripe:175
//   xor@Deatte 5-fun...       xor:53
//   mado@Yakimochi Stream     mado:4076513695
//   gensou:0102FF80:305419896,591751049
//   puca (embedded PURELY x CATION tables + derived fallback)

fn bad_scheme(scheme: &str) -> VnforgeError {
    VnforgeError::engine(
        "kirikiri",
        format!(
            "bad XP3 crypt scheme `{scheme}` (expected `name`, `name@Title` \
             or `name:params`; see README)"
        ),
    )
}

/// Split `base@Title` / `base:params` / `base` into (base, rest).
fn split_at_or_colon(scheme: &str) -> (&str, Option<&str>) {
    match scheme.find(['@', ':']) {
        Some(pos) => (&scheme[..pos], Some(&scheme[pos + 1..])),
        None => (scheme, None),
    }
}

/// `name@Title` (seed from the embedded table), `name:seed` (explicit) or
/// bare `akabei`/`mado` (seed 0 — GARbro's constructor default).
fn resolve_seed(scheme: &str, table: &[(&str, u32)]) -> Option<u32> {
    let (base, rest) = split_at_or_colon(scheme);
    if base != "akabei" && base != "mado" {
        return None;
    }
    match rest {
        Some(t) if t.starts_with(|c: char| c.is_ascii_digit()) => t.parse().ok(),
        Some(title) => table
            .iter()
            .find(|(t2, _)| t2.eq_ignore_ascii_case(title))
            .map(|(_, s)| *s),
        None => Some(0),
    }
}

fn resolve_smx(scheme: &str) -> Option<(u32, Vec<u8>)> {
    let (base, rest) = split_at_or_colon(scheme);
    if base != "smx" {
        return None;
    }
    match rest {
        Some(t) if t.starts_with(|c: char| c.is_ascii_digit()) => {
            // smx:mask:shifts
            let mut it = t.split(':');
            let mask: u32 = it.next()?.parse().ok()?;
            let shifts: Vec<u8> = it
                .next()?
                .split(',')
                .map(|s| s.trim().parse::<u8>().ok())
                .collect::<Option<Vec<_>>>()?;
            if shifts.len() < 2 {
                return None;
            }
            Some((mask, shifts))
        }
        Some(title) => crate::kirikiri_scheme_tables::SMX_TABLES
            .iter()
            .find(|(t, _, _)| t.eq_ignore_ascii_case(title))
            .map(|(_, m, s)| (*m, s.to_vec())),
        None => None, // smx needs parameters: no sane default
    }
}

fn resolve_smile(scheme: &str) -> Option<(u32, u8, u8)> {
    let (base, rest) = split_at_or_colon(scheme);
    if base != "smile" {
        return None;
    }
    match rest {
        Some(t) if t.starts_with(|c: char| c.is_ascii_digit()) => {
            let mut it = t.split(':');
            let kxor: u32 = it.next()?.parse().ok()?;
            let first: u8 = it.next()?.parse().ok()?;
            let zero: u8 = it.next()?.parse().ok()?;
            Some((kxor, first, zero))
        }
        Some(title) => crate::kirikiri_scheme_tables::SMILE_PARAMS
            .iter()
            .find(|(t, _, _, _)| t.eq_ignore_ascii_case(title))
            .map(|&(_, k, f, z)| (k, f, z)),
        None => None,
    }
}

fn resolve_stripe(scheme: &str) -> Option<u8> {
    let (base, rest) = split_at_or_colon(scheme);
    if base != "stripe" {
        return None;
    }
    match rest {
        Some(t) if t.starts_with(|c: char| c.is_ascii_digit()) => t.parse().ok(),
        Some(title) => crate::kirikiri_scheme_tables::STRIPE_KEYS
            .iter()
            .find(|(t, _)| t.eq_ignore_ascii_case(title))
            .map(|&(_, k)| k),
        None => None,
    }
}

fn resolve_xor(scheme: &str) -> Option<u8> {
    let (base, rest) = split_at_or_colon(scheme);
    if base != "xor" {
        return None;
    }
    match rest {
        Some(t) if t.starts_with(|c: char| c.is_ascii_digit()) => t.parse().ok(),
        Some(title) => crate::kirikiri_scheme_tables::XOR_KEYS
            .iter()
            .find(|(t, _)| t.eq_ignore_ascii_case(title))
            .map(|&(_, k)| k),
        None => None,
    }
}

/// `gensou:<key1-hex>:<k2a,k2b,...>` — Key1 as hex bytes, Key2 as a
/// comma list of u32s. No GARbro database entry ships these keys, so
/// explicit parameters are the only source.
fn resolve_gensou(scheme: &str) -> Option<(Vec<u8>, Vec<u32>)> {
    let (base, rest) = split_at_or_colon(scheme);
    if base != "gensou" {
        return None;
    }
    let rest = rest?;
    let mut parts = rest.split(':');
    let key1_hex = parts.next()?;
    let key2_list = parts.next()?;
    if key1_hex.is_empty() || !key1_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let key1: Vec<u8> = (0..key1_hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&key1_hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<_>>>()?;
    let key2: Vec<u32> = key2_list
        .split(',')
        .map(|s| s.trim().parse::<u32>().ok())
        .collect::<Option<Vec<_>>>()?;
    if key1.is_empty() || key2.is_empty() {
        return None;
    }
    Some((key1, key2))
}

pub(crate) const SCHEMES: &[&str] = &[
    "fate",
    "hash",
    "mizukake",
    "flyingshine",
    "okiba",
    "dieselmine",
    "damegane",
    "nephrite",
    "alteredpink",
    "natsupochi",
    "poringsoft",
    "applique",
    "sourire",
    "hibiki",
    "haikuo",
    "exa",
    "yuzu",
    "highrunning",
    "kiss",
    "festival",
    "pinpoint",
    "hybrid",
    "mado",
    "akabei",
    // parameterized (accept `@Title` from the embedded database or
    // explicit `:params`): smx, smile, stripe, xor, puca, gensou.
    "smx",
    "smile",
    "stripe",
    "xor",
    "puca",
    "gensou",
];

/// Whether a scheme string is valid (plain name, `name@Title` or
/// `name:params`). Used by the adapter to reject typos early.
pub(crate) fn scheme_is_supported(scheme: &str) -> bool {
    let (base, rest) = match scheme.split_once(['@', ':']) {
        Some((b, r)) => (b, Some(r)),
        None => (scheme, None),
    };
    if !SCHEMES.contains(&base) {
        return false;
    }
    // Parameterless families take no suffix; parameterized ones need one
    // (either `@Title` or `:params`) — except puca, which defaults to the
    // embedded tables.
    match base {
        "smx" => resolve_smx(scheme).is_some(),
        "smile" => resolve_smile(scheme).is_some(),
        "stripe" => resolve_stripe(scheme).is_some(),
        "xor" => resolve_xor(scheme).is_some(),
        "puca" => true,
        "gensou" => resolve_gensou(scheme).is_some(),
        "akabei" | "mado" => true, // seed via @Title/:seed; bare = seed 0
        _ => rest.is_none(),
    }
}

/// Resolve the scheme from the already-looked-up `VNFORGE_KIRIKIRI_CRYPT`
/// option value (empty/absent → None). Pure — no environment access.
pub(crate) fn scheme_from_option(value: Option<&str>) -> Option<String> {
    value
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
}

/// Typed error for protected entries without a configured scheme.
pub(crate) fn missing_scheme_error() -> VnforgeError {
    VnforgeError::missing_key(
        "kirikiri",
        "VNFORGE_KIRIKIRI_CRYPT",
        "encrypted XP3 entries (protect flag) need a per-game scheme \
         (plain name, `name@Title` or `name:params`; see README for the \
         scheme list)",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> EntryKey {
        EntryKey {
            hash: 0x1234_5678,
            name: "first.ks".into(),
        }
    }

    #[test]
    fn all_schemes_roundtrip() {
        // Plain names for the parameterless families, parameterized
        // spellings for the new ones (`@Title` embedded or `:params`).
        let spellings: Vec<String> = SCHEMES
            .iter()
            .map(|s| match *s {
                "smx" => "smx:3:3,5,4,3,8".to_string(),
                "smile" => "smile:3505437307:123:94".to_string(),
                "stripe" => "stripe:175".to_string(),
                "xor" => "xor:205".to_string(),
                "puca" => "puca".to_string(),
                "gensou" => "gensou:0102FF80:305419896,591751049".to_string(),
                other => other.to_string(),
            })
            .collect();
        let data0 = b"the quick brown fox jumps over the lazy dog 0123".to_vec();
        for scheme in &spellings {
            let mut d = data0.clone();
            decrypt_entry(scheme, &key(), 0, &mut d).unwrap();
            assert_ne!(d, data0, "{scheme} should modify data");
            encrypt_entry(scheme, &key(), 0, &mut d).unwrap();
            assert_eq!(d, data0, "{scheme} encrypt must invert decrypt");
        }
    }

    #[test]
    fn parameterized_forms_resolve() {
        // `@Title` lookups against the embedded GARbro database must agree
        // with the equivalent explicit `:params` spelling.
        let cases: &[(&str, &str)] = &[
            ("smx@Bura Bura", "smx:3:3,5,4,3,8"),
            ("akabei@Inochi no Spare", "akabei:771534797"),
            ("mado@Yakimochi Stream", "mado:4076513695"),
            ("smile@Imouto no Seiiki", "smile:552518022:134:60"),
            ("stripe@Specialite!", "stripe:175"),
            ("xor@Deatte 5-fun wa Ore no Mono!", "xor:53"),
        ];
        for (by_title, by_params) in cases {
            let mut a = vec![0u8; 32];
            decrypt_entry(by_title, &key(), 0, &mut a).unwrap();
            let mut b = vec![0u8; 32];
            decrypt_entry(by_params, &key(), 0, &mut b).unwrap();
            assert_eq!(a, b, "{by_title} must equal {by_params}");
        }
    }

    #[test]
    fn unknown_scheme_is_typed_error() {
        let mut d = vec![0u8; 4];
        let err = decrypt_entry("nope", &key(), 0, &mut d).unwrap_err();
        assert!(matches!(err, VnforgeError::Engine { .. }));
        // bare `smx` without parameters is also an error (no sane default).
        let err = decrypt_entry("smx", &key(), 0, &mut d).unwrap_err();
        assert!(matches!(err, VnforgeError::Engine { .. }));
    }

    #[test]
    fn scheme_validation_accepts_all_forms() {
        for s in [
            "hash",
            "smx:3:3,5",
            "smx@Bura Bura",
            "akabei:123",
            "akabei@AI Love",
            "mado@Puramai Wars",
            "smile@Royal Garden",
            "stripe:175",
            "xor:53",
            "puca",
            "gensou:0102FF80:1,2",
        ] {
            assert!(scheme_is_supported(s), "{s} should be valid");
        }
        for s in ["nope", "smx:3", "stripe:x", "smx@", "gensou:ZZ"] {
            assert!(!scheme_is_supported(s), "{s} should be invalid");
        }
    }

    #[test]
    fn fate_offset_patches_apply() {
        // 0x36 XOR with extra patches at offsets 0x13 and 0x2ea29.
        let mut d = vec![0u8; 0x20];
        decrypt_entry("fate", &key(), 0, &mut d).unwrap();
        assert_eq!(d[0], 0x36);
        assert_eq!(d[1], 0x36);
        assert_eq!(d[0x13], 0x36 ^ 1);
    }
}
