//! CatSystem2 Frontwing-encrypted INT support (GARbro ArcINT.cs
//! `OpenEncrypted` + Blowfish.cs + MersenneTwister.cs, ported unsafe-free).
//!
//! Encrypted archives start with a `__key__.dat` pseudo-entry; its record's
//! **size field** (first record +0x44) holds a seed. `MT(seed).rand()`'s
//! first output (4 bytes LE) is the Blowfish key used for entry data and
//! the (offset, size) pairs. Entry names are obfuscated through a
//! letter-substitution involution keyed by `MT(main_key + i)` — `main_key`
//! is per-game (GARbro's KnownSchemes passphrases); here it is supplied
//! via the `VNFORGE_CATSYSTEM_KEY` environment variable (hex u32) and
//! surfaced as a typed Engine error when absent, exactly like the
//! encrypted marker before.

use vnforge_core::{Result, VnforgeError};

/// GARbro MersenneTwister.cs — 624-word state, custom SRand (69069 LCG
/// interleaved), standard tempering.
pub struct MersenneTwister {
    mt: [u32; 624],
    mti: usize,
}

impl MersenneTwister {
    pub fn new(seed: u32) -> Self {
        let mut tw = MersenneTwister {
            mt: [0; 624],
            mti: 624,
        };
        tw.srand(seed);
        tw
    }
    pub fn srand(&mut self, seed: u32) {
        let mut s = seed;
        for v in self.mt.iter_mut() {
            let upper = s & 0xFFFF_0000;
            s = 69069u32.wrapping_mul(s).wrapping_add(1);
            *v = upper | ((s & 0xFFFF_0000) >> 16);
            s = 69069u32.wrapping_mul(s).wrapping_add(1);
        }
        self.mti = 624;
    }
    pub fn rand(&mut self) -> u32 {
        if self.mti >= 624 {
            for kk in 0..624 - 397 {
                let y = (self.mt[kk] & 0x8000_0000) | (self.mt[kk + 1] & 0x7FFF_FFFF);
                self.mt[kk] =
                    self.mt[kk + 397] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_B0DF } else { 0 };
            }
            for kk in 624 - 397..623 {
                let y = (self.mt[kk] & 0x8000_0000) | (self.mt[kk + 1] & 0x7FFF_FFFF);
                self.mt[kk] =
                    self.mt[kk - (624 - 397)] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_B0DF } else { 0 };
            }
            let y = (self.mt[623] & 0x8000_0000) | (self.mt[0] & 0x7FFF_FFFF);
            self.mt[623] = self.mt[396] ^ (y >> 1) ^ if y & 1 != 0 { 0x9908_B0DF } else { 0 };
            self.mti = 0;
        }
        let mut y = self.mt[self.mti];
        self.mti += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9D2C_5680;
        y ^= (y << 15) & 0xEFC6_0000;
        y ^= y >> 18;
        y
    }
}

/// GARbro Blowfish.cs port: P-array + four 256-entry S-boxes, standard
/// Blowfish key schedule. Only Decipher is needed (the fixture generator
/// uses Encipher to produce the archive).
pub struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

const P_INIT: [u32; 18] = [
    0x243f_6a88,
    0x85a3_08d3,
    0x1319_8a2e,
    0x0370_7344,
    0xa409_3822,
    0x299f_31d0,
    0x082e_fa98,
    0xec4e_6c89,
    0x4528_21e6,
    0x38d0_1377,
    0xbe54_66cf,
    0x34e9_0c6c,
    0xc0ac_29b7,
    0xc97c_50dd,
    0x3f84_d5b5,
    0xb547_0917,
    0x9216_d5d9,
    0x8979_fb1b,
];

include!("blowfish_sboxes.rs");

impl std::fmt::Debug for Blowfish {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Blowfish").finish_non_exhaustive()
    }
}

impl Blowfish {
    pub fn new(key: &[u8]) -> Self {
        let mut bf = Blowfish {
            p: P_INIT,
            s: SBOXES,
        };
        let mut j = 0usize;
        for p in bf.p.iter_mut() {
            let mut data: u32 = 0;
            for _ in 0..4 {
                data = (data << 8) | key[j] as u32;
                j += 1;
                if j >= key.len() {
                    j = 0;
                }
            }
            *p ^= data;
        }
        let (mut xl, mut xr) = (0u32, 0u32);
        for i in (0..18).step_by(2) {
            let (a, b) = bf.encipher(xl, xr);
            xl = a;
            xr = b;
            bf.p[i] = xl;
            bf.p[i + 1] = xr;
        }
        for box_i in 0..4 {
            let mut jj = 0usize;
            while jj < 256 {
                let (a, b) = bf.encipher(xl, xr);
                xl = a;
                xr = b;
                bf.s[box_i][jj] = xl;
                bf.s[box_i][jj + 1] = xr;
                jj += 2;
            }
        }
        bf
    }
    fn f(&self, x: u32) -> u32 {
        let a = (x >> 24) as usize & 0xFF;
        let b = (x >> 16) as usize & 0xFF;
        let c = (x >> 8) as usize & 0xFF;
        let d = x as usize & 0xFF;
        let y = self.s[0][a].wrapping_add(self.s[1][b]);
        let y = y ^ self.s[2][c];
        y.wrapping_add(self.s[3][d])
    }
    fn encipher(&self, xl: u32, xr: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (xl, xr);
        for i in 0..16 {
            xl ^= self.p[i];
            xr = self.f(xl) ^ xr;
            std::mem::swap(&mut xl, &mut xr);
        }
        std::mem::swap(&mut xl, &mut xr);
        xr ^= self.p[16];
        xl ^= self.p[17];
        (xl, xr)
    }
    pub fn decipher(&self, xl: u32, xr: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (xl, xr);
        for i in (2..=17).rev() {
            xl ^= self.p[i];
            xr = self.f(xl) ^ xr;
            std::mem::swap(&mut xl, &mut xr);
        }
        std::mem::swap(&mut xl, &mut xr);
        xr ^= self.p[1];
        xl ^= self.p[0];
        (xl, xr)
    }
    /// In-place data decipher over 8-byte blocks (tail bytes untouched,
    /// matching GARbro's `Decipher(data, length/8*8)`).
    pub fn decipher_bytes(&self, data: &mut [u8]) {
        let n = data.len() / 8 * 8;
        for i in (0..n).step_by(8) {
            let xl = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
            let xr = u32::from_le_bytes(data[i + 4..i + 8].try_into().unwrap());
            let (xl, xr) = self.decipher(xl, xr);
            data[i..i + 4].copy_from_slice(&xl.to_le_bytes());
            data[i + 4..i + 8].copy_from_slice(&xr.to_le_bytes());
        }
    }
}

const ALPHABET: &[u8] = b"zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA";

/// GARbro DecipherName: letter substitution over the 52-char alphabet,
/// keyed by the per-entry name key. Involutive — encipher == decipher.
pub fn decipher_name(name: &mut [u8], name_key: u32) {
    let mut k = ((name_key >> 24)
        .wrapping_add(name_key >> 16)
        .wrapping_add(name_key >> 8)
        .wrapping_add(name_key)) as u8;
    for ch in name.iter_mut() {
        if *ch == 0 {
            break;
        }
        if let Some(j) = ALPHABET.iter().position(|&a| a == *ch) {
            let mut j = j as i32 - (k as i32 % 0x34);
            if j < 0 {
                j += 0x34;
            }
            *ch = ALPHABET[(0x33 - j) as usize];
        }
        k = k.wrapping_add(1);
    }
}

/// Resolve the per-game main key from the already-looked-up
/// `VNFORGE_CATSYSTEM_KEY` option value (hex u32). Pure — no environment
/// access.
pub fn main_key_from_option(value: Option<&str>) -> Result<u32> {
    match value {
        Some(v) => u32::from_str_radix(v.trim(), 16).map_err(|_| {
            VnforgeError::engine("catsystem", "VNFORGE_CATSYSTEM_KEY must be a hex u32")
        }),
        None => Err(VnforgeError::missing_key(
            "catsystem",
            "VNFORGE_CATSYSTEM_KEY",
            "encrypted CatSystem2 archive: the per-game hex u32 main key \
             (name-cipher seed) is required",
        )),
    }
}
