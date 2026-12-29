//! Crypto for the Minori engine `.paz` archives.
//!
//! Ported from FuckGalEngine `Minori/Minori/fuckpaz/main.cpp` +
//! `blowfish.h` (asmodean's fuckpaz, the tool MinoriEngine-Arch wraps):
//! * standard Blowfish ECB (32-byte per-prefix toc/dat keys),
//! * `unobfuscate3`: RC4-PRGA-style keystream over a 256-byte scramble
//!   table seeded from `"name %08X length" + crud` (KSA accumulates the
//!   seed bytes into the index like RC4, but the state swap differs;
//!   version >= 2 warms the state up with a CRC32-derived number of
//!   rounds first). Involutive: a fixed keystream XOR.
//! * `mov` archives: 256-byte seed from the TOC XOR seed2 cycling, fed
//!   to ARC4 (0x10000-byte keystream, repeating).
//! * `simple_key` header/data XOR (key = top byte of the stored
//!   toc_len field; real toc_len always fits 3 bytes).

#![allow(clippy::needless_range_loop)]

use vnforge_core::{Result, VnforgeError};

include!("blowfish_sboxes.rs");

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

/// Standard Blowfish (fuckpaz `blowfish.h`); ECB over 8-byte blocks.
pub struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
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
            for i in (0..256).step_by(2) {
                let (a, b) = bf.encipher(xl, xr);
                xl = a;
                xr = b;
                bf.s[box_i][i] = xl;
                bf.s[box_i][i + 1] = xr;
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

    /// Conger `Blowfish_encipher`: returns the words in the caller's
    /// positions AFTER the output swap (`*xl = Xr; *xr = Xl`).
    fn encipher(&self, xl: u32, xr: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (xl, xr);
        xl ^= self.p[0];
        for i in 1..=16u32 {
            if i % 2 == 1 {
                xr ^= self.f(xl) ^ self.p[i as usize];
            } else {
                xl ^= self.f(xr) ^ self.p[i as usize];
            }
        }
        xr ^= self.p[17];
        (xr, xl)
    }

    /// Conger `Blowfish_decipher` (inverse, same output swap).
    fn decipher(&self, xl: u32, xr: u32) -> (u32, u32) {
        let (mut xl, mut xr) = (xl, xr);
        xl ^= self.p[17];
        for i in (1..=16u32).rev() {
            if i % 2 == 0 {
                xr ^= self.f(xl) ^ self.p[i as usize];
            } else {
                xl ^= self.f(xr) ^ self.p[i as usize];
            }
        }
        xr ^= self.p[0];
        (xr, xl)
    }

    /// In-place ECB over full 8-byte blocks, little-endian words
    /// (Conger casts `BYTE*` to `DWORD*` on x86). The tail
    /// (data.len() % 8) is left untouched.
    pub fn ecb(&self, data: &mut [u8], encrypt: bool) {
        let blocks = data.len() / 8;
        for b in 0..blocks {
            let off = b * 8;
            let xl = u32::from_le_bytes(data[off..off + 4].try_into().unwrap_or([0u8; 4]));
            let xr = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap_or([0u8; 4]));
            let (l, r) = if encrypt {
                self.encipher(xl, xr)
            } else {
                self.decipher(xl, xr)
            };
            data[off..off + 4].copy_from_slice(&l.to_le_bytes());
            data[off + 4..off + 8].copy_from_slice(&r.to_le_bytes());
        }
    }
}

/// Standard CRC-32 (poly 0xEDB88320, as CryptoPP::CRC32 / zlib).
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// fuckpaz `unobfuscate3` — self-inverse keystream XOR.
///
/// The seed string is `lowercase(name) + " %08X " + crud` (asmodean's
/// `as::stringtol` lowercases the filename part; the `%08X` length and
/// the crud salt keep their case). The KSA accumulates the same seed
/// bytes; for `version >= 2` the state is warmed with
/// `skip = (CRC32(seed) >> 12) & 0xFF` extra rounds first — the CRC is
/// taken over the *same* seed string (fuckpaz passes the seed as the
/// `filename` parameter).
pub fn unobfuscate3(seed: &str, buff: &mut [u8], version: u32) {
    let seed_b = seed.as_bytes();
    let mut scramble = [0u8; 256];
    for (i, slot) in scramble.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let seed_len = seed_b.len();
    if seed_len == 0 {
        return;
    }
    let mut index: u8 = 0;
    for i in 0..256 {
        index = index
            .wrapping_add(scramble[i])
            .wrapping_add(seed_b[i % seed_len]);
        scramble.swap(i, index as usize);
    }
    let (mut index1, mut index2) = (0u8, 0u8);
    if version >= 2 {
        let digest = crc32(seed_b);
        let skip = (digest >> 12) & 0xFF;
        for _ in 0..skip {
            index1 = index1.wrapping_add(1);
            index2 = index2.wrapping_add(scramble[index1 as usize]);
            scramble.swap(index1 as usize, index2 as usize);
        }
    }
    for b in buff.iter_mut() {
        index1 = index1.wrapping_add(1);
        index2 = index2.wrapping_add(scramble[index1 as usize]);
        scramble.swap(index1 as usize, index2 as usize);
        *b ^= scramble[scramble[index1 as usize].wrapping_add(scramble[index2 as usize]) as usize];
    }
}

/// fuckpaz `decrypt_mov`: rc4_key[i] = seed[i] ^ seed2[i % len]; ARC4
/// keystream of 0x10000 bytes, repeating over the buffer. Self-inverse.
pub fn mov_cipher(seed: &[u8], seed2: &str, buff: &mut [u8]) -> Result<()> {
    if seed.len() < 256 {
        return Err(VnforgeError::engine(
            "minori",
            "mov archive seed too short (need 256 bytes from the TOC)",
        ));
    }
    let s2 = seed2.as_bytes();
    if s2.is_empty() {
        return Err(VnforgeError::engine("minori", "mov cipher seed empty"));
    }
    let mut rc4_key = [0u8; 256];
    for (i, slot) in rc4_key.iter_mut().enumerate() {
        *slot = seed[i] ^ s2[i % s2.len()];
    }
    // Standard ARC4 KSA + 0x10000 bytes of keystream.
    let mut s = [0u8; 256];
    for (i, slot) in s.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let (mut i, mut j) = (0usize, 0usize);
    for _ in 0..256 {
        j = (j + s[i] as usize + rc4_key[i] as usize) & 0xFF;
        s.swap(i, j);
        i = (i + 1) & 0xFF;
    }
    let mut key = vec![0u8; 0x10000];
    let (mut a, mut b) = (0usize, 0usize);
    for slot in key.iter_mut() {
        a = (a + 1) & 0xFF;
        b = (b + s[a] as usize) & 0xFF;
        s.swap(a, b);
        *slot = s[(s[a] as usize + s[b] as usize) & 0xFF];
    }
    for (n, byte) in buff.iter_mut().enumerate() {
        *byte ^= key[n % 0x10000];
    }
    Ok(())
}

/// The whole-file `simple_key` XOR (fuckpaz read/write_obfuscate).
pub fn xor_simple(data: &mut [u8], key: u8) {
    for b in data.iter_mut() {
        *b ^= key;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blowfish_ecb_roundtrip() {
        // Blowfish self-test vector (official vectors for key "a"...):
        // use a known key/data pair — encrypt then decrypt must invert.
        let bf = Blowfish::new(&[0x42u8; 32]);
        let original = b"THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG 0123456789";
        let mut enc = original.to_vec();
        bf.ecb(&mut enc, true);
        assert_ne!(&enc[..], &original[..]);
        bf.ecb(&mut enc, false);
        assert_eq!(&enc[..], original);
    }

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn unobfuscate3_is_involutive() {
        let mut a = b"hello world payload!".to_vec();
        let mut b = a.clone();
        unobfuscate3("file.sc 00000042 SALT", &mut a, 2);
        unobfuscate3("file.sc 00000042 SALT", &mut b, 2);
        assert_eq!(a, b, "same input -> same keystream");
        unobfuscate3("file.sc 00000042 SALT", &mut b, 2);
        assert_eq!(b, b"hello world payload!", "double apply = identity");
    }

    #[test]
    fn mov_cipher_is_involutive() {
        let seed = [0x5Au8; 256];
        let mut data = b"video-payload-bytes".to_vec();
        mov_cipher(&seed, "mov.mpg 00000040 ", &mut data).unwrap();
        mov_cipher(&seed, "mov.mpg 00000040 ", &mut data).unwrap();
        assert_eq!(data, b"video-payload-bytes");
    }
}
