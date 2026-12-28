//! CzCrypt — the cZLIB XP3 entry filter (GARbro `ArcFormats/KiriKiri/
//! CzCrypt.cs`, ported unsafe-free).
//!
//! Unlike the byte ciphers, CzCrypt is a **container-level filter**: the
//! entry stream (after segment decompression and byte-cipher decrypt)
//! is expected to be a cZ container:
//!
//! ```text
//! u32 0xA590D7FD magic (LE)
//! u8[3] type chars = bytes[4..7] ^ (0x11, 0x7F, 0x9A); type[0] is the
//!       header key ('C' means the plaintext is a zlib stream)
//! i32 unpacked_size = decrypt_int(bytes[7..11],  key)
//! i32 packed_size   = decrypt_int(bytes[11..15], key)
//! packed data (packed_size bytes) = ciphertext ‖ 5 tail bytes:
//!   data[p]   = stored_seed_low ^ pad_count  (pad byte)
//!   data[p+1..p+5] = stored iv_seed u32, where
//!   stored seed ^ 0xBFBFBFBF = the real LCG seed
//! ```
//!
//! `decrypt_int` XORs each byte with `key ^ CzHeaderKey[i]`
//! (CzHeaderKey = 9D 1D 9A F2). The packed payload is AES-128-CBC
//! decrypted (Zeros padding) with the fixed default key (16 bytes,
//! below) and an IV generated from the real iv_seed by a 4-word LCG.
//! `original_size = padded - (data[p+1] ^ data[p])` recovers the exact
//! plaintext length (so `data[p] ^ data[p+1]` is the zero-pad count).
//!
//! GARbro applies the filter only when `unpacked_size > 15`, the entry
//! is not audio, the magic matches, `packed_size < unpacked_size` and
//! `(packed_size - 5) % 16 == 0`; everything else passes through.
//! The default AES key is fixed across shipped games (GARbro ships it as
//! a constant), so no per-game material is needed here.

use aes::cipher::{generic_array::GenericArray, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use vnforge_core::VnforgeError;

const CZ_MAGIC: u32 = 0xA590_D7FD;
const CZ_IV_SEED: u32 = 0xBFBF_BFBF;
const CZ_HEADER_KEY: [u8; 4] = [0x9D, 0x1D, 0x9A, 0xF2];
const CZ_DEFAULT_KEY: [u8; 16] = [
    0x91, 0x10, 0xFC, 0x75, 0x45, 0x8F, 0xB5, 0xE6, 0xFE, 0xAC, 0xBA, 0x44, 0x76, 0x58, 0xC2, 0x1A,
];

type CbcDec = cbc::Decryptor<aes::Aes128>;
#[allow(dead_code)] // encoder kept for the future repack path
type CbcEnc = cbc::Encryptor<aes::Aes128>;
type AesBlock = GenericArray<u8, <aes::Aes128 as aes::cipher::BlockSizeUser>::BlockSize>;

fn decrypt_int(data: &[u8], offset: usize, key: u8) -> u32 {
    let mut v: u32 = 0;
    for i in 0..4 {
        let b = data[offset + i] ^ key ^ CZ_HEADER_KEY[i];
        v |= (b as u32) << (8 * i);
    }
    v
}

/// GARbro CzCreateIV: 4-word LCG seeded with the trailing u32.
fn cz_create_iv(seed: u32) -> [u8; 16] {
    let mut state = [123456789u32, 972436830, 524018621, seed];
    let mut iv = [0u8; 16];
    for byte in iv.iter_mut() {
        let a = state[3];
        let b = state[0] ^ (state[0] << 11);
        state[0] = state[1];
        state[1] = state[2];
        state[2] = a;
        state[3] = b ^ a ^ ((b ^ (a >> 11)) >> 8);
        *byte = state[3] as u8;
    }
    iv
}

/// AES-128-CBC decrypt (Zeros padding semantics): full blocks only,
/// `original_size` bytes kept.
fn aes_cbc_decrypt(
    data: &[u8],
    iv: &[u8; 16],
    original_size: usize,
) -> Result<Vec<u8>, VnforgeError> {
    if data.len() % 16 != 0 || original_size > data.len() {
        return Err(VnforgeError::engine(
            "kirikiri",
            "cZ container: misaligned AES payload",
        ));
    }
    let mut blocks: Vec<AesBlock> = data
        .chunks(16)
        .map(|c| AesBlock::clone_from_slice(c))
        .collect();
    let mut dec = CbcDec::new(&CZ_DEFAULT_KEY.into(), iv.into());
    dec.decrypt_blocks_mut(&mut blocks);
    let mut out = Vec::with_capacity(original_size);
    for b in &blocks {
        out.extend_from_slice(b.as_slice());
    }
    out.truncate(original_size);
    Ok(out)
}

/// AES-128-CBC encrypt helper for tests: pads with zeros to a block
/// multiple, returns ciphertext.
#[allow(dead_code)] // encoder kept for the future repack path
fn aes_cbc_encrypt(data: &[u8], iv: &[u8; 16]) -> Vec<u8> {
    let padded_len = data.len().div_ceil(16) * 16;
    let mut blocks: Vec<AesBlock> = Vec::with_capacity(padded_len / 16);
    for c in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..c.len()].copy_from_slice(c);
        blocks.push(AesBlock::from(block));
    }
    let mut enc = CbcEnc::new(&CZ_DEFAULT_KEY.into(), iv.into());
    enc.encrypt_blocks_mut(&mut blocks);
    let mut out = Vec::with_capacity(padded_len);
    for b in &blocks {
        out.extend_from_slice(b.as_slice());
    }
    out
}

/// Try to interpret a decrypted entry stream as a cZ container.
/// Returns the decoded payload, or `None` when the stream is not a
/// valid cZ container (GARbro falls through to the raw stream).
pub(crate) fn cz_filter(stream: &[u8], unpacked_size: u64) -> Option<Vec<u8>> {
    if unpacked_size <= 15 || stream.len() < 15 {
        return None;
    }
    let magic = u32::from_le_bytes(stream[0..4].try_into().ok()?);
    if magic != CZ_MAGIC {
        return None;
    }
    let type_chars = [stream[4] ^ 0x11, stream[5] ^ 0x7F, stream[6] ^ 0x9A];
    let key = type_chars[0];
    let _unpacked = decrypt_int(stream, 7, key) as u64;
    let packed = decrypt_int(stream, 11, key) as usize;
    // GARbro sanity: packed < unpacked, (packed - 5) % 16 == 0.
    if packed >= unpacked_size as usize
        || 15 + packed > stream.len()
        || packed.wrapping_sub(5) & 0xF != 0
        || packed < 6
    {
        return None;
    }
    let data = &stream[15..15 + packed];
    let padded_size = packed - 5;
    let original_size =
        padded_size.wrapping_sub((data[padded_size + 1] ^ data[padded_size]) as usize);
    let iv_seed =
        u32::from_le_bytes(data[padded_size + 1..padded_size + 5].try_into().ok()?) ^ CZ_IV_SEED;
    if original_size > padded_size {
        return None;
    }
    let plain =
        aes_cbc_decrypt(&data[..padded_size], &cz_create_iv(iv_seed), original_size).ok()?;
    if type_chars[0] == b'C' {
        use std::io::Read as _;
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(&plain[..])
            .read_to_end(&mut out)
            .ok()?;
        Some(out)
    } else {
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_key_decrypt_int_exposes_mask() {
        // decrypt_int XORs with key^CZ_HEADER_KEY; identity for a zeroed
        // buffer exposes the mask itself.
        let buf = [0u8; 4];
        let v = decrypt_int(&buf, 0, 0);
        assert_eq!(v.to_le_bytes(), CZ_HEADER_KEY);
    }

    #[test]
    fn cz_create_iv_is_deterministic() {
        let a = cz_create_iv(0x1234_5678);
        let b = cz_create_iv(0x1234_5678);
        let c = cz_create_iv(0);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, [0u8; 16]);
    }

    #[test]
    fn non_cz_stream_returns_none() {
        assert!(cz_filter(b"plain script text...", 20).is_none());
        assert!(cz_filter(&[0u8; 8], 4).is_none());
    }

    #[test]
    fn cz_container_roundtrip() {
        // Real-world shape: a large compressible payload, type 'C'
        // (zlib). packed (AES blocks + 5) must stay < unpacked, which
        // holds once compression shrinks the payload enough.
        let payload = vec![b'X'; 512];
        let zlib_payload = {
            use std::io::Write as _;
            let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&payload).unwrap();
            e.finish().unwrap()
        };
        assert!(zlib_payload.len() < payload.len());
        // The tail pair (data[p] ^ data[p+1]) encodes the zero-pad byte
        // count, and data[p+1] is the stored seed's low byte — the writer
        // picks the pad byte so the XOR equals the real pad count, and
        // stores iv_seed ^ CZ_IV_SEED so the reader recovers the seed.
        let padded_guess = zlib_payload.len().div_ceil(16) * 16;
        let pad_count = (padded_guess - zlib_payload.len()) as u8;
        let iv_seed = 0x0BAD_0000u32;
        let stored_seed = iv_seed ^ CZ_IV_SEED;
        let pad_byte = (stored_seed as u8) ^ pad_count;
        let iv = cz_create_iv(iv_seed);
        let ct = aes_cbc_encrypt(&zlib_payload, &iv);
        let padded_size = ct.len();
        assert_eq!(padded_size, padded_guess);
        let mut data = ct;
        data.push(pad_byte);
        data.extend_from_slice(&stored_seed.to_le_bytes());
        let key = b'C';
        let mut stream = Vec::new();
        stream.extend_from_slice(&CZ_MAGIC.to_le_bytes());
        stream.push(key ^ 0x11);
        stream.push(b'Z' ^ 0x7F);
        stream.push(b'Z' ^ 0x9A);
        for &val in &[
            (payload.len() as u32).to_le_bytes(),
            (data.len() as u32).to_le_bytes(),
        ] {
            for i in 0..4 {
                stream.push(val[i] ^ key ^ CZ_HEADER_KEY[i]);
            }
        }
        stream.extend_from_slice(&data);
        let out = cz_filter(&stream, payload.len() as u64).unwrap();
        assert_eq!(out, payload);
    }
}
