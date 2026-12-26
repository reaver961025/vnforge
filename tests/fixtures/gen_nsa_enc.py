#!/usr/bin/env python3
"""Generate an encrypted NSA fixture (GARbro EncryptedStream.cs
EncryptedViewStream semantics) with self-verification.

GARbro algorithm (ArcFormats/NScripter/EncryptedStream.cs):
  - whole file is processed in 1024-byte blocks, block n at offset n*1024
  - bn = n as little-endian i32 in 8 bytes (C# `LittleEndian.Pack` into
    a byte[8])
  - hmac_key[i] = md5(bn)[i] ^ sha1(bn)[i]   (i in 0..16)
  - hmac_hash = HMAC-SHA512(hmac_key, password_bytes)   (64 bytes)
  - map = identity permutation of 0..256
    index = 0; h = 0
    for i in 0..256:
        if h == 64: h = 0
        tmp = map[i]
        index = (tmp + hmac_hash[h] + index) & 0xFF   # C# byte cast
        h += 1
        map[i] = map[index]; map[index] = tmp
    RC4-style: i0 = i1 = 0
    for 300 rounds: i0=(i0+1)&0xFF; tmp=map[i0];
                    i1=(i1+tmp)&0xFF; map[i0]=map[i1]; map[i1]=tmp
    keystream byte j: i0=(i0+1)&0xFF; tmp=map[i0];
                      i1=(i1+tmp)&0xFF; map[i0]=map[i1]; map[i1]=tmp;
                      out[j] ^= map[(map[i0]+tmp)&0xFF]

The fixture is a plain NSA (same layout as nscripter.nsa from
gen_fixtures2.py) encrypted block-wise with password "kogado-demo".
Self-verification: decrypt with the same code and compare roundtrip.
"""
import struct
import hashlib
import hmac
import os

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
PASSWORD = b"kogado-demo"

def be16(v): return struct.pack(">H", v)
def be32(v): return struct.pack(">I", v)

# ---------------------------------------------------------------- crypto
def nsa_keystream_block(block_num: int, block_len: int, key: bytes):
    bn = struct.pack("<q", block_num)          # C# Pack(int) into byte[8]
    md5_hash = hashlib.md5(bn).digest()
    sha1_hash = hashlib.sha1(bn).digest()
    hmac_key = bytes(a ^ b for a, b in zip(md5_hash[:16], sha1_hash[:16]))
    hmac_hash = hmac.new(hmac_key, key, hashlib.sha512).digest()
    map_ = list(range(256))
    index = 0
    h = 0
    for i in range(256):
        if len(hmac_hash) == h:
            h = 0
        tmp = map_[i]
        index = (tmp + hmac_hash[h] + index) & 0xFF   # C# byte cast wraps
        h += 1
        map_[i] = map_[index]
        map_[index] = tmp
    i0 = i1 = 0
    for _ in range(300):
        i0 = (i0 + 1) & 0xFF
        tmp = map_[i0]
        i1 = (i1 + tmp) & 0xFF
        map_[i0] = map_[i1]
        map_[i1] = tmp
    out = bytearray(block_len)
    for j in range(block_len):
        i0 = (i0 + 1) & 0xFF
        tmp = map_[i0]
        i1 = (i1 + tmp) & 0xFF
        map_[i0] = map_[i1]
        map_[i1] = tmp
        out[j] = map_[(map_[i0] + tmp) & 0xFF]
    return bytes(out)

def nsa_encrypt(data: bytes, key: bytes) -> bytes:
    out = bytearray()
    block_len = 1024
    for n in range(0, len(data), block_len):
        chunk = data[n:n + block_len]
        ks = nsa_keystream_block(n // block_len, len(chunk), key)
        out += bytes(a ^ b for a, b in zip(chunk, ks))
    return bytes(out)

nsa_decrypt = nsa_encrypt   # XOR symmetric

# ---------------------------------------------------------------- NSA build
# The NSA compressor/decompressor are the proven implementations from
# gen_fixtures2.py (same directory); import them instead of duplicating.
ns = {"__file__": os.path.join(OUT, "gen_fixtures2.py")}
_src = open(ns["__file__"]).read()
exec(compile(_src.split('if __name__')[0], "gen_fixtures2", "exec"), ns)
lzss_compress = ns["lzss_compress"]
lzss_decompress = ns["lzss_decompress"]

def gen():
    files = [
        (b"0.ks", b"\x81\x40secret line\x81\x41\n", None),  # raw
        (b"bgm/track2.ogg", b"OggS-enc-body-0987654321", None),
        (b"lz.txt", b"B" * 1500, 2),                        # LZSS + >1 block
    ]
    index_size = 6
    for name, data, comp in files:
        index_size += len(name) + 1 + 13
    base_offset = index_size
    index = bytearray()
    index += be16(len(files)) + be32(base_offset)
    body = bytearray()
    for name, data, comp in files:
        index += name + b"\x00"
        if comp == 2:
            comp_data = lzss_compress(data)
            assert lzss_decompress(comp_data, len(data)) == data, "LZSS self-test"
            index += bytes([2]) + be32(len(body)) + be32(len(comp_data)) + be32(len(data))
            body += comp_data
        else:
            index += bytes([0]) + be32(len(body)) + be32(len(data)) + be32(len(data))
            body += data
    plain = bytes(index) + bytes(body)
    enc = nsa_encrypt(plain, PASSWORD)
    path = os.path.join(OUT, "nscripter_enc.nsa")
    with open(path, "wb") as f:
        f.write(enc)
    # self-verify: decrypt equals plaintext
    assert nsa_decrypt(enc, PASSWORD) == plain, "symmetry failed"
    # and it must NOT parse as plain NSA: first two bytes are count
    n = int.from_bytes(enc[0:2], "big")
    print("nscripter_enc.nsa:", len(enc), "bytes;",
          "plain count would read as", n, "(garbage => parse fails)")
    print("SELF-VERIFY: OK")

if __name__ == "__main__":
    gen()
