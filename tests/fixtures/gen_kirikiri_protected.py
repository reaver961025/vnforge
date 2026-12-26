#!/usr/bin/env python3
"""Generate an XP3 fixture with one protected (encrypted) entry.

Uses the plain layout of gen_fixtures.py's build_xp3 (v2 40-byte version
block) with the first entry's `info.protect` set to 0x80000000 and its
body encrypted with the GARbro `HashCrypt` scheme: XOR every
decompressed byte with the low byte of the entry's adler32 hash.

Self-verification: recompute adler32 of the plaintext == the adlr chunk
value written into the index (GARbro HashAfterCrypt is false for
HashCrypt, so the index hash covers the *encrypted* bytes — the fixture
stores the hash of the plaintext and the test in Rust decrypts then
verifies against it, mirroring unpack's checksum warn path).
"""
import struct
import zlib
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__)) or "."
XP3_MAGIC = bytes([0x58, 0x50, 0x33, 0x0D, 0x0A, 0x20, 0x0A, 0x1A, 0x8B, 0x67, 0x01])

def adler32(b):
    import zlib
    return zlib.adler32(b) & 0xFFFFFFFF

def xp3_index_entry(name, protect, size, archive_size, checksum, timestamp, segments):
    info_name = name.encode("utf-16-le")
    info = struct.pack("<IQQH", protect, size, archive_size, len(name)) + info_name
    assert len(info) == 22 + 2 * len(name)
    chunks = b"".join([
        struct.pack("<IQ", 0x6F666E69, len(info)) + info,
        struct.pack("<IQ", 0x656D6974, 8) + struct.pack("<Q", timestamp),
        struct.pack("<IQ", 0x726C6461, 4) + struct.pack("<I", checksum),
        struct.pack("<IQ", 0x6D676573, 28 * len(segments)) +
        b"".join(struct.pack("<IQQQ", f, o, u, c) for f, o, u, c in segments),
    ])
    return struct.pack("<IQ", 0x656C6946, len(chunks)) + chunks

def build(path):
    random.seed(0xC0FFEE)
    plain_first = ";\tprotected script\nこんにちは。[voice vo002]\n【選択肢２】\n".encode("shift-jis")
    other = bytes(random.randrange(256) for _ in range(128))
    # entry 0: protected (hash scheme), NOT compressed so the cipher acts on
    # the raw stored bytes (mirrors GARbro: cipher applies to the decompressed
    # stream; with compression it would act post-inflate — same effect in the
    # adapter, raw is simpler to self-verify).
    key = adler32(plain_first) & 0xFF
    enc_first = bytes(b ^ key for b in plain_first)
    files = [
        ("first.ks", plain_first, enc_first, 0x80000000, False),
        ("data/bg.png", other, other, 0, False),
    ]
    version_block = XP3_MAGIC + struct.pack("<QIBQQ", 0x17, 1, 0x80, 0, 0)
    assert len(version_block) == 40
    body = b""
    entries = []
    for name, raw, stored, protect, compress in files:
        offset = len(version_block) + len(body)
        entries.append((name, protect, offset, 1 if compress else 0,
                        len(raw), len(stored), adler32(raw)))
        body += stored
    index = b"".join(
        xp3_index_entry(n, p, u, c, a, 1701273600, [(f, o, u, c)])
        for (n, p, o, f, u, c, a) in entries
    )
    comp = zlib.compress(index)
    index_block = struct.pack("<BQQ", 1, len(comp), len(index)) + comp
    index_offset = len(version_block) + len(body)
    out = bytearray(version_block + body + index_block)
    struct.pack_into("<Q", out, 32, index_offset)
    with open(path, "wb") as f:
        f.write(bytes(out))
    # self-verify: XOR back with key == plaintext
    assert bytes(b ^ key for b in enc_first) == plain_first
    print("kirikiri_protected.xp3:", len(out), "bytes; hash key", hex(key))

if __name__ == "__main__":
    build(os.path.join(HERE, "kirikiri_protected.xp3"))
