#!/usr/bin/env python3
"""Whale `.dat` fixture generator (100% free content) — v2 AND v1.

Layout per vn-tools/whale-tools `archiver`: v2 (LE, CRC-64/ECMA-182 name
hashes, 21-byte rows) and v1 (BE, CRC-32 name hashes, 17-byte rows); count ^
0x26ACA46E; type-2 scripts = zlib XORed per-dword with hash ^ crc(title);
type-1 payloads XORed block-wise with the name; type-0 plain. Script text
follows the WhaleScript.cs (VNTranslationTools) line grammar."""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u32(v): return struct.pack("<I", v)
def be32(v): return struct.pack(">I", v)


def crc64(data):
    POLY = 0x42F0E1EBA9EA3693
    crc = 0xFFFFFFFFFFFFFFFF
    for b in data:
        for i in range(7, -1, -1):
            bit = ((crc >> 63) ^ ((b >> i) & 1)) & 1
            crc = (crc << 1) & 0xFFFFFFFFFFFFFFFF
            if bit:
                crc ^= POLY
    return crc ^ 0xFFFFFFFFFFFFFFFF


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


assert crc64(b"123456789") == 0x62EC59E3F1A4F00A

TITLE = "vnforge whale fixture"


def script_xor(buf, key32):
    out = bytearray(buf)
    for i in range(0, len(out) - len(out) % 4, 4):
        dw = struct.unpack_from("<I", out, i)[0] ^ key32
        struct.pack_into("<I", out, i, dw)
    return bytes(out)


SCRIPT = (
    "*scene01\r\n"
    "\r\n"
    "CS bg=school_corridor.png\r\n"
    "【三日月,V01】「夜の校舎には、[n]彼女の影だけが残っていた。」\r\n"
    "蝉の声だけが、夕暮れに響いていた。\r\n"
    "SELECT " + '"校舎裏へ向かう,*ev_back" "教室で待つ,*ev_wait"' + "\r\n"
    "MS.HS se=sysshutter " + '"システム音が鳴り響いた。" cd=none' + "\r\n"
    "CS 42\r\n"
)


def build(version):
    if version == 1:
        hash_fn = crc32
        hpack = lambda h: be32(h & 0xFFFFFFFF)
        fld = be32
        entry_len = 17
    else:
        hash_fn = crc64
        hpack = lambda h: struct.pack("<Q", h)
        fld = u32
        entry_len = 21
    script_hash = hash_fn(TITLE.encode("shift-jis"))
    script = SCRIPT.encode("shift-jis")
    comp = script_xor(zlib.compress(script, 6), (hash_fn(b"\\ev01.dat") ^ script_hash) & 0xFFFFFFFF)

    bmp = b"BM" + b"W" * 46
    name1 = "data/title.bmp"
    nb1 = name1.encode("shift-jis")
    block = len(bmp) // len(nb1)
    obf = bytearray(bmp)
    pos = 0
    for j in range(len(nb1) - 1):
        for _ in range(block):
            obf[pos] ^= nb1[j]
            pos += 1

    plain = b"whale plain asset\r\n" * 4
    name2 = "readme.txt"

    entries = [
        (hash_fn(b"\\ev01.dat"), 2, None, comp, len(script)),
        (hash_fn(nb1), 1, name1, bytes(obf), len(bmp)),
        (hash_fn(name2.encode("shift-jis")), 0, name2, plain, len(plain)),
    ]

    count = len(entries)
    cursor = 4 + entry_len * count
    recs = bytearray()
    for h, ty, name, blob, orig in entries:
        low = h & 0xFFFFFFFF
        offset = cursor
        size_comp = len(blob)
        if ty != 2 and name is not None:
            nb = name.encode("shift-jis")
            offset ^= nb[len(nb) >> 1]
            size_comp ^= nb[len(nb) >> 2]
            orig ^= nb[len(nb) >> 3]
        recs += hpack(h)
        recs += bytes([ty ^ (h & 0xFF)])
        recs += fld(offset ^ low) + fld(size_comp ^ low) + fld(orig ^ low)
        cursor += len(blob)

    out = bytearray((be32 if version == 1 else u32)(count ^ 0x26ACA46E)) + recs
    for _, _, _, blob, _ in entries:
        out += blob
    name = "whale_v1.dat" if version == 1 else "whale.dat"
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(bytes(out))
    return bytes(out)


if __name__ == "__main__":
    v2 = build(2)
    v1 = build(1)
    print("whale.dat", len(v2), "bytes; whale_v1.dat", len(v1), "bytes")
