#!/usr/bin/env python3
"""Whale `.dat` fixture generator (100% free content).

Layout per vn-tools/whale-tools `archiver` (VERSION 2): u32 count ^
0x26ACA46E, keyed 21-byte table entries (CRC-64/ECMA-182 name hashes), type
2 zlib scripts XORed per-dword with hash ^ crc64(title), type 1 payloads
XORed block-wise with the name, type 0 plain."""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u32(v): return struct.pack("<I", v)


def crc64(data):
    POLY = 0x42F0E1EBA9EA3693
    crc = 0xFFFFFFFFFFFFFFFF
    for b in data:
        for i in range(7, -1, -1):
            bit = ((crc >> 63) ^ ((b >> i) & 1)) & 1
            crc = ((crc << 1) & 0xFFFFFFFFFFFFFFFF)
            if bit:
                crc ^= POLY
    return crc ^ 0xFFFFFFFFFFFFFFFF


assert crc64(b"123456789") == 0x62EC59E3F1A4F00A  # matches whale-tools crc64.py

TITLE = "vnforge whale fixture"
SCRIPT_HASH = crc64(TITLE.encode("shift-jis"))


def script_xor(buf, key32):
    out = bytearray(buf)
    for i in range(0, len(out) - len(out) % 4, 4):
        dw = struct.unpack_from("<I", out, i)[0] ^ key32
        struct.pack_into("<I", out, i, dw)
    return bytes(out)


def build():
    entries = []  # (hash, type, name, blob_builder)

    # ---- type 2 script
    script = "free whale script: scene 01\r\nOP:load bg01\r\nTXT:free-content only\r\n".encode("shift-jis")
    comp = zlib.compress(script, 9)
    h_script = crc64(b"\\ev01.dat")
    key32 = (h_script ^ SCRIPT_HASH) & 0xFFFFFFFF
    comp = script_xor(comp, key32)
    entries.append((h_script, 2, None, comp, len(script)))

    # ---- type 1 obfuscated asset (name needed)
    bmp = b"BM" + b"W" * 46
    name1 = "data/title.bmp"
    nb1 = name1.encode("shift-jis")
    # block-wise XOR with the first len-1 name bytes
    block = len(bmp) // len(nb1)
    obf = bytearray(bmp)
    pos = 0
    for j in range(len(nb1) - 1):
        for _ in range(block):
            obf[pos] ^= nb1[j]
            pos += 1
    entries.append((crc64(nb1), 1, name1, bytes(obf), len(bmp)))

    # ---- type 0 plain asset
    plain = b"whale plain asset\r\n" * 4
    name2 = "readme.txt"
    entries.append((crc64(name2.encode("shift-jis")), 0, name2, plain, len(plain)))

    count = len(entries)
    cursor = 4 + 21 * count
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
        recs += struct.pack("<Q", h)
        recs += bytes([ty ^ (h & 0xFF)])
        recs += u32(offset ^ low) + u32(size_comp ^ low) + u32(orig ^ low)
        cursor += len(blob)
    # layout per archiver pack(): table right after the count, blobs after
    out = bytearray(u32(count ^ 0x26ACA46E)) + recs
    for h, ty, name, blob, orig in entries:
        out += blob
    with open(os.path.join(OUT, "whale.dat"), "wb") as f:
        f.write(bytes(out))

    # ---- names list (only the non-script entries)
    with open(os.path.join(OUT, "whale_names.lst"), "w", encoding="utf-8") as f:
        f.write("data/title.bmp\nreadme.txt\n")

    print("whale.dat", len(out), "bytes; script hash", hex(SCRIPT_HASH))


if __name__ == "__main__":
    build()
