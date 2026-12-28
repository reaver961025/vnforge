#!/usr/bin/env python3
"""Unison Shift PAC + DAT fixture generator (100% free content).

Layout per marcussacana/UnisonShiftManager (PAC.cs / DAT.cs): `PAC ` 0x800
header with the 0x7F8 dummy region, 0x28 index records (name[0x20], u32
length, u32 absolute offset); DAT scripts start with `$TXT_LIST__`, a 4-byte
encryption marker at 0x10 (nonzero = encrypted) and an aluigi-scheme body
(per-dword rotate-left of the first byte + XOR 0x084DF873^0xFF987DEE, the
last len%4 content bytes stay plain)."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u32(v):
    return struct.pack("<I", v)


def rotl8(v, n):
    if n == 0:
        return v
    return ((v << n) | (v >> (8 - n))) & 0xFF


def rotr8(v, n):
    if n == 0:
        return v
    return ((v >> n) | (v << (8 - n))) & 0xFF


def dat_encrypt(body, marker=b"\xFE\xDC\xBA\x98"):
    """DAT.cs Encrypt: 0x10-byte header prepended, then per dword (skipping
    the trailing len%4 content bytes): XOR the word, then rotate the first
    byte RIGHT by (4+k)%8."""
    header = b"$TEXT_LIST__" + marker
    result = bytearray(header + body)
    missing = len(body) % 4
    stop = 0x10 + len(body) - missing
    k = 0
    for i in range(0x10, stop, 4):
        dw = struct.unpack_from("<I", result, i)[0] ^ (0x084DF873 ^ 0xFF987DEE)
        struct.pack_into("<I", result, i, dw)
        result[i] = rotr8(result[i], (4 + k) % 8)
        k += 1
    return bytes(result)


def dat_records(entries):
    out = bytearray()
    for rid, text in entries:
        out += u32(rid)
        out += text.encode("shift-jis") + b"\x00"
    return bytes(out)


def build():
    # ---- encrypted script (unisonshift.dat / ev01.dat inside the PAC)
    ev01 = dat_encrypt(dat_records([
        (0x1001, "封鎖された学園の、静かな廊下。"),
        (0x1002, "「出口を探そう」と彼女は囁いた。"),
        (0x1003, "硝子越しに夕陽が沈んでいく。"),
        (0x1004, "誰もいない教室に、微かな物音。"),
    ]))
    with open(os.path.join(OUT, "unisonshift.dat"), "wb") as f:
        f.write(ev01)

    # ---- plain script (sys.dat, marker all zero)
    # plain file: per DAT.cs the first BODY dword must be zero, so the
    # first record carries id 0 (the opaque header bytes at 12..16 are
    # independent of the encryption state).
    sysdat = b"$TEXT_LIST__" + b"\x00\x00\x00\x00" + dat_records([
        (0x0000, "システム：セーブ"),
        (0x0002, "システム：ロード"),
        (0x0003, "システム：終了"),
    ])
    grp = b"\x89PNGfake-asset-blob" + bytes(range(32))

    entries = [
        ("ev01.dat", ev01),
        ("sys.dat", sysdat),
        ("ui.grp", grp),
    ]
    header = bytearray(b"PAC " + u32(0) + u32(len(entries)))
    header += bytes((i * 13 + 7) & 0xFF for i in range(0x7F8))  # opaque dummy
    total_header = 0x804 + 0x28 * len(entries)
    out = bytearray(header)
    rel = 0
    for name, blob in entries:
        nb = name.encode("ascii")
        rec = nb + b"\x00" * (0x20 - len(nb))
        rec += u32(len(blob)) + u32(total_header + rel)
        out += rec
        rel += len(blob)
    for _, blob in entries:
        out += blob
    with open(os.path.join(OUT, "unisonshift.pac"), "wb") as f:
        f.write(bytes(out))
    print("unisonshift.pac", len(out), "bytes; unisonshift.dat", len(ev01), "bytes")


if __name__ == "__main__":
    build()
