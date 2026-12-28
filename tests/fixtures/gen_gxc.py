#!/usr/bin/env python3
"""GXC engine `.sce` fixture (CRPT-wrapped GSCE script).

Python port of Karaik/GXC_engine_tools `sce_common.py` (page cipher:
MSVC-rand LCG keystream + position-walk diffusion) and
`script/gsce_common.py` + `script/sections/textpool.py` (decrypted GSCE
layout: 0x100 header, text pool of {i32 id, u32 len, bytes} entries at
`len - text_span`). Free content, Shift-JIS pool (enc flag 2 — the
reference game 仁義なき乙女 layout).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

MAGIC = b"CRPT"
HEADER_SIZE = 0x20
PAGE_SIZE = 0x400
VERSION = 0x00030001

_LCG_A = 0x41C64E6D
_LCG_C = 0x3039
_LCG_SEED = 0x915354A9

def build_key() -> bytes:
    state = _LCG_SEED
    out = bytearray()
    for _ in range(256):
        out += state.to_bytes(4, "little")
        state = (state * _LCG_A + _LCG_C) & 0xFFFFFFFF
    return bytes(out[:256])

KEY = build_key()

def encrypt_page(plain: bytes, version: int) -> bytes:
    assert len(plain) == PAGE_SIZE
    buf = bytearray(plain)
    if version == VERSION:
        for i in range(256):
            buf[i] ^= KEY[i]
    cipher = bytearray(PAGE_SIZE)
    cipher[0x2C] = buf[0]
    idx = 67
    for pos in range(1, PAGE_SIZE):
        cipher[idx] = buf[pos] ^ buf[pos - 1]
        idx = (idx + 23) & 0x3FF
    return bytes(cipher)

# ------------------------------------------------------------- GSCE body

def gsce_header(text_span: int, title: str) -> bytes:
    h = bytearray(0x100)
    h[0:4] = b"GSCE"
    struct.pack_into("<H", h, 0x04, 0x0003)   # type0
    struct.pack_into("<H", h, 0x06, 0x0001)   # type1
    struct.pack_into("<H", h, 0x08, 2)        # encoding_flag: SJIS
    struct.pack_into("<H", h, 0x0A, 0)        # v191
    struct.pack_into("<I", h, 0x0C, 1)        # skip_count
    struct.pack_into("<I", h, 0x10, 0)        # count_0x100
    struct.pack_into("<I", h, 0x18, 0)        # count_0x20
    struct.pack_into("<I", h, 0x1C, text_span)  # text_span
    struct.pack_into("<I", h, 0x34, 0)        # count_tableA
    struct.pack_into("<I", h, 0x38, 0)        # count_tableB
    struct.pack_into("<I", h, 0x3C, 0)        # count_tableC
    struct.pack_into("<I", h, 0x48, 0)        # count_tableD
    struct.pack_into("<I", h, 0x4C, 0)        # count_tableE
    h[0x50:0x54] = title.encode("shift-jis")[:4]
    struct.pack_into("<I", h, 0xE0, 0)        # count_tableA_dup
    h[0xE8:0xEC] = b"1.00"
    return bytes(h)

def build():
    # Text pool entries: {i32 id (>= 0), u32 len, SJIS bytes}.
    entries = [
        (0, "仁義なき乙女、はじまりの街。"),
        (1, "「今日も平和だね」と彼女が笑う。"),
        (2, "選択肢：助太刀する"),
        (3, "選択肢：様子を見る"),
    ]
    pool = bytearray()
    for idx, text in entries:
        b = text.encode("shift-jis")
        pool += struct.pack("<iI", idx, len(b)) + b
    pool += struct.pack("<iI", -1, 0)  # invalid marker ends the pool
    pool += b"\xAA\xBB\xCC\xDD"        # intra-span tail (kept verbatim)

    header = gsce_header(len(pool), "テスト")
    skip = bytes(288)                  # enc 2 => skip block size 288
    body = header + skip + pool
    # pad the plain to a page multiple
    pages = -(-len(body) // PAGE_SIZE)
    padded = body + b"\x00" * (pages * PAGE_SIZE - len(body))

    out = bytearray(HEADER_SIZE)
    out[0:4] = MAGIC
    struct.pack_into("<I", out, 0x04, VERSION)
    struct.pack_into("<I", out, 0x08, len(body))  # stored length
    for i in range(pages):
        out += encrypt_page(padded[i * PAGE_SIZE:(i + 1) * PAGE_SIZE], VERSION)
    with open(os.path.join(OUT, "gxc.sce"), "wb") as f:
        f.write(bytes(out))
    print(
        "gxc.sce", len(out), "bytes — GSCE", len(body), "bytes,",
        pages, "pages, pool", len(pool), "bytes,",
        len(entries), "strings",
    )

if __name__ == "__main__":
    build()
