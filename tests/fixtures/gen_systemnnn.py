#!/usr/bin/env python3
"""system-nnn `.spt` fixture generator (100% free content).

Mirrors the block layout of PicosonSoft/system-nnn-translator
(extract.cpp / inject.cpp): XOR layer (every dword ^ 0xFFFFFFFF), 8-word
header block, a message block (tags 0x66660001 0x55550002 0x44440002,
u32-unit absolute pointer table, 4-byte-padded CP932 strings) and a string
block (tags ... 0x44440001) whose pointers reference the *message* block's
string pool — that is how inject.cpp relocates them, so the fixture must do
the same to stay a faithful test vector."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u32(v):
    return struct.pack("<I", v)


def sjis(s):
    return s.encode("shift-jis")


def padded(sjis_bytes):
    """inject.cpp: strlen + (4 - strlen % 4) zero padding (an aligned
    length gains a full extra zero word)."""
    n = len(sjis_bytes)
    pad = 4 if n % 4 == 0 else 4 - (n % 4)
    return sjis_bytes + b"\x00" * pad


def xor_layer(data):
    return bytes(b ^ 0xFF for b in data)


def build():
    strings = [
        "こんばんは、お客様。",
        "夜の街に霧が立ちこめている。",
        "犯人はいない……と思いたいだけだよ。",
        "culprit: the one who lies.",
        "それでは、ごゆっくり。",
    ]
    blobs = [padded(sjis(s)) for s in strings]

    # ---- message block: [size][3 tags][pointers][string data]
    # laid out after the header block (8 words).
    msg_start_words = 8
    count = len(strings)
    data_bytes = sum(len(b) for b in blobs)
    msg_words = 4 + count + data_bytes // 4
    msg = bytearray()
    msg += u32(msg_words)
    msg += u32(0x66660001) + u32(0x55550002) + u32(0x44440002)
    # string data starts (in u32 units) right after the pointer table
    addr = (msg_start_words + 4 + count) * 4  # bytes
    ptrs = []
    for b in blobs:
        ptrs.append(addr)
        addr += len(b)
    for p in ptrs:
        msg += u32(p // 4)
    for b in blobs:
        msg += b
    assert len(msg) % 4 == 0
    assert len(msg) // 4 == msg_words, (len(msg), msg_words)

    # ---- string block: [size][3 tags ...01][pointers][own string data]
    # Per inject.cpp: pointers live at words 4.. and target the block's own
    # string data; word[4] doubles as the loop bound (the table ends where
    # its first target begins), so the pointed-to data follows the table.
    str_start_words = 8 + msg_words
    labels = ["ラベルA", "選択肢い", "エンドロール"]
    label_blobs = [padded(sjis(s)) for s in labels]
    str_ptrs = []
    addr = (str_start_words + 4 + len(labels)) * 4
    for b in label_blobs:
        str_ptrs.append(addr)
        addr += len(b)
    str_words = 4 + len(labels) + sum(len(b) for b in label_blobs) // 4
    strs = bytearray()
    strs += u32(str_words)
    strs += u32(0x66660001) + u32(0x55550002) + u32(0x44440001)
    for p in str_ptrs:
        strs += u32(p // 4)
    for b in label_blobs:
        strs += b
    assert len(strs) // 4 == str_words

    # ---- header block (8 words, size 8)
    header = bytearray()
    header += u32(8)  # Offset: header block size in words
    header += u32(0x00FF00FF)  # Identity
    header += u32(1)  # Code
    header += u32(0)  # TableType
    header += u32(count)  # MessageCount
    header += u32(8 + 4)  # MessageTable: word index of first pointer
    header += u32(len(labels))  # StringCount
    header += u32(str_start_words + 4)  # StringTable: word index of first pointer

    # ---- filler block (verbatim kind): word[0] counts itself
    filler = bytearray()
    filler += u32(4)
    filler += u32(0xAABBCCDD) + u32(0) + u32(0x01020304)

    decoded = bytes(header + msg + strs + filler)
    assert len(decoded) % 4 == 0

    with open(os.path.join(OUT, "systemnnn.spt"), "wb") as f:
        f.write(xor_layer(decoded))
    print("systemnnn.spt", len(decoded), "bytes (decoded)")


if __name__ == "__main__":
    build()
