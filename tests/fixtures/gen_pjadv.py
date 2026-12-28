#!/usr/bin/env python3
"""Generate PJADV engine fixtures (ZQF-ReVN/RxPJADV, Core/*.cpp).

Files, all free content:
- textdata.bin : "PJADV_TF0001" + u32 count + cp932 strings, each followed by
  a second NUL (text_ptr advances len+2). Offsets referenced from scenario
  commands are ABSOLUTE file offsets.
- scenario.dat : "PJADV_SF0001" + u32 flag + 16 unknown bytes + command
  stream. Command size = first byte of the op dword (0x00 or >0x7F -> 4 raw
  bytes). Text ops (all little-endian dwords):
    0x80000307 [voice_seq, name_foa, msg_foa, msg_seq, un, stack] (7 dwords)
    0x80000406 [un, name_foa, msg_foa, un, un]                     (6 dwords)
    0x01010804 [text_foa, un, un]  select                          (4 dwords)
    0x01000D02 [text_foa]          chapter                         (2 dwords)
    0x03000303 [un, text_foa]      save/load comment               (3 dwords)
- pjadv.pak    : "GAMEDAT PAC2" pack: u32 count + names[32] + {offset u32
  (relative to end of header), size u32} + data (Pack_V2.cpp).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
sjis = lambda s: s.encode("shift-jis")


def build_textdata():
    strings = [
        "春日",                      # speaker name
        "こんにちは、世界。",        # msg 0
        "これはPJADVテスト用のセリフです。",  # msg 1
        "選択肢Ａ",                  # select
        "選択肢Ｂ",
        "第一章　出会い",            # chapter
        "セーブコメント",            # save/load comment
        "システム文字列",            # unreferenced
    ]
    out = bytearray(b"PJADV_TF0001" + struct.pack("<I", len(strings)))
    offsets = {}
    for s in strings:
        offsets[s] = len(out)
        out += sjis(s) + b"\x00\x00"
    with open(os.path.join(OUT, "textdata.bin"), "wb") as f:
        f.write(bytes(out))
    print("textdata.bin", len(out), "bytes")
    return strings, offsets


def build_scenario(strings, offsets):
    off = lambda s: offsets[s]
    cmds = []
    # dialogue with speaker (7 dwords)
    cmds += [0x80000307, 0, off("春日"), off("こんにちは、世界。"), 1, 0x00030000, 1]
    # dialogue without speaker (6 dwords)
    cmds += [0x80000406, 0, 0, off("これはPJADVテスト用のセリフです。"), 0, 0]
    # filler command (1 dword)
    cmds += [0x01010101]
    # raw data dword: first byte IN FILE (the LE low byte) is 0x82 > 0x7F,
    # so the command walker skips it as opaque data
    cmds_raw = [0x01000082]
    # select (4 dwords)
    cmds += [0x01010804, off("選択肢Ａ"), 0, 0]
    # select, second opcode variant (3 dwords)
    cmds += [0x01010203, off("選択肢Ｂ"), 0]
    # chapter (2 dwords)
    cmds += [0x01000D02, off("第一章　出会い")]
    # save/load comment (3 dwords)
    cmds += [0x03000303, 0, off("セーブコメント")]

    out = bytearray(b"PJADV_SF0001" + struct.pack("<I", 2) + b"\x00" * 16)
    # Command stream: cmds is a flat dword list; the raw data dword (first
    # byte 0x82 > 0x7F) is spliced between the filler and the first select.
    flat = []
    flat += cmds[:14]          # dialogue 0 (7) + dialogue 1 (6) + filler (1)
    flat += cmds_raw           # raw data dword
    flat += cmds[14:]          # selects, chapter, comment
    for c in flat:
        out += struct.pack("<I", c)
    with open(os.path.join(OUT, "scenario.dat"), "wb") as f:
        f.write(bytes(out))
    print("scenario.dat", len(out), "bytes")


def build_pak():
    entries = []
    for name in ["scenario.dat", "textdata.bin"]:
        with open(os.path.join(OUT, name), "rb") as f:
            entries.append((name, f.read()))
    entries.append(("readme.txt", b"PJADV free fixture - plain entry"))
    count = len(entries)
    header_size = 16 + 32 * count + 8 * count
    out = bytearray(b"GAMEDAT PAC2" + struct.pack("<I", count))
    for name, _ in entries:
        b = name.encode("ascii")
        assert len(b) < 32
        out += b + b"\x00" * (32 - len(b))
    off = 0
    for _, blob in entries:
        out += struct.pack("<II", off, len(blob))
        off += len(blob)
    for _, blob in entries:
        out += blob
    with open(os.path.join(OUT, "pjadv.pak"), "wb") as f:
        f.write(bytes(out))
    print("pjadv.pak", len(out), "bytes")


if __name__ == "__main__":
    strings, offsets = build_textdata()
    build_scenario(strings, offsets)
    build_pak()
