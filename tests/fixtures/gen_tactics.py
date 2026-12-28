#!/usr/bin/env python3
"""Tactics ADV `VisualCode` fixture generator (100% free content).

Layout per crskycode/Tactics_Script_Tool (Script.cs): i32 opcode stream
(< 512) with per-opcode operand patterns, a 0xFFED separator, then the
NUL-terminated CP932 string pool referenced by absolute i32 addresses."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def i32(v):
    return struct.pack("<i", v)


def f32(v):
    return struct.pack("<f", v)


def build():
    code = bytearray()
    refs = []  # (slot offset in file, string)
    strings = []

    def s(text):
        strings.append(text)
        # slot position will be patched with the final pool address
        slot = None
        return slot

    # opcode 0x24: i32 s i32 i32 (a string-bearing misc opcode)
    code += i32(0x24)
    code += i32(7)
    refs.append((len(code), "bg/ev_summer.bmp"))
    code += i32(0)  # placeholder for the string ref
    code += i32(100)
    code += i32(1)

    # three dialogue opcodes 0x69 (four string refs each)
    dialogues = [
        ("有栖川 遥", "ARISAWA_HARUKA", "v\\har0101.ogg", "夏の終わりの教室で、彼女は静かに微笑んだ。"),
        ("有栖川 遥", "ARISAWA_HARUKA", "v\\har0102.ogg", "「ねえ、あの声が聞こえる？」と彼女は囁いた。"),
        ("謎の少女X", "MYSTERY_GIRL", "v\\sys0103.ogg", "蝉の声だけが、夕暮れの廊下に響いていた。"),
    ]
    # fix the third speaker (python tuple typo guard): plain string
    dialogues[2] = ("謎の少女", "MYSTERY_GIRL", "v\\sys0103.ogg", dialogues[2][3])
    for disp, name, voice, text in dialogues:
        code += i32(0x69)
        for s_ in (disp, name, voice, text):
            refs.append((len(code), s_))
            code += i32(0)  # placeholder

    # opcode 0x39: f32 f32
    code += i32(0x39) + f32(1.5) + f32(2.5)
    # opcode 0x2E: 7 i32s
    code += i32(0x2E) + b"".join(i32(k) for k in range(7))
    # opcode 0x00 (end)
    code += i32(0x00)

    # separator
    code += i32(0xFFED)

    # pool: each string NUL-terminated, 4-byte aligned (the tool's
    # WriteAlignmentBytes(4))
    pool = bytearray()
    addr_of = {}
    for slot, text in refs:
        if text in addr_of:
            continue
        b = text.encode("shift-jis")
        addr_of[text] = len(code) + len(pool)
        pool += b + b"\x00"
        while len(pool) % 4:
            pool += b"\x00"

    out = bytes(code) + bytes(pool)
    # patch the string reference slots
    buf = bytearray(out)
    for slot, text in refs:
        addr = addr_of[text]
        buf[slot:slot + 4] = i32(addr)
    with open(os.path.join(OUT, "tactics.bin"), "wb") as f:
        f.write(bytes(buf))
    print("tactics.bin", len(buf), "bytes,", len(refs), "string refs")


if __name__ == "__main__":
    build()
