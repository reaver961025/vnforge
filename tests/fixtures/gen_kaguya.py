#!/usr/bin/env python3
"""Kaguya fixture generator (100% free content).

Layout per crskycode/Kaguya_Tool: MsgTool/MsgFile.cs (`[SCR-MESSAGE]` +
`ver4.0`, XOR'd i16-length CP932 string lists, message blobs with UTF-16LE
voice refs, plain command list) and Link6_Tool/Link6.cs (LINK6 + i16 0 +
byte-length archive name, size-prefixed chunks with u16-length UTF-16LE
names, u32 0 terminator)."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u16(v): return struct.pack("<H", v)
def u32(v): return struct.pack("<I", v)


def build_message_dat():
    sig = b"[SCR-MESSAGE]" + b"ver4.0"
    encrypted = 1
    key = 0x7A

    def xstr(s):
        b = s.encode("shift-jis")
        if encrypted:
            b = bytes(c ^ key for c in b)
        return u16(len(b)) + b

    names = ["主人公", "三日月・ナギ", "謎の少女"]
    choices = ["物語を進む", "街へ向かう"]

    def msg(text, voices):
        t = text.encode("shift-jis")
        blob = bytearray()
        blob += u32(len(t)) + t
        blob += bytes([len(voices)])
        for v in voices:
            vb = v.encode("utf-16-le")
            blob += vb + u16(0)
        if encrypted:
            blob = bytes(c ^ key for c in blob)
        return u32(len(blob)) + blob

    messages = [
        msg("夜明けの街は、まだ眠りの中にあった。", ["v\\NAGI0100.ogg"]),
        msg("「封印を解く者は、三人目だ」と彼女は言った。", ["v\\NAGI0110.ogg", "v\\SYS0040.ogg"]),
        msg("選択の時間が静かに過ぎていく。", []),
    ]

    commands = bytearray()
    cmds = [(0x10, [1, 2, 3]), (0x11, [7])]
    commands += u32(len(cmds))
    for cid, params in cmds:
        commands += u32(cid) + bytes([len(params)])
        for p in params:
            commands += struct.pack("<i", p)

    out = bytearray(sig + bytes([encrypted, key]))
    out += u32(len(names))
    for n in names:
        out += xstr(n)
    out += u32(len(choices))
    for c in choices:
        out += xstr(c)
    out += u32(len(messages))
    for m in messages:
        out += m
    out += commands
    with open(os.path.join(OUT, "kaguya_message.dat"), "wb") as f:
        f.write(bytes(out))
    return bytes(out)


def build_link6():
    msg = build_message_dat()
    vrm = b"VRM-free-script-payload" + bytes(range(16))
    grp = b"\x89PNGkaguya-ui-blob" + bytes(range(12))

    chunks = [("message.dat", msg), ("vrm.dat", vrm), ("ui.grp", grp)]
    arc_name = "vrm"
    out = bytearray(b"LINK6" + struct.pack("<h", 0))
    out += bytes([len(arc_name)]) + arc_name.encode("ascii")
    for name, blob in chunks:
        chunk = bytearray()
        chunk += struct.pack("<hh", 0, 0)
        chunk += bytes(5)
        nb = name.encode("utf-16-le")
        chunk += u16(len(nb)) + nb
        chunk += blob
        out += u32(4 + len(chunk)) + chunk
    out += u32(0)
    with open(os.path.join(OUT, "kaguya.arc"), "wb") as f:
        f.write(bytes(out))
    return bytes(out)


if __name__ == "__main__":
    m = build_message_dat()
    a = build_link6()
    print("kaguya_message.dat", len(m), "bytes; kaguya.arc", len(a), "bytes")
