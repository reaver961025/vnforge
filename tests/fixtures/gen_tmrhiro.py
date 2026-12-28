#!/usr/bin/env python3
"""Tmr-Hiro ADV `.PAC` v1/v2 fixture generator (100% free content).

Layout per TheVNConnoisseur/PACkager: 7-byte header (u16 count, u8
name_len, u32 raw_data_offset); v1 index records name[name_len] + u32 rel.
offset + u32 size, v2 records use u64 offsets. The reference's extension
sniffing (srp/grd/ogg/var/twav) drives the fixture payloads."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u16(v): return struct.pack("<H", v)
def u32(v): return struct.pack("<I", v)


def build():
    # ---- payloads crafted for PACkager's extension sniffer
    # SRP per VNTranslationTools TmrHiroAdvSystemCodeScript.cs: i32 count,
    # instructions = [i16 len-2][i32 opcode][payload]; message opcode
    # 0x00150050 ("name,message" with \\n escapes), select 0x00140010
    # with 3 param bytes before ` dchoice,label` groups. The PACkager
    # sniffer wants the trailer i16s 0x10, 3 — appended after the last
    # instruction (the walk ignores trailing bytes).
    def instr(opcode, payload):
        return struct.pack("<hi", 4 + len(payload), opcode) + payload

    sjis = lambda t: t.encode("shift-jis")
    msg1 = sjis("橘\u3000伊織") + b"," + sjis("静かな昼下がり、\\n窓辺に座っていた。")
    msg2 = sjis("放課後の廊下に、足音だけが響く。")
    # select grammar: ` dchoice,label` with \w+ labels (VNTT regex)
    sel = b"\x01\x02\x03" + b" d" + sjis("日向へ行く,") + b"ev_day" + b" d" + sjis("戻る,") + b"ev_back"
    msg3 = sjis("終業のチャイムが鳴り響いた。")

    srp = bytearray()
    srp += struct.pack("<i", 4)
    srp += instr(0x00150050, msg1)
    srp += instr(0x00150050, msg2)
    srp += instr(0x00140010, sel)
    srp += instr(0x00150050, msg3)
    srp += struct.pack("<HH", 0x10, 3)  # srp trailer: i16 0x10 then i16 3

    # GRD per the PACkager sniffer: version 1, channel byte 0xA1, bpp 24 at
    # offset 6, and 32 + alpha+red+green+blue == file length.
    pixels = bytes((i * 5) & 0xFF for i in range(64))
    grd = bytearray()
    grd += bytes([1, 0xA1])            # version, channel marker
    grd += u16(640) + u16(480)        # screen size
    grd += u16(24)                    # bpp (sniffer checks offset 6)
    grd += u16(0) + u16(64)           # left, right
    grd += u16(0) + u16(64)           # top, bottom
    grd += u32(0) + u32(0) + u32(0)   # alpha, red, green
    grd += u32(len(pixels))           # blue channel size
    grd += pixels

    ogg = b"OggS" + b"\x00\x02free-vorbisish-payload" + bytes(range(16))

    entries = [
        ("script1", srp),
        ("bg001", bytes(grd)),
        ("bgm001", ogg),
    ]
    name_len = max(len(n.encode("shift-jis")) for n, _ in entries)
    out = build_pac(entries, name_len, version=2)
    with open(os.path.join(OUT, "tmrhiro.pac"), "wb") as f:
        f.write(out)

    # ---- v1 variant with two entries
    v1 = build_pac([("scr", srp), ("bg", bytes(grd))], name_len=3, version=1)
    with open(os.path.join(OUT, "tmrhiro_v1.pac"), "wb") as f:
        f.write(v1)
    print("tmrhiro.pac", len(out), "bytes; tmrhiro_v1.pac", len(v1), "bytes")


def build_pac(entries, name_len, version):
    count = len(entries)
    rec_len = name_len + (8 if version == 1 else 12)
    raw_data_offset = 7 + count * rec_len
    out = bytearray(u16(count) + bytes([name_len]) + u32(raw_data_offset))
    rel = 0
    for name, blob in entries:
        nb = name.encode("shift-jis")
        assert len(nb) <= name_len
        out += nb + b"\x00" * (name_len - len(nb))
        if version == 1:
            out += u32(rel)
        else:
            out += struct.pack("<Q", rel)
        out += u32(len(blob))
        rel += len(blob)
    for _, blob in entries:
        out += blob
    return bytes(out)


if __name__ == "__main__":
    build()
