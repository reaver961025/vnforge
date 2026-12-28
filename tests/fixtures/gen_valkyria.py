#!/usr/bin/env python3
"""Generate Valkyria (MICo) engine fixtures (ZQF-ReVN/RxValkyria, Core/*.cpp).

Files, all free content:
- scenario.sdt : SDT script. Header (5 x u32: hdr_size, msg_count,
  select_count, label_count, check_foa) + labels (XOR-0xFF names + u32 RVA
  relative to hdr_size) + check data (key bytes, each += script_size, u8
  wrap; NUL-terminated) + code. Text codes (SDT_Code.cpp):
    MsgName    u16 0x0E00 + enc(text)             [names start with SJIS 0x8179 = 【]
    MsgText    u16 0x0E01 + u16 0x1111 + u32 line + enc(text)
    MsgNewLine u16 0x0E04 + u16 0x1111 + u32 line
    SelectText u16 0x0E1C + u32 0 + (u8 0x08 + enc(text))* + u8 0xFF
    SetStr     u16 0x0B17 + u8 0x09 + u32 0 + u8 0x08 + enc(text)
  where enc(b) = bytes XOR 0xFF + terminator 0xFF (SDT_String.cpp).
- valkyria.dat : u32 index_size + entries {name[260] cp932, offset u32
  (relative to data start = 4 + index_size), size u32} + data (Pack.cpp).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
sjis = lambda s: s.encode("shift-jis")


def enc(text: bytes) -> bytes:
    """SDT_String Encode: XOR 0xFF + 0xFF terminator."""
    return bytes(b ^ 0xFF for b in text) + b"\xFF"


def build_sdt():
    labels = [(b"start", 0), (b"main", 0x10)]
    label_blob = b""
    for name, rva in labels:
        label_blob += enc(name) + struct.pack("<I", rva)
    check_foa = 20 + len(label_blob)
    check_key = b"VALKRI01"  # 8 bytes, free choice

    code = bytearray()
    code += struct.pack("<H", 0x0E00) + enc(sjis("【春日"))          # MsgName
    code += struct.pack("<HHI", 0x0E01, 0x1111, 1) + enc(sjis("ワルキュリアのテストセリフです。"))
    code += struct.pack("<HHI", 0x0E04, 0x1111, 1)                   # MsgNewLine
    code += struct.pack("<H", 0x0E00) + enc(sjis("【ナレーション"))
    code += struct.pack("<HHI", 0x0E01, 0x1111, 2) + enc(sjis("二行目のメッセージ。"))
    # filler non-text command (must not match any scan mask)
    code += struct.pack("<II", 0x00000001, 0x11223344)
    code += struct.pack("<H", 0x0E00) + enc(sjis("【春日"))
    code += struct.pack("<HHI", 0x0E01, 0x1111, 3) + enc(sjis("隣接ブロック確認用。"))
    # SelectText: two choices
    code += struct.pack("<HI", 0x0E1C, 0)
    code += bytes([0x08]) + enc(sjis("はい"))
    code += bytes([0x08]) + enc(sjis("いいえ"))
    code += bytes([0xFF])
    # SetStr
    code += struct.pack("<HBIB", 0x0B17, 0x09, 0, 0x08) + enc(sjis("システム文字列設定"))
    # trailing filler
    code += struct.pack("<I", 0x0A0B0C0D) * 2

    hdr_size = check_foa + len(check_key) + 1
    sdt = bytearray()
    sdt += struct.pack("<IIIII", hdr_size, 3, 1, len(labels), check_foa)
    sdt += label_blob
    # check data: key bytes += total script size (u8 wrap), then NUL
    total = hdr_size + len(code)
    sdt += bytes((b + total) & 0xFF for b in check_key) + b"\x00"
    sdt += code
    assert len(sdt) == total
    with open(os.path.join(OUT, "scenario.sdt"), "wb") as f:
        f.write(bytes(sdt))
    print("scenario.sdt", len(sdt), "bytes, hdr_size", hdr_size)


def build_dat():
    entries = []
    with open(os.path.join(OUT, "scenario.sdt"), "rb") as f:
        entries.append(("scenario.sdt", f.read()))
    entries.append(("cg001.mg2", b"MG2-fake-graphics-blob"))
    entries.append(("sound.dat", b"raw-sound-payload" * 4))

    index_size = 268 * len(entries)
    index = bytearray()
    data = bytearray()
    for name, blob in entries:
        nb = sjis(name)
        assert len(nb) < 260
        index += nb + b"\x00" * (260 - len(nb))
        index += struct.pack("<II", len(data), len(blob))
        data += blob
    out = struct.pack("<I", index_size) + bytes(index) + bytes(data)
    with open(os.path.join(OUT, "valkyria.dat"), "wb") as f:
        f.write(out)
    print("valkyria.dat", len(out), "bytes")


if __name__ == "__main__":
    build_sdt()
    build_dat()
