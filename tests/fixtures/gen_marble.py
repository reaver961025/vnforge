#!/usr/bin/env python3
"""Generate Marble engine `.mbl` fixtures (GARbro ArcFormats/Marble/ArcMBL.cs
+ HOKORISAMA/MARBLE-ENGINE-TOOL-KIT UnpackMbl.cs/PackMbl.cs).

Two files, all free content:
- marble_data.mbl : v3 (variable name length, index at 8). The `_data` stem
  marks script entries -> XOR with the per-game key (cp932 of the passphrase;
  here "marble_test_key", exposed to the adapter via VNFORGE_MARBLE_KEY).
- marble.mbl      : v1 (fixed 0x10 name length, index at 4) with a `.s` entry
  that uses GARbro's keyless fallback (two's-complement negate per byte).

Name regions may split stem/extension across the first NUL
("ev01\\0bmp\\0..." -> "ev01.bmp", Path.ChangeExtension semantics).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
KEY = "marble_test_key"


def xor_key(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def negate(data: bytes) -> bytes:
    return bytes((-b) & 0xFF for b in data)


def name_region(merged: str, width: int) -> bytes:
    """Write stem + NUL + ext + NUL padding, mirroring the split layout."""
    if "." in merged:
        stem, ext = merged.rsplit(".", 1)
    else:
        stem, ext = merged, ""
    region = stem.encode("shift-jis") + b"\x00"
    if ext:
        region += ext.encode("shift-jis") + b"\x00"
    assert len(region) <= width, merged
    return region + b"\x00" * (width - len(region))


def build_v3():
    sjis = lambda s: s.encode("shift-jis")
    key_b = KEY.encode("shift-jis")
    # GARbro/toolkit rule: every entry of a *_data.mbl archive is a "script"
    # entry and gets the XOR treatment (not only `.s` names).
    entries = [
        ("ev01.bmp", xor_key(b"BM\x36\x00\x00\x00fake-bitmap-payload", key_b)),
        ("bg02.bmp", xor_key(b"BM\x04\x00\x00\x00b", key_b)),
        ("init.s", xor_key(sjis("；マーブル初期化スクリプト；\r\n") * 4, key_b)),
        ("main.s", xor_key(sjis("テスト用セリフです。選択肢→分岐。") * 3, key_b)),
        ("readme", xor_key(b"plain resource - free content", key_b)),
    ]
    filename_len = 0x18
    count = len(entries)
    index_size = (8 + filename_len) * count
    data = bytearray()
    index = bytearray()
    for merged, stored in entries:
        off = index_size + 8 + len(data)
        index += name_region(merged, filename_len)
        index += struct.pack("<II", off, len(stored))
        data += stored
    out = struct.pack("<II", count, filename_len) + bytes(index) + bytes(data)
    with open(os.path.join(OUT, "marble_data.mbl"), "wb") as f:
        f.write(out)
    print("marble_data.mbl", len(out), "bytes")


def build_v1():
    sjis = lambda s: s.encode("shift-jis")
    entries = [
        # v1: no ext split exercised; a `.s` entry drives the negate fallback
        ("sysdat", b"system data blob - free"),
        ("s01.s", negate(sjis("キーなしスクリプトのテスト。") * 5)),
        ("cg.dat", b"\x00\x01\x02cg payload"),
    ]
    filename_len = 0x10
    count = len(entries)
    index_size = (8 + filename_len) * count
    data = bytearray()
    index = bytearray()
    for name, stored in entries:
        off = index_size + 4 + len(data)
        index += name_region(name, filename_len)
        index += struct.pack("<II", off, len(stored))
        data += stored
    out = struct.pack("<I", count) + bytes(index) + bytes(data)
    with open(os.path.join(OUT, "marble.mbl"), "wb") as f:
        f.write(out)
    print("marble.mbl", len(out), "bytes")


if __name__ == "__main__":
    build_v3()
    build_v1()
