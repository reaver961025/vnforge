#!/usr/bin/env python3
"""Generate a NeXAS `datu8` table fixture (minirop/nexas-datu8, MIT).

Layout (src/main.rs): u32 field_count + field_count x u32 type ids
(1 = string, 2 = dword, 3 = byte, 5 = word, 6 = lstring), then records
until EOF, one value per field: string/lstring = u32 byte count (including
the trailing NUL) + bytes + NUL; dword i32; byte i8; word i16. Strings are
UTF-8. Free content.
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

FIELDS = [1, 2, 1, 3, 5, 6]  # string, dword, string, byte, word, lstring

RECORDS = [
    ("第一章", 1, "これがNeXASのテストテキストです。", 0, 100, "ロング文字列１"),
    ("第二章", 2, "二行目のメッセージ。", 1, 200, "ロング文字列２"),
    ("システム", 3, "sys_str_unreferenced", 2, 300, "ロング文字列３"),
]


def put_string(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack("<I", len(b) + 1) + b + b"\x00"


out = bytearray()
out += struct.pack("<I", len(FIELDS))
for f in FIELDS:
    out += struct.pack("<I", f)
for name, dw, text, by, wd, lstr in RECORDS:
    out += put_string(name)
    out += struct.pack("<i", dw)
    out += put_string(text)
    out += struct.pack("<b", by)
    out += struct.pack("<h", wd)
    out += put_string(lstr)

with open(os.path.join(OUT, "nexas.datu8"), "wb") as f:
    f.write(bytes(out))
print("nexas.datu8", len(out), "bytes,", len(RECORDS), "records")
