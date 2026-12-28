#!/usr/bin/env python3
"""Generate an FVP engine audio archive fixture (lxl66566/fvp-rs, MIT —
the reference is Rust, so this mirrors FvpBuilder/FvpReader exactly).

Layout: u32 count + u32 names_size + count x {name_off u32 (into the names
blob), offset u32 (absolute), size u32} + names blob (Shift-JIS
NUL-terminated, `.ogg` suffix stripped like the reference smart mode) +
entry data. Audio-only engine: no text layer (documented gap).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def ogg(name: str, payload: bytes) -> tuple:
    return name, b"OggS" + payload

entries = [
    ogg("bgm01", b"\x02\x00\x00\x00fake-ogg-frames-A" * 3),
    ogg("voice_0001", b"\x04\x00\x00\x00fake-ogg-frames-B" * 2),
    ("readme", b"FVP free fixture - plain entry"),  # not audio -> no rename
]

names_blob = bytearray()
name_offsets = []
for name, _ in entries:
    name_offsets.append(len(names_blob))
    names_blob += name.encode("shift-jis") + b"\x00"

count = len(entries)
table_size = 12 * count
names_start = 8 + table_size

out = bytearray()
out += struct.pack("<II", count, len(names_blob))
data = bytearray()
for (name, blob), noff in zip(entries, name_offsets):
    # offsets are absolute file positions
    out += struct.pack("<III", noff, names_start + len(names_blob) + len(data), len(blob))
    data += blob
out += names_blob
out += data

with open(os.path.join(OUT, "fvp.bin"), "wb") as f:
    f.write(bytes(out))
print("fvp.bin", len(out), "bytes")
