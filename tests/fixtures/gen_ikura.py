#!/usr/bin/env python3
"""Generate an Ikura GDL SM2MPX10 container fixture
(mnakamura1337/engine_ikura sm2mpx10.ksy, Kaitai spec = the reference).

Layout: "SM2MPX10" + num_files u32 + index_size u32 (header + index) +
archive_name[12] SJIS + header_size u32 (0x20) + index (num_files x
{filename[12] SJIS NUL-padded, offset u32 (absolute), size u32}) + data.
Free content (GGP images are opaque blobs here).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

entries = [
    ("title.ggp", b"GGPFAIKE\x01\x02\x03fake-ggp-image-blob"),
    ("bg01.ggp", b"GGPFAIKE\x04\x05another-ggp-blob" * 3),
    ("script.scr", b"ikura-gdl-free-script-placeholder"),
    ("snd01.wav", b"RIFF\x24\x00\x00\x00WAVEfake"),
]

count = len(entries)
header_size = 0x20
index_size = header_size + 20 * count
out = bytearray()
out += b"SM2MPX10"
out += struct.pack("<II", count, index_size)
out += "IkuraTest".encode("shift-jis").ljust(12, b"\x00")
out += struct.pack("<I", header_size)
pos = index_size  # data starts after the index
for name, blob in entries:
    nb = name.encode("shift-jis").ljust(12, b"\x00")
    out += nb + struct.pack("<II", pos, len(blob))
    pos += len(blob)
data = b"".join(blob for _, blob in entries)
with open(os.path.join(OUT, "ikura.dat"), "wb") as f:
    f.write(bytes(out) + data)
print("ikura.dat", len(out) + len(data), "bytes")
