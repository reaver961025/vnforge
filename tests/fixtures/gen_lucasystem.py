#!/usr/bin/env python3
"""LUCA System (ProtoDB) PAK fixture.

Built from two public references that agree on the layout:
- wetor/LuckSystem `pak/pak.go` (MIT): 40-byte header, entry table at
  0x28 with block-unit offsets, names region pointer at 0x24, names
  flag = bit 9 of the flags u32 at 0x20.
- thedanill/LB_repack `utils/pak_archive.py`: header
  `<8I 4B I` = 40 bytes, file table right after it, NUL-terminated
  UTF-8 names at `file_names_offset`, raw (uncompressed) block-aligned
  data; repack keeps the original header and pads to header size.

Entries mimic SCRIPT.PAK content (free text, no game data).
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def le32(v): return struct.pack("<I", v)

BLOCK = 16  # realistic block size (Little Busters! uses alignment)

def pad(b, n=BLOCK):
    return b + b"\x00" * (-len(b) % n)

def build():
    names = ["seen0001.s", "seen0002.s", "title.cg"]
    payloads = [
        b"LUCA-SCRIPT-BLOB-1 \xe6\xa1\x9c\xe3\x81\xae\xe4\xb8\x8b\xe3\x81\xa7",
        b"LUCA-SCRIPT-BLOB-2 \x02\x00\x00\x00opcode-ish-bytes",
        b"CZ0-IMAGE-PLACEHOLDER" * 4,
    ]
    table = bytearray()
    names_blob = b"".join(n.encode("utf-8") + b"\x00" for n in names)
    header_size = 0x28 + 8 * len(names) + len(names_blob)
    header_size += -header_size % BLOCK
    # LB_repack offset math: first data block is header_size // block;
    # each following entry advances by ceil(len / block).
    data_start_block = header_size // BLOCK
    offsets = []
    current = data_start_block
    for p in payloads:
        offsets.append(current)
        current += -(-len(p) // BLOCK)
    for off, p in zip(offsets, payloads):
        table += le32(off)
        table += le32(len(p))
    data = bytearray()
    for p in payloads:
        data += pad(p)
    names_offset = 0x28 + len(table)
    header = (
        le32(header_size)          # 0x00 full header size (data start)
        + le32(len(names))         # 0x04 file count
        + le32(0)                  # 0x08 id start (image packs)
        + le32(BLOCK)              # 0x0C block size
        + le32(0) * 4              # 0x10..0x1F unknown
        + struct.pack("<4B", 0x00, 0x02, 0x00, 0x00)  # 0x20 flags: bit 9 = named
        + le32(names_offset)       # 0x24 names offset
    )
    out = header + bytes(table) + names_blob
    out += b"\x00" * (header_size - len(out))
    out += data
    with open(os.path.join(OUT, "lucasystem.pak"), "wb") as f:
        f.write(out)
    print("lucasystem.pak", len(out), "bytes,", len(names), "entries, block", BLOCK)

if __name__ == "__main__":
    build()
