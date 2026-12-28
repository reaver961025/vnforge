#!/usr/bin/env python3
"""Tier-2 batch-1 fixtures: Edoire, C,system, EAGLS, AIL, WildBug, Whale,
Minato Soft, Minori, NeXAS, LucaSystem — generated from public reference
implementations (all free content)."""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def sjis(s): return s.encode("shift-jis", errors="replace")
def le32(v): return struct.pack("<I", v)
def le64(v): return struct.pack("<Q", v)

# ---------------------------------------------------------------- Edoire
# EdoireTools ArchiveTool/ArchiveFile.cs: @ARCH000 + 0x0E + timestamp, data,
# index (count, name shortstr, position i64, length i64, 0x4E, path
# shortstr), trailing i64 index position.
def build_edoire():
    def short_string(s):
        b = s.encode("utf-8")
        return bytes([len(b)]) + b
    entries = [
        # (name, path, blob) — payloads must start with "UnityFS" (7 bytes)
        ("bg01", "", b"UnityFS\x00\x00\x01payload-A"),
        ("s01", "/data/scenario", b"UnityFS\xf0\x9f\x92\xadscenario-blob"),
    ]
    # Reference Create() sorts by name (FileNameComparer natural order).
    entries.sort(key=lambda e: e[0])
    header = b"@ARCH000" + bytes([0x0E]) + b"20260101000000"
    out = bytearray(header)
    positions = []
    for name, _path, blob in entries:
        positions.append(len(out))
        out += blob
    index_pos = len(out)
    out += le32(len(entries))
    for (name, path, blob), pos in zip(entries, positions):
        out += short_string(name)
        out += le64(pos)
        out += le64(len(blob))
        out += bytes([0x4E])
        out += short_string(path)
    out += le64(index_pos)
    with open(os.path.join(OUT, "edoire.arc"), "wb") as f:
        f.write(bytes(out))
    print("edoire.arc", len(out), "bytes")

if __name__ == "__main__":
    build_edoire()
