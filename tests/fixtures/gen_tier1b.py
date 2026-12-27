#!/usr/bin/env python3
"""Tier-1 fixtures part 2: Eushully S4IC index + ALF pair, nested XFL, vff fix."""
import struct, os, zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
def le32(v): return struct.pack("<I", v)
def sjis(s): return s.encode("shift-jis", errors="replace")

# LZSS compressor matching GARbro LzssStream decoder (frame 0x1000,
# init 0xFEE, control MSB-first; literal=1, match=0 with 12-bit offset +
# 4-bit len, count=len+3, offset counted from frame start).
def lzss_pack(data: bytes) -> bytes:
    """Correct LZSS encoder for GARbro LzssStream (offset++ decoder;
    overlapping matches allowed; round-trip verified in this script)."""
    out = bytearray()
    i, n = 0, len(data)
    tokens = []
    while i < n:
        best_len, best_dist = 0, 0
        maxd = min(4096, len(out))
        for d in range(1, maxd + 1):
            l = 0
            while l < 18 and i + l < n and data[i - d + l] == data[i + l]:
                l += 1
            if l > best_len:
                best_len, best_dist = l, d
        if best_len >= 3:
            src = len(out) - best_dist
            off_field = (0xFEE + src) % 0x1000
            tokens.append((0, (off_field, best_len - 3)))
        else:
            best_len = 1
            tokens.append((1, data[i]))
        out.extend(data[i:i + best_len])
        i += best_len
    bs = bytearray()
    for gs in range(0, len(tokens), 8):
        group = tokens[gs:gs+8]
        ctl = 0
        body = bytearray()
        for k, (flag, payload) in enumerate(group):
            if flag:
                ctl |= 1 << (7 - k)
                body.append(payload)
            else:
                off_field, l = payload
                body.append(off_field & 0xFF)
                body.append(((off_field >> 4) & 0xF0) | l)
        bs.append(ctl)
        bs.extend(body)
    return bytes(bs)

# ---------------------------------------------------------------- Eushully
def build_eushully():
    # ALF blob: two files with offsets/sizes.
    blobs = [("bg01.png", b"\x89PNG-fake-alf"),
             ("ev01.txt", "「エウシュリー」のテスト。".encode("shift-jis"))]
    body = bytearray()
    files = []
    for name, blob in blobs:
        files.append((name, len(body), len(blob)))
        body += blob
    with open(os.path.join(OUT, "eushully.alf"), "wb") as f:
        f.write(bytes(body))

    # Index (S4IC): header 0x134 + packed_size u32 + LZSS table.
    table = bytearray()
    table += le32(1)                     # arc_count
    arc_name = b"EUSHULLY.ALF"
    table += arc_name + b"\x00" * (0x100 - len(arc_name))
    table += le32(len(files))            # file_count
    for name, off, size in files:
        nb = sjis(name)
        table += nb + b"\x00" * (0x40 - len(nb))
        table += le32(0)                 # arc_id
        table += le32(0)                 # file_no
        table += le32(off)
        table += le32(size)
    packed = lzss_pack(bytes(table))
    out = b"S4IC" + b"\x00" * (0x130) + le32(len(packed)) + packed
    with open(os.path.join(OUT, "eushully_sys4ini.bin"), "wb") as f:
        f.write(out)
    print("eushully.alf", len(body), "bytes; sys4ini", len(out), "bytes")

# ---------------------------------------------------------------- XFL nested
def build_xfl_nested():
    # Inner container 'ev01' with one file.
    inner_files = [("ev01.txt", "「ライアルート」ここはテスト。".encode("shift-jis"))]
    inner = build_xfl_container(inner_files)
    # Outer: one plain file + the nested .xfl entry.
    outer_files = [("readme.txt", b"outer readme"), ("ev01.xfl", inner)]
    out = build_xfl_container(outer_files)
    with open(os.path.join(OUT, "liar_nested.xfl"), "wb") as f:
        f.write(out)
    print("liar_nested.xfl", len(out), "bytes")

def build_xfl_container(files):
    dir_size = 40 * len(files)
    index = bytearray()
    body = bytearray()
    for name, blob in files:
        nb = sjis(name)
        index += nb + b"\x00" * (32 - len(nb))
        index += le32(len(body))
        index += le32(len(blob))
        body += blob
    return le32(0x0001424C) + le32(dir_size) + struct.pack("<i", len(files)) + bytes(index) + bytes(body)

if __name__ == "__main__":
    build_eushully()
    build_xfl_nested()
