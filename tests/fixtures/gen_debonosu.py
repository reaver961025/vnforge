#!/usr/bin/env python3
"""Generate a Debonosu Works `.pak` fixture (Karaik/DebonosuWorks_Tools).

Free content. Layout (depress.py / compress.py):
  [0..16)  "PAK\\0" + header_offset u32 + version u32 + 0 u32
  [16..40) ext header: idx_rel u32 (=24), unk1, root_count, raw_idx_size,
           comp_idx_size, unk2
  [40..)   raw-DEFLATE index, then entry data (each file raw-DEFLATE)
  index: recursive entries {offset i64, usize i64, csize i64, flags u32
         (0x10 = dir, usize = child count), time[24], cp932 name\\0}

`.scb` entries are Lua 5.1 bytecode chunks (script/extract.py): header
"\\x1bLua" 0x51 fmt endian int sz size_t sz instr sz number sz integral,
then a proto tree whose type-4 constants carry the cp932 scenario text.
The chunk here is hand-assembled (free content, no game data).
"""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
sjis = lambda s: s.encode("shift-jis")


def lstring(b: bytes) -> bytes:
    return struct.pack("<I", len(b) + 1) + b + b"\x00"


def lua_proto(source, linedefined, consts, ncode=1, subprotos=()):
    out = bytearray()
    out += lstring(source)
    out += struct.pack("<ii", linedefined, linedefined)
    out += bytes([1, 0, 0, 2])  # nups, numparams, is_vararg, maxstacksize
    out += struct.pack("<i", ncode)
    out += b"\x00\x00\x00\x00" * ncode  # dummy instructions
    out += struct.pack("<i", len(consts))
    for c in consts:
        if c is None:
            out += b"\x00"
        elif isinstance(c, bool):
            out += b"\x01" + (b"\x01" if c else b"\x00")
        elif isinstance(c, float):
            out += b"\x03" + struct.pack("<d", c)
        else:  # bytes -> string constant
            out += b"\x04" + lstring(c)
    out += struct.pack("<i", len(subprotos))
    for sp in subprotos:
        out += sp
    out += struct.pack("<i", 0)  # sizelineinfo
    out += struct.pack("<i", 0)  # sizelocvars
    out += struct.pack("<i", 0)  # sizeupvalues
    return bytes(out)


def lua_chunk(proto):
    hdr = b"\x1bLua" + bytes([0x51, 0, 1, 4, 4, 4, 8, 0])
    return hdr + proto


def build():
    # script01.scb: main proto (system strings) + nested dialogue proto
    nested = lua_proto(
        b"@nested",
        2,
        [b"__dialogue__", sjis("デボノスのテストセリフです。"), sjis("二行目のセリフ。")],
    )
    main = lua_proto(
        b"@script01",
        1,
        [b"SCENE_START", True, 3.5, sjis("第一章　幕開け")],
        ncode=2,
        subprotos=[nested],
    )
    script01 = lua_chunk(main)
    # script02.scb: choices
    choices = lua_proto(
        b"@script02",
        1,
        [sjis("進む"), sjis("戻る"), b"__choice_marker__"],
    )
    script02 = lua_chunk(choices)

    files = [
        ("script/script01.scb", script01),
        ("script/script02.scb", script02),
        ("readme.txt", b"Debonosu free fixture - plain text entry"),
        ("ev/ev01.bmp", b"BM\x36\x00\x00\x00fake-bitmap"),
    ]

    # Recursive index: root dirs "script" (2 children) and "ev" (1 child)
    # plus the top-level readme = 3 roots.
    def entry_header(offset, usize, csize, flags, name):
        return struct.pack("<QQQI", offset, usize, csize, flags) + b"\x00" * 24 + sjis(name) + b"\x00"

    # Flatten with dirs: [script(dir, 2 children), script01, script02, ev(dir,1), ev01, readme]
    ordered = []
    ordered.append(("script", None, 2))
    ordered.append(("script/script01.scb", script01, None))
    ordered.append(("script/script02.scb", script02, None))
    ordered.append(("ev", None, 1))
    ordered.append(("ev/ev01.bmp", b"BM\x36\x00\x00\x00fake-bitmap", None))
    ordered.append(("readme.txt", b"Debonosu free fixture - plain text entry", None))

    raw_index = bytearray()
    data = bytearray()
    data_base = 40  # patched below once comp index size known
    # First pass: compress files to know sizes; data_base depends on comp size.
    comp_blobs = {}
    for path, blob, _ in ordered:
        if blob is not None:
            comp = zlib.compress(blob, 9, -15)
            comp_blobs[path] = comp

    # Estimate then fix: build index with placeholder offsets, compress,
    # iterate to a fixed point (offsets don't change index size).
    def build_index(data_base):
        idx = bytearray()
        off = 0
        for path, blob, _ in ordered:
            name = path.split("/")[-1]
            if blob is None:
                children = {"script": 2, "ev": 1}[path]
                idx += entry_header(0, children, 0, 0x10, name)
            else:
                comp = comp_blobs[path]
                idx += entry_header(off, len(blob), len(comp), 0, name)
                off += len(comp)
        return bytes(idx)

    raw_index = build_index(0)
    comp_index = zlib.compress(raw_index, 9, -15)
    data_base = 40 + len(comp_index)
    # rebuild with real base (offsets are data_base-relative)
    raw_index = build_index(data_base)
    comp_index = zlib.compress(raw_index, 9, -15)
    assert data_base == 40 + len(comp_index)

    out = bytearray()
    out += b"PAK\x00" + struct.pack("<III", 16, 0x00060010, 0)
    out += struct.pack("<6I", 24, 0, 3, len(raw_index), len(comp_index), 0)
    out += comp_index
    assert len(out) == data_base
    for path, blob, _ in ordered:
        if blob is not None:
            out += comp_blobs[path]

    with open(os.path.join(OUT, "debonosu.pak"), "wb") as f:
        f.write(bytes(out))
    print("debonosu.pak", len(out), "bytes;", len(ordered), "index rows")


if __name__ == "__main__":
    build()
