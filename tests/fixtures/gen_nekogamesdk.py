#!/usr/bin/env python3
"""NekoGameSDK (NEKOPACK4A) fixture.

Generated strictly from the public writer reference
crskycode/NekoGameSDK_PackTool `NekoPack4A.cs` + `ZipLib.cs`
(SharpZipLib DeflaterOutputStream = RAW deflate; `appendOriginalLength`
appends a little-endian u32 of the original length after the deflate
stream) and cross-checked against the reader semantics of GARbro
`ArcFormats/NekoSDK/ArcPAK.cs` (first-bytes XOR with key
`size/8+0x22`, keystream collapses to 0 after 3 bytes; last 4 bytes are
an unpacked-size trailer). 100% free content.
"""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def le32(v): return struct.pack("<I", v)

def neko_hash(name_bytes):
    """PackTool ComputeHash: signed-byte sum, wrapped to u32."""
    h = 0
    for b in name_bytes:
        h += b - 256 if b >= 128 else b
    return h & 0xFFFFFFFF

def encrypt_head(compr):
    """PackTool EncryptData: first 0x20 bytes, key = (len>>3)+0x22, key *= 8."""
    data = bytearray(compr)
    key = (len(data) >> 3 + 0) + 0x22 if False else ((len(data) >> 3) + 0x22) & 0xFF
    for i in range(0x20):
        if i >= len(data):
            break
        data[i] ^= key
        key = (key * 8) & 0xFF
    return bytes(data)

def deflate_raw(payload):
    """SharpZipLib DeflaterOutputStream: raw deflate (no zlib header)."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(payload) + c.flush()

def build_entry_blob(payload):
    compr = deflate_raw(payload)
    blob = compr + le32(len(payload))
    return encrypt_head(blob)

def build():
    entries = [
        ("data\\script.txt", "桜の下で約束をしよう。\n二度と離さないと誓った。".encode("shift-jis")),
        ("bg\\title.png", bytes(range(256)) * 3 + b"PNGDATA-tail"),
    ]
    out = bytearray(b"NEKOPACK4A")
    out += le32(0)  # index size, patched later
    index_start = len(out)
    index = bytearray()
    data_region = bytearray()
    positions = []
    for name, payload in entries:
        nb = name.encode("shift-jis")
        index += le32(len(nb) + 1)
        index += nb
        index += b"\x00"
        positions.append(len(index))
        index += le32(0)  # offset^hash, patched
        index += le32(0)  # size^hash, patched
    index += le32(0)  # end-of-index marker
    out += index
    for (name, payload), pos in zip(entries, positions):
        blob = build_entry_blob(payload)
        h = neko_hash(name.encode("shift-jis"))
        offset = len(out)
        out += blob
        # patch offset^hash and size^hash into the index copy
        struct.pack_into("<I", index, pos, offset ^ h)
        struct.pack_into("<I", index, pos + 4, len(blob) ^ h)
    index_size = len(index)
    struct.pack_into("<I", out, 0xA, index_size)
    # re-lay the patched index after the signature + size field
    out[0xE : 0xE + index_size] = index
    with open(os.path.join(OUT, "nekogamesdk.pak"), "wb") as f:
        f.write(bytes(out))
    print("nekogamesdk.pak", len(out), "bytes,", len(entries), "entries")

if __name__ == "__main__":
    build()
