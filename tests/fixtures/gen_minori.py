#!/usr/bin/env python3
"""Minori engine `scr.paz` fixture.

Python port of the writer side of FuckGalEngine
`Minori/Minori/fuckpaz/main.cpp` + `blowfish.cpp` (asmodean's fuckpaz —
the tool MinoriEngine-Arch wraps): simple-key header XOR, Blowfish-ECB
TOC (Conger implementation, little-endian data words / big-endian key
words), Blowfish-encrypted + RC4-scrambled ("unobfuscate3") entry data,
zlib-compressed entries without the crud pass.

Keys: game index 1 ("ef - the first tale (en)"), prefix `scr` — the
published constants from fuckpaz's GAME_INFO (embedded verbatim below,
cited source; free content inside). The corresponding Rust adapter must
be pointed at this game with VNFORGE_MINORI_GAME=1.
"""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

# ---- published constants (fuckpaz GAME_INFO, game 1, prefix "scr") ----
TOC_KEY = bytes([
    0x38, 0xE8, 0x0B, 0xB0, 0x28, 0xA4, 0xF7, 0x44, 0xD4, 0x54, 0x87, 0xD0,
    0x7F, 0xF8, 0xB4, 0x03, 0x46, 0x04, 0xC2, 0x20, 0x06, 0xB1, 0x5F, 0xB9,
    0xAE, 0xC0, 0x3C, 0x20, 0x0C, 0x70, 0xC7, 0xED,
])
DAT_KEY = bytes([
    0xDC, 0x23, 0x47, 0xC2, 0x0D, 0x1E, 0x49, 0x93, 0xF7, 0x1F, 0x26, 0x1D,
    0xFB, 0x98, 0xCD, 0x7C, 0x60, 0x9C, 0x26, 0x6D, 0xC0, 0xB7, 0x9C, 0xA9,
    0x72, 0x15, 0x6A, 0x4A, 0x3E, 0x5D, 0x51, 0x00,
])
CRUD = {"png": "8xvC4k7J", "ogg": "0tR6yq5P", "sc": "B3b09urx", "avi": "n1hJKx3X"}
GAME_VERSION = 1
SIMPLE_KEY = 0x5A  # stored toc_len top byte (real toc_len < 2^24)

# ---- Conger Blowfish (blowfish.cpp port) ----
P_INIT = [
    0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0,
    0x082EFA98, 0xEC4E6C89, 0x452821E6, 0x38D01377, 0xBE5466CF, 0x34E90C6C,
    0xC0AC29B7, 0xC97C50DD, 0x3F84D5B5, 0xB5470917, 0x9216D5D9, 0x8979FB1B,
]


def load_sboxes():
    """Reuse the workspace's standard S-box data file so the Python and
    Rust implementations are guaranteed identical."""
    import re
    path = os.path.join(OUT, "../../crates/vnforge-engines/src/blowfish_sboxes.rs")
    src = open(path, "r", encoding="utf-8").read()
    body = src[src.index("pub const SBOXES") :]
    boxes = []
    for m in re.finditer(r"\[(.*?)\]", body, re.S):
        vals = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{8}", m.group(1))]
        if len(vals) == 256:
            boxes.append(vals)
        if len(boxes) == 4:
            break
    assert len(boxes) == 4
    return boxes


SBOXES = load_sboxes()
M = 0xFFFFFFFF


class Blowfish:
    def __init__(self, key):
        self.p = list(P_INIT)
        self.s = [list(b) for b in SBOXES]
        j = 0
        for i in range(18):
            data = 0
            for _ in range(4):
                data = ((data << 8) | key[j]) & M
                j = (j + 1) % len(key)
            self.p[i] ^= data
        xl = xr = 0
        for i in range(0, 18, 2):
            xl, xr = self.encipher(xl, xr)
            self.p[i], self.p[i + 1] = xl, xr
        for b in range(4):
            for i in range(0, 256, 2):
                xl, xr = self.encipher(xl, xr)
                self.s[b][i], self.s[b][i + 1] = xl, xr

    def _f(self, x):
        y = (
            ((self.s[0][(x >> 24) & 0xFF] + self.s[1][(x >> 16) & 0xFF]) & M)
            ^ self.s[2][(x >> 8) & 0xFF]
        )
        return (y + self.s[3][x & 0xFF]) & M

    def encipher(self, xl, xr):
        xl ^= self.p[0]
        for i in range(1, 17):
            if i % 2 == 1:
                xr ^= self._f(xl) ^ self.p[i]
            else:
                xl ^= self._f(xr) ^ self.p[i]
        xr ^= self.p[17]
        return xr & M, xl & M

    def decipher(self, xl, xr):
        xl ^= self.p[17]
        for i in range(16, 0, -1):
            if i % 2 == 0:
                xr ^= self._f(xl) ^ self.p[i]
            else:
                xl ^= self._f(xr) ^ self.p[i]
        xr ^= self.p[0]
        return xr & M, xl & M

    def ecb(self, data, encrypt):
        out = bytearray(data)
        for off in range(0, len(out) - 7, 8):
            xl = int.from_bytes(out[off : off + 4], "little")
            xr = int.from_bytes(out[off + 4 : off + 8], "little")
            l, r = self.encipher(xl, xr) if encrypt else self.decipher(xl, xr)
            out[off : off + 4] = l.to_bytes(4, "little")
            out[off + 4 : off + 8] = r.to_bytes(4, "little")
        return bytes(out)


def crc32(data):
    return zlib.crc32(data) & 0xFFFFFFFF


def unobfuscate3(seed, buff, version):
    """fuckpaz unobfuscate3 — involutive keystream XOR."""
    scramble = list(range(256))
    seed_b = seed.encode("ascii")
    index = 0
    for i in range(256):
        index = (index + scramble[i] + seed_b[i % len(seed_b)]) & 0xFF
        scramble[i], scramble[index] = scramble[index], scramble[i]
    i1 = i2 = 0
    if version >= 2:
        skip = (crc32(seed.encode("ascii")) >> 12) & 0xFF
        for _ in range(skip):
            i1 = (i1 + 1) & 0xFF
            i2 = (i2 + scramble[i1]) & 0xFF
            scramble[i1], scramble[i2] = scramble[i2], scramble[i1]
    out = bytearray(buff)
    for n in range(len(out)):
        i1 = (i1 + 1) & 0xFF
        i2 = (i2 + scramble[i1]) & 0xFF
        scramble[i1], scramble[i2] = scramble[i2], scramble[i1]
        out[n] ^= scramble[(scramble[i1] + scramble[i2]) & 0xFF]
    return bytes(out)


def crud_for(name, is_audio, compressed):
    if compressed:
        return ""
    if ".png" in name:
        return CRUD["png"]
    if ".ogg" in name or is_audio:
        return CRUD["ogg"]
    if ".sc" in name:
        return CRUD["sc"]
    if ".avi" in name or ".mpg" in name:
        return CRUD["avi"]
    return ""


def build_entry(name, payload, compressed):
    """Return (stored_blob, original_length, length, padded_length, compressed)."""
    if compressed:
        comp = zlib.compress(payload)
        original_length = len(payload)
        length = len(comp)
        blob = comp
    else:
        original_length = len(payload)
        length = len(payload)
        blob = payload
    padded_length = (length + 7) & ~7
    buff = blob + b"\x00" * (padded_length - length)
    crud = crud_for(name, False, compressed)
    seed = name.lower() + " %08X " % length + crud
    if crud:
        buff = unobfuscate3(seed, buff, GAME_VERSION)
    bf = Blowfish(DAT_KEY)
    stored = bf.ecb(buff, True)
    return stored, original_length, length, padded_length, compressed


def build():
    script_a = (
        "; free-content minori script sample\r\n"
        ".bgload 0 bg01\r\n"
        ".message 0 1 2 桜舞う季節に、君と再会した。\r\n"
        ".message #HEROINE 3 15 「おかえり」と彼女は笑った。\r\n"
        ".select 4 物語を最初から\r\n"
        ".select 5 続きから\r\n"
        ".end\r\n"
    ).encode("shift-jis")
    script_b = (
        "; compressed script sample\r\n"
        ".message 0 0 8 風の音だけが響く教室。\r\n"
        ".end\r\n"
    ).encode("shift-jis")
    entries = [
        ("001a.sc", script_a, False),
        ("002b.sc", script_b, True),
        ("ui.dat", b"MINORI-UI-BLOB" * 4, False),
    ]
    toc = bytearray()
    toc += struct.pack("<I", len(entries))
    stored_blobs = []
    metas = []
    for name, payload, compressed in entries:
        stored, orig, length, padded, comp = build_entry(name, payload, compressed)
        stored_blobs.append(stored)
        metas.append((name, orig, length, padded, comp))
    entry_fields_at = []
    for name, orig, length, padded, comp in metas:
        toc += name.encode("ascii") + b"\x00"
        entry_fields_at.append(len(toc))
        toc += struct.pack("<QIIII", 0, orig, length, padded, comp)
        assert len(toc) - entry_fields_at[-1] == 24
    toc_len = (len(toc) + 7) & ~7
    toc += b"\x00" * (toc_len - len(toc))

    # Layout: 36-byte header, toc_len TOC bytes, then data blobs.
    assert toc_len < 0x1000000, "real toc_len must keep a zero top byte"
    header_plain = bytes(32) + struct.pack("<I", toc_len)
    header = bytes(b ^ SIMPLE_KEY for b in header_plain)
    data_base = 36 + toc_len

    offset = data_base
    for (name, orig, length, padded, comp), fields_at in zip(metas, entry_fields_at):
        struct.pack_into("<Q", toc, fields_at, offset)
        offset += padded

    bf = Blowfish(TOC_KEY)
    toc_enc = bytes(b ^ SIMPLE_KEY for b in bf.ecb(toc, True))
    # fuckpaz write_obfuscate: every stored data blob is XORed with the
    # simple key on disk (read_unobfuscate reverses it on unpack).
    stored_all = [bytes(b ^ SIMPLE_KEY for b in blob) for blob in stored_blobs]
    out = header + toc_enc + b"".join(stored_all)
    assert len(out) == offset
    with open(os.path.join(OUT, "scr.paz"), "wb") as f:
        f.write(bytes(out))
    print(
        "scr.paz", len(out), "bytes,", len(entries), "entries, toc_len", toc_len,
        "(game 1 = ef first tale (en), scr keys)",
    )


if __name__ == "__main__":
    build()
