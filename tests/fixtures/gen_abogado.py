#!/usr/bin/env python3
"""Generate AbogadoPowers fixtures (GARbro ArcFormats/Abogado: ArcDSK.cs +
ArcPAK.cs). Free content.

- abogado.dsk / abogado.pft : data + index pair. PFT: u16 header_size,
  u16 cluster_size, i32 count, then count x {name[8] cstr, cluster u32,
  size u32}; the DSK offset = cluster_size * cluster. The DSK basename
  ("SCENE") selects the extension map (SCENE -> .scf, GARbro ExtensionMap).
- abogado.pak : i16 count, i16 encryption(0/1); entries {name[0x40] cstr,
  offset u32, size u32}; encrypted entries store an i32 key index right
  after their data and decrypt through a 256-byte substitution table.
  The key tables are GARbro's keytable.dat (read from the reference clone).
"""
import os
import struct

import re

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
# The key tables live in the repo (extracted from GARbro keytable.dat).
_SRC = open(os.path.join(
    OUT, "..", "..", "crates", "vnforge-engines", "src", "abogado_keytable.rs"
)).read()
KEYTABLE = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-f]{2}", _SRC))
assert len(KEYTABLE) == 128 * 256


def build_dsk():
    cluster_size = 0x800
    entries = [
        ("scn001", b"AbogadoPowers SCF scenario blob - free content" * 4),   # 46*4
        ("scn002", b"second scenario blob"),
        ("scn003", b"tiny"),
    ]
    data = bytearray()
    clusters = []
    for _, blob in entries:
        clusters.append(len(data) // cluster_size)
        data += blob
        # pad to cluster boundary
        data += b"\x00" * ((-len(data)) % cluster_size)
    # DSK file
    with open(os.path.join(OUT, "scene.dsk"), "wb") as f:
        f.write(bytes(data))
    # PFT index
    header_size = 10
    pft = bytearray(struct.pack("<HHi", header_size, cluster_size, len(entries)))
    pft += b"\x00" * (header_size - len(pft))
    for (name, blob), cluster in zip(entries, clusters):
        nb = name.encode("ascii")
        pft += nb + b"\x00" * (8 - len(nb))
        pft += struct.pack("<II", cluster, len(blob))
    with open(os.path.join(OUT, "scene.pft"), "wb") as f:
        f.write(bytes(pft))
    print("scene.dsk", len(data), "bytes; scene.pft", len(pft), "bytes")


def build_pak():
    plain = b"AbogadoPowers plain resource - free content"
    secret = bytes(range(256)) * 2  # will be substituted with key #5
    key = KEYTABLE[5 * 256:6 * 256]
    # GARbro FsDecrypt applies key[stored]; the game side therefore
    # substitutes with the INVERSE table: stored = inv[plain].
    inv = [0] * 256
    for i, k in enumerate(key):
        inv[k] = i
    encrypted = bytes(inv[b] for b in secret)
    entries = [
        ("readme.txt", plain, False),
        ("secret.bin", encrypted, True),
    ]
    count = len(entries)
    out = bytearray(struct.pack("<hh", count, 1))
    # data first, then index (GARbro reads the index at offset 4)
    data = bytearray()
    metas = []
    for name, blob, _enc in entries:
        metas.append((name, 4 + 0x48 * count + len(data), len(blob)))
        data += blob
        if _enc:
            data += struct.pack("<i", 5)  # key index after the entry data
    for (name, off, size) in metas:
        nb = name.encode("ascii")
        out += nb + b"\x00" * (0x40 - len(nb))
        out += struct.pack("<II", off, size)
    out += data
    with open(os.path.join(OUT, "abogado.pak"), "wb") as f:
        f.write(bytes(out))
    print("abogado.pak", len(out), "bytes")


if __name__ == "__main__":
    build_dsk()
    build_pak()
