#!/usr/bin/env python3
"""Generate a TanukiSoft TAC fixture (GARbro ArcFormats/TanukiSoft/ArcTAC.cs).

Layout produced (v1.10):
  0x00 "TArc" + "1.10" + pad to 0x14
  0x14 count i32 · 0x18 bucket_count i32 · 0x1C index_size u32 · 0x20 arc_seed u32
  0x2C index blob (index_size bytes): Blowfish-enciphered (key "TLibArchiveData",
      LE blocks, len & ~7) zlib stream of
        bucket_count x {hash u16, count u16, index i32}
        count      x {hash u64, is_packed i32, unpacked u32, offset u32, size u32}
  data entries at base_offset = 0x2C + index_size:
      packed   -> zlib stream
      unpacked -> Blowfish per-entry key "{hash:016X}_tlib_secure_" (LE blocks);
                  image entries only encrypt min(10240, size) bytes (GARbro
                  EncryptedSize rule), rest stored plain.

All content is free (no game data). The Python Blowfish mirrors GARbro
Blowfish.cs; S-boxes are parsed from the repo's own blowfish_sboxes.rs so the
script is self-contained.
"""
import os
import re
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
SRC = os.path.join(OUT, "..", "..", "crates", "vnforge-engines", "src", "blowfish_sboxes.rs")

_P = [0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
      0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
      0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b]

_vals = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", open(SRC).read())]
S = [_vals[i * 256:(i + 1) * 256] for i in range(4)]
assert len(_vals) == 1024 and all(len(r) == 256 for r in S), "sbox parse failed"


class Blowfish:
    def __init__(self, key):
        self.P = list(_P)
        self.S = [list(r) for r in S]
        j = 0
        for i in range(18):
            data = 0
            for _ in range(4):
                data = (data << 8) | key[j]
                j += 1
                if j >= len(key):
                    j = 0
            self.P[i] ^= data
        xl = xr = 0
        for i in range(0, 18, 2):
            xl, xr = self._enc(xl, xr)
            self.P[i], self.P[i + 1] = xl, xr
        for i in range(4):
            for jj in range(0, 256, 2):
                xl, xr = self._enc(xl, xr)
                self.S[i][jj], self.S[i][jj + 1] = xl, xr

    def F(self, x):
        a, b, c, d = (x >> 24) & 0xFF, (x >> 16) & 0xFF, (x >> 8) & 0xFF, x & 0xFF
        y = (self.S[0][a] + self.S[1][b]) & 0xFFFFFFFF
        y ^= self.S[2][c]
        return (y + self.S[3][d]) & 0xFFFFFFFF

    def _enc(self, xl, xr):
        Xl, Xr = xl, xr
        for i in range(16):
            Xl ^= self.P[i]
            Xr = self.F(Xl) ^ Xr
            Xl, Xr = Xr, Xl
        Xl, Xr = Xr, Xl
        Xr ^= self.P[16]
        Xl ^= self.P[17]
        return Xl, Xr

    def _dec(self, xl, xr):
        Xl, Xr = xl, xr
        for i in range(17, 1, -1):
            Xl ^= self.P[i]
            Xr = self.F(Xl) ^ Xr
            Xl, Xr = Xr, Xl
        Xl, Xr = Xr, Xl
        Xr ^= self.P[1]
        Xl ^= self.P[0]
        return Xl, Xr

    def _run(self, data, core):
        out = bytearray(data)
        n = (len(data) // 8) * 8
        for i in range(0, n, 8):
            xl = int.from_bytes(out[i:i + 4], "little")
            xr = int.from_bytes(out[i + 4:i + 8], "little")
            xl, xr = core(xl, xr)
            out[i:i + 4] = xl.to_bytes(4, "little")
            out[i + 4:i + 8] = xr.to_bytes(4, "little")
        return bytes(out)

    def encipher(self, data):
        """Inverse of GARbro Decipher (LE blocks): use to BUILD archives."""
        return self._run(data, self._enc)

    def decipher(self, data):
        return self._run(data, self._dec)


def build():
    index_key = b"TLibArchiveData"
    bf_index = Blowfish(index_key)

    # Free-content entries. The name-hash space is what the archive stores
    # (real games resolve names through GARbro's external tanuki.lst).
    entries = [
        # (packed?, plain_bytes)  -- hash values are arbitrary but stable.
        # Plain (Blowfish) payloads are 8-aligned: GARbro only deciphers
        # size & ~7 bytes, the tail would stay encrypted.
        dict(hash48=0x112233445566, bucket=0xA1, packed=False,
             data=b"01234567" * 15),
        dict(hash48=0x778899AABBCC, bucket=0xB2, packed=True,
             data="たぬきソフトのテストデータ。".encode("shift-jis") * 20),
        dict(hash48=0x010203040506, bucket=0xC3, packed=False,
             # > 10240 bytes + PNG magic: exercises the partial-encrypt rule
             data=b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 45),  # 11528 bytes
        dict(hash48=0xFEDCBA987654, bucket=0xD4, packed=False,
             data=b"AMAP\x10\x00\x40\x00\x40" + b"\x00" * 24),  # .af image, full encrypt
    ]

    # Buckets: one bucket per entry (simple valid hash table).
    buckets = [(e["bucket"], 1, i) for i, e in enumerate(entries)]

    index = bytearray()
    for h, c, idx in buckets:
        index += struct.pack("<HHi", h, c, idx)
    for e in entries:
        index += struct.pack("<QiIII", e["hash48"], 1 if e["packed"] else 0,
                             len(e["data"]) if e["packed"] else 0, 0, 0)
    # ^ placeholder offset/size, fixed below once data laid out

    # Lay out data region.
    base = 0x2C
    data_region = bytearray()
    for e in entries:
        e["offset"] = len(data_region)
        if e["packed"]:
            e["stored"] = zlib.compress(e["data"])
        else:
            full_hash = ((e["hash48"] << 16) | e["bucket"]) & 0xFFFFFFFFFFFFFFFF
            key = ("%016X_tlib_secure_" % full_hash).encode("ascii")
            bf = Blowfish(key)
            # image rule: PNG without .af name -> only first 10240 bytes crypted
            is_image = e["data"][:4] == b"\x89PNG" or e["data"][:4] == b"AMAP"
            enc_len = min(10240, len(e["data"])) if (is_image and e["data"][:4] != b"AMAP") else len(e["data"])
            enc_len &= ~7
            stored = bf.encipher(e["data"][:enc_len]) + e["data"][enc_len:]
            e["stored"] = stored
        e["size"] = len(e["stored"])
        data_region += e["stored"]

    # Rebuild the entry table with real offset/size.
    index = bytearray()
    for h, c, idx in buckets:
        index += struct.pack("<HHi", h, c, idx)
    for e in entries:
        index += struct.pack("<QiIII", e["hash48"], 1 if e["packed"] else 0,
                             len(e["data"]) if e["packed"] else 0,
                             e["offset"], e["size"])
    assert len(index) % 8 == 0

    zstream = zlib.compress(bytes(index))
    packed_index = bf_index.encipher(zstream)
    assert bf_index.decipher(packed_index) == zstream

    arc_seed = 0x0BADF00D
    out = bytearray()
    out += b"TArc"
    out += b"1.10"
    out += b"\x00" * (0x14 - len(out))
    out += struct.pack("<iiII", len(entries), len(buckets), len(packed_index), arc_seed)
    out += b"\x00" * (0x2C - len(out))
    out += packed_index
    out += data_region

    path = os.path.join(OUT, "tanuki.tac")
    with open(path, "wb") as f:
        f.write(bytes(out))
    print("tanuki.tac", len(out), "bytes")

    # Self-check: names must be the full 64-bit hashes (hash48<<16|bucket).
    for e in entries:
        full = ((e["hash48"] << 16) | e["bucket"]) & 0xFFFFFFFFFFFFFFFF
        print("  entry %016X packed=%d size=%d" % (full, e["packed"], e["size"]))


if __name__ == "__main__":
    build()
