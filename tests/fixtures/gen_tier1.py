#!/usr/bin/env python3
"""Fixture generator for the Tier-1 engines (free content, all original).

Formats reproduced from public reference implementations:
- BGI   : GARbro ArcBGI.cs ArcOpener (Pack/File header, count@0xC, 0x20 entries, DSC Huffman)
- LIB   : GARbro Malie ArcLIB.cs (nested LIB containers, 0x30 entries, container-relative offsets)
- XFL   : GARbro Liar ArcXFL.cs (nested XFL containers, 40-byte entries, data-region-relative offsets)
- AI6WIN: GARbro Silky ArcAi6Win.cs (count BE, 0x104+12 entries, obfuscated names, BE fields)
- ALK   : GARbro AliceSoft ArcALK.cs (ALK0, count@4, 8-byte offset/size rows, unnamed entries)
- PAK   : GARbro Key ArcPAK.cs (data_offset@0, count@4, unknown@8, block_size@0xC, flags@0x21, names)
- VFF   : GARbro LiveMaker ArcVF.cs (vff, count@6, TpRandom-obfuscated names/offsets, flags)

DSC compressor: canonical-Huffman encoder mirroring GARbro's DscDecoder.
"""
import struct, os

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def sjis(s): return s.encode("shift-jis", errors="replace")
def le16(v): return struct.pack("<H", v)
def le32(v): return struct.pack("<I", v)
def be16(v): return struct.pack(">H", v)
def be32(v): return struct.pack(">I", v)

# ------------------------------------------------------------------ BGI
class BgiKeyStream:
    def __init__(self, magic, key):
        self.key = key
        self.magic = (magic << 16) & 0xFFFFFFFF
    def next(self):
        v0 = (20021 * (self.key & 0xFFFF)) & 0xFFFFFFFF
        v1 = (self.magic | (self.key >> 16)) & 0xFFFFFFFF
        v1 = (v1 * 20021 + self.key * 346) & 0xFFFFFFFF
        v1 = (v1 + (v0 >> 16)) & 0xFFFF
        self.key = (((v1 << 16) & 0xFFFF0000) + (v0 & 0xFFFF) + 1) & 0xFFFFFFFF
        return v1 & 0xFF

def dsc_compress(payload: bytes) -> bytes:
    """Mirror of GARbro DscDecoder: canonical Huffman + LZSS back-refs.

    Back-ref semantics (per HuffmanDecompress): symbol >= 256 encodes
    count = (symbol & 0xff) + 2; then 12 offset bits encode dist = bits + 2
    (source = dst - dist; the decoder's overlapped copy advances as it
    emits, so dist may be smaller than count).
    """
    n = len(payload)
    out_syms = []  # (symbol, offset_bits or None)
    i = 0
    while i < n:
        best_len, best_dist = 0, 0
        for dist in range(2, min(4094, i) + 1):
            src = i - dist
            l = 0
            while l < 257 and i + l < n and payload[src + l] == payload[i + l]:
                l += 1
            if l > best_len:
                best_len, best_dist = l, dist
        if best_len >= 5 and best_len <= 257 and 256 + (best_len - 2) <= 511:
            out_syms.append((256 + (best_len - 2), best_dist - 2))
            i += best_len
            continue
        out_syms.append((payload[i], None))
        i += 1

    # Huffman depths via heap merge.
    from collections import Counter
    import heapq
    freq = Counter(s for s, _ in out_syms)
    heap = [(f, [s]) for s, f in freq.items()]
    heapq.heapify(heap)
    depth = {s: 0 for s in freq}
    if len(heap) == 1:
        depth[next(iter(freq))] = 1
    while len(heap) > 1:
        f1, syms1 = heapq.heappop(heap)
        f2, syms2 = heapq.heappop(heap)
        for s in syms1 + syms2:
            depth[s] += 1
        heapq.heappush(heap, (f1 + f2, syms1 + syms2))

    # Canonical codes: sort by (depth, symbol).
    order = sorted(freq, key=lambda s: (depth[s], s))
    codes = {}
    code = 0
    prev_d = 0
    for s in order:
        d = depth[s]
        code <<= (d - prev_d)
        codes[s] = (code, d)
        code += 1
        prev_d = d

    # 512 table bytes with keystream (depth + stream byte).
    # LCG magic = the u16 at DSC offset 0, i.e. 'DS' LE = 0x5344 (the
    # decoder reads it from the header, so the encoder must seed the same).
    magic = 0x5344
    key = 0x56789ABC
    ks = BgiKeyStream(magic, key)
    table = bytearray(512)
    for sym in range(512):
        if sym in depth:
            table[sym] = (depth[sym] + ks.next()) & 0xFF
        else:
            table[sym] = ks.next()  # depth 0 + stream
    # Bitstream: canonical code MSB-first, then 12-bit offset for refs.
    bits = []
    for sym, off in out_syms:
        c, d = codes[sym]
        for k in range(d - 1, -1, -1):
            bits.append((c >> k) & 1)
        if sym >= 256:
            bits.extend([(off >> b) & 1 for b in range(11, -1, -1)])
    pad = (-len(bits)) % 8
    bits.extend([0] * pad)
    stream = bytearray()
    for j in range(0, len(bits), 8):
        byte = 0
        for b in bits[j:j + 8]:
            byte = (byte << 1) | b
        stream.append(byte)
    # GARbro DscDecoder: ReadUInt16() at 0 reads the 'DS' of the 16-byte
    # magic string (no separate field); Position=0x10: key u32, output
    # i32, dec_count u32; table at 0x20.
    hdr = b"DSC FORMAT 1.00\0" + le32(key) + le32(len(payload)) + \
          le32(len(out_syms)) + b"\x00\x00\x00\x00"
    return hdr + bytes(table) + bytes(stream)

def build_bgi():
    entries = []
    entries.append(("readme.txt", b"bgi readme text"))
    entries.append(("logo.png", b"\x89PNG-fake-bgi"))
    payload = b"DSC-expanded-payload-0123456789" * 4
    entries.append(("ev01.dsc", dsc_compress(payload)))
    body = bytearray()
    index = bytearray()
    for name, blob in entries:
        nb = sjis(name)
        index += nb + b"\x00" * (0x10 - len(nb))
        index += le32(len(body))      # offset rel to data region
        index += le32(len(blob))      # stored size
        index += b"\x00" * 8
        body += blob
    # count lives at 0xC; entries start at 0x10.
    out = b"Pack" + b"File    " + le32(len(entries)) + bytes(index) + bytes(body)
    with open(os.path.join(OUT, "bgi.arc"), "wb") as f:
        f.write(out)
    print("bgi.arc", len(out), "bytes; DSC stored size:", len(entries[2][1]))

# ------------------------------------------------------------------ LIB (Malie)
def build_lib():
    files = [("bg01.png", b"\x89PNG-fake-lib"),
             ("ev01.txt", "「マリーの遠足」こんにちは。".encode("shift-jis"))]
    index = bytearray()
    body = bytearray()
    count = len(files)
    data_start = 0x10 + 0x30 * count   # offsets relative to container start
    for name, blob in files:
        nb = sjis(name)
        index += nb + b"\x00" * (0x24 - len(nb))
        index += le32(len(blob))            # size
        index += le32(data_start + len(body))  # offset rel to container start
        index += b"\x00" * 4
        body += blob
    out = b"LIB\0" + b"\x00" * 4 + le16(count) + b"\x00" * 6 + bytes(index) + bytes(body)
    with open(os.path.join(OUT, "malie.lib"), "wb") as f:
        f.write(out)
    print("malie.lib", len(out), "bytes")

# ------------------------------------------------------------------ XFL (Liar-soft)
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

def build_xfl():
    files = [("bg01.dat", b"\x89XFL-data"), ("readme.txt", b"xfl readme")]
    out = build_xfl_container(files)
    with open(os.path.join(OUT, "liar.xfl"), "wb") as f:
        f.write(out)
    print("liar.xfl", len(out), "bytes")

# ------------------------------------------------------------------ AI6WIN (Silky's)
def build_ai6win():
    files = [("bg01.png", b"\x89PNG-fake-ai6"), ("readme.txt", b"ai6 readme")]
    entries = bytearray()
    body = bytearray()
    index_size = 4 + len(files) * (0x104 + 12)
    for name, blob in files:
        nb = sjis(name)
        nl = len(nb)
        obf = bytes((b - ((nl + 1) - j)) & 0xFF for j, b in enumerate(nb))
        entries += obf + b"\x00" * (0x104 - nl)
        entries += be32(len(blob))              # size
        entries += be32(len(blob))              # unpacked (raw)
        entries += be32(index_size + len(body)) # absolute offset
        body += blob
    out = struct.pack(">i", len(files)) + bytes(entries) + bytes(body)
    with open(os.path.join(OUT, "ai6win.arc"), "wb") as f:
        f.write(out)
    print("ai6win.arc", len(out), "bytes")

# ------------------------------------------------------------------ ALK (AliceSoft)
def build_alk():
    # ALK0 + count@4 + count*(offset,size) rows; entries unnamed.
    blobs = [b"ALK-blob-one", b"ALK-blob-two" * 3, b"ALK-voice\x00\x00\x00"]
    entries = bytearray()
    body = bytearray()
    for blob in blobs:
        entries += le32(8 + 8 * len(blobs) + len(body))
        entries += le32(len(blob))
        body += blob
    out = le32(0x304B4C41) + struct.pack("<i", len(blobs)) + bytes(entries) + bytes(body)
    with open(os.path.join(OUT, "alice.alk"), "wb") as f:
        f.write(out)
    print("alice.alk", len(out), "bytes")

# ------------------------------------------------------------------ PAK (Key/Siglus)
def build_keypak():
    blobs = [("scene.dat", b"SIGLUS-scene-payload"), ("bg01.dat", b"\x89PAK-bg")]
    block_size = 8
    names_blob = b"".join(sjis(n) + b"\x00" for n, _ in blobs)
    # Layout: 0x24 header; 0x24 names_offset u32; 0x28 table (count*8);
    # then names blob; data block-aligned.
    names_offset_field = 0x28 + 8 * len(blobs)   # names start after table
    data_offset = names_offset_field + len(names_blob)
    if data_offset % block_size:
        data_offset += block_size - (data_offset % block_size)
    table = bytearray()
    body = bytearray()
    for _, blob in blobs:
        table += le32((data_offset + len(body)) // block_size)  # offset in blocks
        table += le32(len(blob))
        body += blob
        pad = (block_size - len(body) % block_size) % block_size
        body += b"\x00" * pad
    out = bytearray()
    out += le32(data_offset) + struct.pack("<i", len(blobs)) + le32(0) + le32(block_size)
    out += b"\x00" * (0x21 - 0x10)     # pad 0x10..0x21
    out += bytes([0x02])                 # flags at 0x21: names present
    out += b"\x00\x00\x00"            # 0x22..0x25
    out += b"\x00"                      # 0x25..0x26  (pad to 0x26? we need 0x24!)
    # Recount: 0x10+0x11=0x21 flag; to reach 0x24 we need 3 pad bytes.
    out = out[:0x22] + b"\x00\x00"      # 0x22..0x24
    out += le32(names_offset_field)       # 0x24..0x28
    out += bytes(table)                  # 0x28..
    out += names_blob
    out += b"\x00" * (data_offset - len(out))
    out += bytes(body)
    with open(os.path.join(OUT, "key.pak"), "wb") as f:
        f.write(bytes(out))
    print("key.pak", len(out), "bytes")

# ------------------------------------------------------------------ VFF (LiveMaker)
class TpRandom:
    def __init__(self, seed):
        self.seed = seed
        self.current = 0
    def next(self):
        self.current = (self.current + (self.current << 2) + self.seed) & 0xFFFFFFFF
        return self.current
    def reset(self):
        self.current = 0

# LMScramble PRNG (pylivemaker livemaker/scramble.py LMScramble == GARbro
# TpScramble) — used to produce flag-2/3 chunk-shuffled vff payloads.
class LmScramble:
    FACTORS = (0x7DD4FFC7, 0x5D4, 0x6F0, 0x13FB)
    def __init__(self, seed=0):
        if seed == 0:
            seed = 0xFFFFFFFF
        self.state = []
        for _ in range(5):
            seed ^= (seed << 13) & 0xFFFFFFFF
            seed ^= seed >> 17
            seed ^= (seed << 5) & 0xFFFFFFFF
            self.state.append(seed)
        for _ in range(19):
            self.rand()
    def rand(self):
        x = (self.FACTORS[0] * self.state[3] + self.FACTORS[1] * self.state[2]
             + self.FACTORS[2] * self.state[1] + self.FACTORS[3] * self.state[0]
             + self.state[4]) & 0xFFFFFFFFFFFFFFFF
        self.state[4] = x >> 32
        self.state[3] = self.state[2]
        self.state[2] = self.state[1]
        self.state[1] = self.state[0]
        self.state[0] = x & 0xFFFFFFFF
        return self.state[0]
    def random(self):
        return self.rand() / 0x100000000
    def randint(self, low, high):
        return low + int(self.random() * (high - low + 1))
    @classmethod
    def randseq(cls, count, seed):
        s = cls(seed)
        values = list(range(count))
        seq = [0] * count
        i = 0
        while values:
            n = 0 if len(values) == 1 else s.randint(0, len(values) - 2)
            seq[values.pop(n)] = i
            i += 1
        return seq

def lm_scramble(data, chunk_size, stored_seed):
    """Inverse of pylivemaker scramble.decrypt: stored chunk seq[p] := plain p."""
    out = struct.pack("<iI", chunk_size, stored_seed)
    if not data:
        return out
    n = (len(data) + chunk_size - 1) // chunk_size
    seq = LmScramble.randseq(n, stored_seed ^ 0xF8EA)
    chunks = [b""] * n
    for p in range(n):
        chunks[seq[p]] = data[p * chunk_size:(p + 1) * chunk_size]
    return out + b"".join(chunks)

def build_vff():
    import zlib
    raw_ev01 = "「ライブメーカー」テスト。".encode("shift-jis")
    raw_scr = "スクランブルされたテキスト。\n".encode("shift-jis")
    raw_bin = bytes((i * 7 + 3) & 0xFF for i in range(300))
    # (name, flag, stored blob, plain bytes)
    files = [("bg01.png", 0x01, b"\x89PNG-fake-vff", None),
             ("ev01.txt", 0x01, raw_ev01, raw_ev01),
             # flag 2 = chunk-shuffled (LMScramble), plaintext is .txt
             ("scram.txt", 0x02,
              lm_scramble(raw_scr, 7, 0x1C0FFEE), raw_scr),
             # flag 3 = shuffled + zlib
             ("mixed.bin", 0x03,
              lm_scramble(zlib.compress(raw_bin), 16, 0x2A), raw_bin)]
    count = len(files)
    rnd = TpRandom(0x75D6EE39)
    names_part = bytearray()
    for name, _, _, _ in files:
        nb = sjis(name)
        enc = bytes(b ^ (rnd.next() & 0xFF) for b in nb)
        names_part += le32(len(nb)) + enc
    # Header size is known up front: 0xA + names + (count+1)*8 + count.
    header_len = 0xA + len(names_part) + 8 * (count + 1) + count
    offsets = []
    pos = 0
    for _, _, blob, _ in files:
        offsets.append(header_len + pos)
        pos += len(blob)
    offsets.append(header_len + pos)  # terminator
    rnd.reset()
    off_part = bytearray()
    for o in offsets:
        v = o ^ (rnd.next() & 0xFFFFFFFF)
        off_part += struct.pack("<q", v)  # stored as i64 low word
    flags = bytes(flag for _, flag, _, _ in files)
    out = le32(0x666676) + b"\x00\x00" + struct.pack("<i", count)
    out += names_part + off_part + flags
    assert len(out) == header_len, (len(out), header_len)
    for _, _, blob, _ in files:
        out += blob
    with open(os.path.join(OUT, "livemaker.dat"), "wb") as f:
        f.write(out)
    print("livemaker.dat", len(out), "bytes")

if __name__ == "__main__":
    build_bgi()
    build_lib()
    build_xfl()
    build_ai6win()
    build_alk()
    build_keypak()
    build_vff()
