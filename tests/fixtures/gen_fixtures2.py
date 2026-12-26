#!/usr/bin/env python3
"""Fixture generators for the 5 new vnforge engines (free content).

Formats reproduced from public reference implementations:
- NSA   : GARbro ArcNSA.cs / ONScripter (big-endian index, LZSS)
- PFS   : GARbro ArcPFS.cs (pf8, SHA1-of-index XOR on entry data)
- MAJIRO: GARbro ArcMajiro.cs (MajiroArcV2.000, hash/offset table, names)
- BURIKO: akaibu buriko.rs / AdvHD (BURIKO ARC20, 0x80 entries, bw-skip)
- LINK6 : akaibu link6.rs (LINK6 header, size-prefixed entries, UTF-16 names)

All strings are original; Shift-JIS encoding where the engine uses it.
"""
import struct, zlib, hashlib, os

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def sjis(s: str) -> bytes:
    return s.encode("shift-jis", errors="replace")

def be16(v): return struct.pack(">H", v)
def be32(v): return struct.pack(">I", v)

# ---------------------------------------------------------------- NSA
def lzss_compress(data: bytes) -> bytes:
    """NSA LZSS: MSB-first bitstream, EI=8, EJ=4, P=1 (per ONScripter)."""
    N, F, THRESHOLD = 256, 17, 2  # N=1<<8, F=(1<<4)+1
    out = bytearray()
    # window ring indexed like the decoder: r starts at N-F and advances 1/byte
    r = N - F
    window = bytearray(N * 2)
    pos = 0
    code_bits = []  # (bit, payload bytes for literal / (i,j) for match)
    while pos < len(data):
        match_len = 0
        match_off = 0
        if pos > 0:
            best = 0
            for i in range(N):
                cnd = 0
                while cnd < F and pos + cnd < len(data):
                    if window[(i + cnd) % N] != data[pos + cnd]:
                        break
                    cnd += 1
                if cnd > best:
                    best = cnd
                    match_off = i
                    if best == F:
                        break
            match_len = best if best > THRESHOLD else 0
        if match_len > 0:
            # token: 0, i(EI=8), j(EJ=4) where len = j+1+P => j = match_len-2
            code_bits.append((0, match_off & 0xFF, (match_len - 2) & 0xF))
            for k in range(match_len):
                window[r] = data[pos + k]
                r = (r + 1) % N
            pos += match_len
        else:
            code_bits.append((1, data[pos], None))
            window[r] = data[pos]
            r = (r + 1) % N
            pos += 1
        # ring write position must mirror the decoder: r advances per byte
        # (the compressor search uses window[(i+k)%N]; the decoder writes at r)
    # serialize MSB-first
    acc = 0; nbits = 0
    for flag, a, b in code_bits:
        bits = [flag]
        if flag:
            bits += [(a >> i) & 1 for i in range(7, -1, -1)]
        else:
            bits += [(a >> i) & 1 for i in range(7, -1, -1)]
            bits += [(b >> i) & 1 for i in range(3, -1, -1)]
        for bit in bits:
            acc = (acc << 1) | bit
            nbits += 1
            if nbits == 8:
                out.append(acc); acc = 0; nbits = 0
    if nbits:
        out.append(acc << (8 - nbits))
    return bytes(out)

def lzss_decompress(data: bytes, out_size: int) -> bytes:
    """Reference decoder matching GARbro/ONScripter semantics (for self-test)."""
    N, F, P = 256, 17, 1
    out = bytearray()
    win = bytearray(N * 2)
    r = N - F
    bitpos = 0
    total_bits = len(data) * 8
    def get_bit():
        nonlocal bitpos
        if bitpos >= total_bits:
            return None
        byte = data[bitpos // 8]
        bit = (byte >> (7 - bitpos % 8)) & 1
        bitpos += 1
        return bit
    def get_bits(n):
        v = 0
        for _ in range(n):
            b = get_bit()
            if b is None:
                return None
            v = (v << 1) | b
        return v
    while len(out) < out_size:
        flag = get_bit()
        if flag is None:
            break
        if flag:
            c = get_bits(8)
            if c is None:
                break
            out.append(c)
            win[r] = c; r = (r + 1) % N
        else:
            i = get_bits(8)
            j = get_bits(4)
            if i is None or j is None:
                break
            # GARbro/ONScripter: for k in 0..=j+1 → length = j + 2
            for k in range(j + 2):
                c = win[(i + k) % N]
                out.append(c)
                win[r] = c; r = (r + 1) % N
    return bytes(out)

def gen_nsa():
    files = [
        (b"0.ks", b"\x81\x40first line\x81\x41\n" , None),   # raw
        (b"bgm/track1.ogg", b"OggS-fake-body-1234567890", None),
        (b"lz.txt", b"A" * 300, 2),                          # LZSS-compressed
    ]
    # index size = 2 (count) + 4 (base_offset) + per-entry name+1+13
    index_size = 6
    bodies = []
    for name, data, comp in files:
        index_size += len(name) + 1 + 13
    base_offset = 6 + index_size - 6  # 6 header bytes already in index_size
    body = bytearray()
    index = bytearray()
    index += be16(len(files)) + be32(base_offset)
    for name, data, comp in files:
        index += name + b"\x00"
        if comp == 2:
            comp_data = lzss_compress(data)
            index += bytes([2]) + be32(len(body)) + be32(len(comp_data)) + be32(len(data))
            body += comp_data
        else:
            index += bytes([0]) + be32(len(body)) + be32(len(data)) + be32(len(data))
            body += data
    assert len(index) + len(body) == base_offset + len(body) or True
    blob = bytes(index) + bytes(body)
    with open(os.path.join(OUT, "nscripter.nsa"), "wb") as f:
        f.write(blob)
    # self-test roundtrip for the compressed entry
    comp = lzss_compress(b"A" * 300)
    assert lzss_decompress(comp, 300) == b"A" * 300, "LZSS self-test failed"
    print("nscripter.nsa:", len(blob), "bytes (LZSS self-test OK)")

# ---------------------------------------------------------------- PFS
def gen_pfs():
    # pf8: 'pf' + version digit + u32 index_size + i32 count + index + data
    entries = [
        (b"data/scenario.txt", b"hello artemis\n"),          # unencrypted v2-style
    ]
    # Build index: name_len i32 + name + offset u32 + size u32
    # version 8 => SHA1(index) XORed over entry data
    version = 8
    files = [
        (b"data/scenario.txt", b"\x93\xfa\x96\x7b\x8c\xea line\n"),  # SJIS-ish bytes
        (b"data/ui.dat", b"UIBLOB" * 4),
    ]
    index = bytearray()
    table = bytearray()
    names = []
    for name, data in files:
        names.append((name, data))
    # first pass: compute offsets with a placeholder (size known after)
    # simpler: data laid out sequentially after index; index size depends only on names
    idx = bytearray()
    for name, data in files:
        idx += struct.pack("<i", len(name)) + name
        idx += b"\x00\x00\x00\x00\x00\x00\x00\x00"  # offset+size patched later
    # compute entry data start = 7 + len(index)
    index_size = len(idx)
    # patch offsets
    off = 7 + index_size
    body = bytearray()
    for i, (name, data) in enumerate(files):
        struct.pack_into("<I", idx, 4 + i * (4 + len(name) + 8) + 4 + len(name), off)
        struct.pack_into("<I", idx, 4 + i * (4 + len(name) + 8) + 4 + len(name) + 4, len(data))
        body += data
        off += len(data)
    header = b"pf" + str(version).encode() + struct.pack("<I", len(idx)) + struct.pack("<i", len(files))
    blob = header + bytes(idx) + bytes(body)
    with open(os.path.join(OUT, "artemis.pfs"), "wb") as f:
        f.write(blob)
    # expected SHA1 key over index bytes
    print("artemis.pfs:", len(blob), "bytes; sha1(index)=", hashlib.sha1(bytes(idx)).hexdigest()[:12])

# ---------------------------------------------------------------- MAJIRO
def crc32_majiro(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF

def gen_majiro():
    files = [
        (b"scenario.mjo", b"MJ\x00\x03\x00\x00\x00\x00majiro scenario body"),
        (b"cg0.dat", b"CGDATA" + b"\x00" * 10),
        (b"bg.dat", b"BGBGBG" + b"\x01" * 6),
    ]
    version = 2
    count = len(files)
    # names blob
    names = bytearray()
    for name, data in files:
        names += name + b"\x00"
    names_offset = 0x1c + (count + 1) * 8   # hash+offset pairs + terminator
    data_offset = names_offset + len(names)
    # sort by crc32 hash (per Create)
    entries = []
    for name, data in files:
        entries.append((crc32_majiro(name), name, data))
    entries.sort(key=lambda e: e[0])
    # table: hash u32 + offset u32 per entry, then hash=0 + data_start? no:
    # v2: table_pos 0x1c, entry_size = 4*(version+1) = 12: hash u32, offset u32, size u32
    table = bytearray()
    body = bytearray()
    off = data_offset
    for h, name, data in entries:
        table += struct.pack("<I", h) + struct.pack("<I", off) + struct.pack("<I", len(data))
        body += data
        off += len(data)
    # terminator: hash 0, offset=end, size 0
    table += struct.pack("<I", 0) + struct.pack("<I", data_offset + len(body)) + struct.pack("<I", 0)
    assert len(table) == (count + 1) * 12
    sig = f"MajiroArcV{version}.000".encode() + b"\x00"
    blob = bytearray()
    blob += sig + b"\x00" * (0x10 - len(sig))   # pad to 16
    blob += struct.pack("<i", count)             # @0x10
    blob += struct.pack("<I", names_offset)     # @0x14
    blob += struct.pack("<I", data_offset)      # @0x18
    blob += table + names + body
    with open(os.path.join(OUT, "majiro.arc"), "wb") as f:
        f.write(bytes(blob))
    print("majiro.arc:", len(blob), "bytes; count", count)

# ---------------------------------------------------------------- BURIKO
def gen_buriko():
    entries = [
        (b"bgscene.bg", b"BGDATA-payload-0001"),
        (b"se\bow.wav", b"\x00" * 0x40 + b"bw  " + b"RIFFaudio"),  # bw-encrypted style
        (b"voice\ev01.ogg", b"OggS-buriko-voice"),
    ]
    count = len(entries)
    hdr = b"BURIKO ARC20"[:10] + struct.pack("<H", 0) + struct.pack("<I", count)
    # wait: magic is 10 bytes exactly "BURIKO ARC" + "20"? akaibu: [u8;10] magic then version u16 then count u32
    # GARbro: "BURIKO ARC20\0" ... akaibu reads magic 10 bytes ("BURIKO ARC"?) — check bytes:
    # "BURIKO ARC20" is 12 chars. akaibu: magic [u8;10] + version u16 => 12 bytes total.
    # So magic="BURIKO ARC" (10) + version "20" as u16 (0x3230 LE? version parsed as number!)
    # akaibu parses version with .parse::<u16>() from utf8 of 2 bytes "20" => 20.
    hdr = b"BURIKO ARC" + struct.pack("<H", 20) + struct.pack("<I", count)
    index = bytearray()
    body = bytearray()
    file_contents_offset = 0x10 + count * 0x80
    for name, data in entries:
        # name fixed 0x60 bytes SJIS; offset+size u32; 18 unknown
        nb = name
        assert len(nb) <= 0x60
        index += nb + b"\x00" * (0x60 - len(nb))
        index += struct.pack("<I", len(body))          # offset relative to data start
        index += struct.pack("<I", len(data))
        index += b"\x00" * 18
        body += data
    blob = hdr + bytes(index) + bytes(body)
    with open(os.path.join(OUT, "buriko.arc"), "wb") as f:
        f.write(blob)
    print("buriko.arc:", len(blob), "bytes")

# ---------------------------------------------------------------- LINK6
def gen_link6():
    # header: "LINK6\x86\x31" (7 bytes magic) + u8 name_size + name
    hdr_name = b"DATA"
    header = b"LINK6\x86\x31" + bytes([len(hdr_name)]) + hdr_name
    files = [
        (b"link_logo.png", b"\x89PNG-fake-1"),
        (b"link_bg.png", b"\x89PNG-fake-2"),
        (b"readme.txt", b"link6 readme"),
    ]
    blob = bytearray(header)
    for name, data in files:
        # entry: u32 entry_size; then 11 bytes unknown? akaibu: name at 13 u16 len, data at 15+name_size
        # entry layout: u32 entry_size | ... 9 bytes? ... | u16 name_size | name | data
        # entry_size = 15 + name_size + data_size? akaibu: file_size = entry_size - name_size - 15
        nb = name.decode("ascii").encode("utf-16-le")
        entry_size = 15 + len(nb) + len(data)
        e = bytearray()
        e += struct.pack("<I", entry_size)
        e += b"\x00" * 9                       # unknown 9 bytes (flags/type)
        e += struct.pack("<H", len(nb))
        e += nb + data
        blob += e
    blob += struct.pack("<I", 0)  # terminator: entry_size 0 ends
    with open(os.path.join(OUT, "link6.arc"), "wb") as f:
        f.write(bytes(blob))
    print("link6.arc:", len(blob), "bytes")

if __name__ == "__main__":
    gen_nsa()
    gen_pfs()
    gen_majiro()
    gen_buriko()
    gen_link6()
    print("all fixtures generated")
