#!/usr/bin/env python3
"""Generate a QLIE FilePackVer3.1 fixture with full crypto, self-verified.

Layout (from GARbro ArcQLIE.cs + akaibu qliepack.rs):
  [entry data (file payloads, encrypted)]
  [hash data: HashVer1.3/1.4 + encrypted name/index blob]
  [0x440 trailer: 0x100 key material at +0x24 .. +0x124 (akaibu buf
   offset 0x24 = 'header2_data'... actually akaibu reads trailer bytes
   0x24..0x124? No: buf[0..0x440]; PackHeader2 at 0: key[32]+hash_data_size;
   generate_decrypt_key3_1(&buf[0x24..0x124])?? GARbro reads at
   MaxOffset-0x41C = len-0x41C. 0x440-0x41C = 0x24. So key data sits at
   trailer+0x24, length 0x100.]
  PackHeader at trailer+0x424 (0x440-0x1C): 'FilePackVer3.1', count, index_offset.

3.1 specifics:
  - decrypt_key = generate_decrypt_key3_1(key_bytes@trailer+0x24, 0x100)
  - hash data blob (at len-0x440-hash_data_size) decrypted with
    decrypt_with_decrypt_key (V2-style stream)
  - names in hash data are UTF-16LE; PackEntry: namelen u16, name, id u64, unk u32
  - PackFileEntry (entry data region, sorted by hash-entry id): namelen u16,
    name, offset u64, size u32, unpacked u32, unk0 (is_packed) u32,
    unk1 (encryption method) u32, checksum u32
  - entry 0 is pack_keyfile (encrypted with decrypt_key_file3_1), which
    seeds fill_decrypt_buf for method==2 entries
  - method 1: decrypt_key_file3_1; method 2: decrypt_file3_1

Simplified but faithful fixture: we implement akaibu's exact algorithms in
Python (paddw/paddb/pslld/paddd/pxor over 8-byte lanes) to encrypt:
  - one pack_keyfile entry (method 1)
  - one method-2 entry
  - one plain entry (method 0)
Hash data header: 'HashVer1.4' variant with compressed=0 flag present.
"""
import struct

def pxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def paddw(a: bytes, b: bytes) -> bytes:
    out = bytearray(8)
    for i in range(4):
        lo = (int.from_bytes(a[2*i:2*i+2], 'little') + int.from_bytes(b[2*i:2*i+2], 'little')) & 0xFFFF
        out[2*i:2*i+2] = lo.to_bytes(2, 'little')
    return bytes(out)

def paddd(a: bytes, b: bytes) -> bytes:
    out = bytearray(8)
    for i in range(2):
        v = (int.from_bytes(a[4*i:4*i+4], 'little') + int.from_bytes(b[4*i:4*i+4], 'little')) & 0xFFFFFFFF
        out[4*i:4*i+4] = v.to_bytes(4, 'little')
    return bytes(out)

def paddb(a: bytes, b: bytes) -> bytes:
    out = bytearray(8)
    for i in range(8):
        out[i] = (a[i] + b[i]) & 0xFF
    return bytes(out)

def pslld(a: bytes, count: int) -> bytes:
    out = bytearray(8)
    c = count & 0x1F
    for i in range(2):
        v = int.from_bytes(a[4*i:4*i+4], 'little')
        v = (v << c) & 0xFFFFFFFF
        out[4*i:4*i+4] = v.to_bytes(4, 'little')
    return bytes(out)

def psrld(a: bytes, count: int) -> bytes:
    out = bytearray(8)
    c = count & 0x1F
    for i in range(2):
        v = int.from_bytes(a[4*i:4*i+4], 'little')
        v = v >> c
        out[4*i:4*i+4] = v.to_bytes(4, 'little')
    return bytes(out)

def punpckldq(a: int, b: int) -> bytes:
    return struct.pack('<II', a, b)

def pmaddwd(a: bytes, b: bytes) -> bytes:
    prods = []
    for i in range(4):
        x1 = int.from_bytes(a[2*i:2*i+2], 'little', signed=True)
        x2 = int.from_bytes(b[2*i:2*i+2], 'little', signed=True)
        prods.append(x1 * x2)
    out = bytearray(8)
    for i in range(2):
        v = (prods[2*i] + prods[2*i+1]) & 0xFFFFFFFF
        out[4*i:4*i+4] = v.to_bytes(4, 'little')
    return bytes(out)

u32 = lambda b: int.from_bytes(b, 'little')
u64 = lambda b: int.from_bytes(b, 'little')

def generate_decrypt_key3_1(src: bytes) -> int:
    mm0 = bytes(8); mm2 = bytes(8)
    mm3 = bytes([0xA7, 0x93, 0x57, 0xA3, 0xA7, 0x93, 0x57, 0xA3])
    for i in range(0, len(src), 8):
        mm1 = src[i:i+8]
        mm2 = paddw(mm2, mm3)
        mm1 = pxor(mm1, mm2)
        mm0 = paddw(mm0, mm1)
        mm1 = mm0
        mm0 = pslld(mm0, 3)
        mm1 = psrld(mm1, 0x1D)
        mm0 = pxor(mm0, mm1)  # por = pxor
    mm1 = mm0[4:8]
    mm0 = pmaddwd(mm0, mm1)
    return u32(mm0[0:4]) & 0x0FFFFFFF

def generate_decrypt_key(src: bytes) -> int:  # 3.0 variant
    mm0 = bytes(8); mm2 = bytes(8)
    mm3 = bytes([0x7, 0x3, 0x7, 0x3, 0x7, 0x3, 0x7, 0x3])
    for i in range(0, len(src), 8):
        mm1 = src[i:i+8]
        mm2 = paddw(mm2, mm3)
        mm1 = pxor(mm1, mm2)
        mm0 = paddw(mm0, mm1)
    return (u32(mm0[0:4]) ^ u32(mm0[4:8])) & 0x0FFFFFFF

def decrypt_with_decrypt_key(src: bytes, dk_key: int) -> bytes:
    """akaibu decrypt stream: keystream K_i = ((mm7+mm6) ^ mm5), mm5 fed
    with the DECRYPTED output block (plaintext feedback)."""
    def _pxor(a, b): return bytes(x ^ y for x, y in zip(a, b))
    def _paddd(a, b):
        o = bytearray(8)
        for k in (0, 4):
            v = (int.from_bytes(a[k:k+4], 'little') + int.from_bytes(b[k:k+4], 'little')) & 0xFFFFFFFF
            o[k:k+4] = v.to_bytes(4, 'little')
        return bytes(o)
    dk = ((len(src) + dk_key) & 0xFFFFFFFF) ^ 0xFEC9753E
    mm7 = bytes([0x9D, 0x5F, 0x3C, 0xA7, 0x9D, 0x5F, 0x3C, 0xA7])
    mm6 = bytes([0x23, 0xF5, 0x24, 0xCE, 0x23, 0xF5, 0x24, 0xCE])
    mm5 = struct.pack('<II', dk, dk)
    n_pad = (len(src) + 7) // 8 * 8
    res = []
    for i in range(0, n_pad, 8):
        c = src[i:i+8].ljust(8, b'\x00')
        mm7 = _pxor(_paddd(mm7, mm6), mm5)
        p = _pxor(c, mm7)
        res.append(p)
        mm5 = p
    return b''.join(res)[:len(src)]

def encrypt_with_decrypt_key(src: bytes, dk_key: int) -> bytes:
    """Inverse: mm5 chains on the plaintext block."""
    def _pxor(a, b): return bytes(x ^ y for x, y in zip(a, b))
    def _paddd(a, b):
        o = bytearray(8)
        for k in (0, 4):
            v = (int.from_bytes(a[k:k+4], 'little') + int.from_bytes(b[k:k+4], 'little')) & 0xFFFFFFFF
            o[k:k+4] = v.to_bytes(4, 'little')
        return bytes(o)
    dk = ((len(src) + dk_key) & 0xFFFFFFFF) ^ 0xFEC9753E
    mm7 = bytes([0x9D, 0x5F, 0x3C, 0xA7, 0x9D, 0x5F, 0x3C, 0xA7])
    mm6 = bytes([0x23, 0xF5, 0x24, 0xCE, 0x23, 0xF5, 0x24, 0xCE])
    mm5 = struct.pack('<II', dk, dk)
    n_pad = (len(src) + 7) // 8 * 8
    res = []
    for i in range(0, n_pad, 8):
        c = src[i:i+8].ljust(8, b'\x00')
        mm7 = _pxor(_paddd(mm7, mm6), mm5)
        res.append(_pxor(c, mm7))
        mm5 = c
    return b''.join(res)[:len(src)]

def _kf_seed(file_name: bytes, plen: int, decrypt_key: int):
    len_in_chars = len(file_name) >> 1
    b = 0x85F532; s = 0x33F641
    for i in range(len_in_chars):
        d = int.from_bytes(file_name[i*2:i*2+2], 'little')
        d = (d << (i & 7)) & 0xFFFFFFFF
        b = (b + d) & 0xFFFFFFFF
        s ^= b
    a = (plen ^ 0x8F32DC) ^ b
    a = (a + b) & 0xFFFFFFFF
    a = (a + plen) & 0xFFFFFFFF
    d = plen & 0xFFFFFF
    c = d
    d = (d + d + d + d - c) & 0xFFFFFFFF
    a = (a + d) & 0xFFFFFFFF
    a ^= decrypt_key
    s = (s + a) & 0xFFFFFFFF
    a = s & 0xFFFFFF
    a = (a + a * 8) & 0xFFFFFFFF
    state = bytearray(256)
    for i in range(0x40):
        a ^= 0x8DF21431
        temp = a * 0x8DF21431
        a = ((temp & 0xFFFFFFFF) + (temp >> 32)) & 0xFFFFFFFF
        state[i*4:i*4+4] = a.to_bytes(4, 'little')
    index = int.from_bytes(state[0x34:0x38], 'little') & 0xF
    index = (index * 8) & 0x7F
    return state, index

def decrypt_key_file3_1(src: bytes, file_name: bytes, decrypt_key: int) -> bytes:
    state, index = _kf_seed(file_name, len(src), decrypt_key)
    mm7 = bytes(state[0x18:0x20])
    out = bytearray(len(src))
    padded = src.ljust((len(src)+7)//8*8, b'\x00')
    for j in range(0, len(padded), 8):
        mm6 = bytes(state[index:index+8])
        mm7 = pxor(mm7, mm6)
        mm7 = paddd(mm7, mm6)
        mm0 = pxor(padded[j:j+8], mm7)
        mm1 = mm0
        mm7 = paddb(mm7, mm1)
        mm7 = pxor(mm7, mm1)
        mm7 = pslld(mm7, 1)
        mm7 = paddw(mm7, mm1)
        out[j:j+8] = mm0
        index = (index + 8) & 0x7F
    return bytes(out[:len(src)])

def encrypt_key_file3_1(src: bytes, file_name: bytes, decrypt_key: int) -> bytes:
    state, index = _kf_seed(file_name, len(src), decrypt_key)
    mm7 = bytes(state[0x18:0x20])
    out = bytearray(len(src))
    padded = src.ljust((len(src)+7)//8*8, b'\x00')
    for j in range(0, len(padded), 8):
        mm6 = bytes(state[index:index+8])
        mm7 = pxor(mm7, mm6)
        mm7 = paddd(mm7, mm6)
        mm0 = pxor(padded[j:j+8], mm7)
        mm1 = padded[j:j+8]  # plaintext feeds chain
        mm7 = paddb(mm7, mm1)
        mm7 = pxor(mm7, mm1)
        mm7 = pslld(mm7, 1)
        mm7 = paddw(mm7, mm1)
        out[j:j+8] = mm0
        index = (index + 8) & 0x7F
    return bytes(out[:len(src)])

def fill_decrypt_buf(key_buf: bytes) -> bytes:
    dest = bytearray(0x400)
    for i in range(0x100):
        a = (i + 3)
        if (i % 3) != 0:
            a = -a
        a = (a * (i + 7)) & 0xFFFFFFFF
        dest[i*4:i*4+4] = a.to_bytes(4, 'little')
    if len(key_buf) >= 0x80:
        s = (key_buf[49] % 0x49) + 0x80
        d = (key_buf[79] % 7) + 7
        for i in range(0x400):
            s = (s + d) % len(key_buf)
            dest[i] ^= key_buf[s]
    return bytes(dest)

def _f31_seed(file_name: bytes, plen: int, decrypt_key: int):
    len_in_chars = len(file_name) >> 1
    b = 0x86F7E2; s = 0x4437F1
    for i in range(len_in_chars):
        d = int.from_bytes(file_name[i*2:i*2+2], 'little')
        d = (d << (i & 7)) & 0xFFFFFFFF
        b = (b + d) & 0xFFFFFFFF
        s ^= b
    a = (plen ^ 0x56E213) ^ b
    a = (a + b) & 0xFFFFFFFF
    a = (a + plen) & 0xFFFFFFFF
    d = (plen & 0xFFFFFF) * 13 & 0xFFFFFFFF
    a = (a + d) & 0xFFFFFFFF
    a ^= decrypt_key
    s = (s + a) & 0xFFFFFFFF
    a = s & 0xFFFFFF
    a = (a * 13) & 0xFFFFFFFF
    state = bytearray(256)
    for i in range(0x40):
        a ^= 0x8A77F473
        temp = a * 0x8A77F473
        a = ((temp & 0xFFFFFFFF) + (temp >> 32)) & 0xFFFFFFFF
        state[i*4:i*4+4] = a.to_bytes(4, 'little')
    index = int.from_bytes(state[0x20:0x24], 'little') & 0xD
    index = (index * 8) & 0x7F
    return state, index

def decrypt_file3_1(src: bytes, file_name: bytes, decrypt_key: int, decrypt_buf: bytes) -> bytes:
    state, index = _f31_seed(file_name, len(src), decrypt_key)
    mm7 = bytes(state[0x18:0x20])
    out = bytearray(len(src))
    padded = src.ljust((len(src)+7)//8*8, b'\x00')
    for j in range(0, len(padded), 8):
        a6 = index & 0xF
        mm6 = bytes(state[a6*8:a6*8+8])
        a5 = index & 0x7F
        mm5 = bytes(decrypt_buf[a5*8:a5*8+8])
        mm6 = pxor(mm6, mm5)
        mm7 = pxor(mm7, mm6)
        mm7 = paddd(mm7, mm6)
        mm0 = pxor(padded[j:j+8], mm7)
        mm1 = mm0
        mm7 = paddb(mm7, mm1)
        mm7 = pxor(mm7, mm1)
        mm7 = pslld(mm7, 1)
        mm7 = paddw(mm7, mm1)
        out[j:j+8] = mm0
        index = (index + 1) & 0x7F
    return bytes(out[:len(src)])

def encrypt_file3_1(src: bytes, file_name: bytes, decrypt_key: int, decrypt_buf: bytes) -> bytes:
    state, index = _f31_seed(file_name, len(src), decrypt_key)
    mm7 = bytes(state[0x18:0x20])
    out = bytearray(len(src))
    padded = src.ljust((len(src)+7)//8*8, b'\x00')
    for j in range(0, len(padded), 8):
        a6 = index & 0xF
        mm6 = bytes(state[a6*8:a6*8+8])
        a5 = index & 0x7F
        mm5 = bytes(decrypt_buf[a5*8:a5*8+8])
        mm6 = pxor(mm6, mm5)
        mm7 = pxor(mm7, mm6)
        mm7 = paddd(mm7, mm6)
        mm0 = pxor(padded[j:j+8], mm7)
        mm1 = padded[j:j+8]  # plaintext feeds chain
        mm7 = paddb(mm7, mm1)
        mm7 = pxor(mm7, mm1)
        mm7 = pslld(mm7, 1)
        mm7 = paddw(mm7, mm1)
        out[j:j+8] = mm0
        index = (index + 1) & 0x7F
    return bytes(out[:len(src)])

def encode_1pc(data: bytes) -> bytes:
    out = bytearray(b'\x31\x50\x43\xFF')
    out.append(0)
    out += b'\x00\x00\x00'
    out += len(data).to_bytes(4, 'little', signed=True)
    out.append(127)
    out += bytes(range(128))
    out.append(127)
    out += bytes(range(128, 256))
    out += len(data).to_bytes(4, 'little')
    out += data
    return bytes(out)

# ---- build the archive ----
import os
KEY_MATERIAL = bytes((i * 37 + 11) & 0xFF for i in range(0x100))  # trailer key bytes

plain = {
    "data/scenario.txt": "「テスト3.1」の行。\nsegunda\n".encode("shift-jis"),
    "cg/ev01.png": b"\x89PNG-qlie3-fake",
}
key_file_content = bytes((i * 91 + 5) & 0xFF for i in range(0x180))  # pack_keyfile payload
method2_payload = b"D" * 0x40  # entry decrypted with decrypt_buf

decrypt_key = generate_decrypt_key3_1(KEY_MATERIAL)

# raw names for crypto use (UTF-16LE bytes of the name)
def raw_name(name: str) -> bytes:
    return name.encode("utf-16-le")

# entry layout: entry data region holds payloads; hash data region holds names.
# We choose: entry data region first, then hash data, then 0x440 trailer.
# entry 0 = pack_keyfile (method 1), entries 1..n sorted by id.
entries = []  # (name, payload_encrypted, size, unpacked, is_packed, method, id)

# entry data region construction: akaibu sorts hash entries by id then reads
# PackFileEntries sequentially. We assign ids in the order we write.
kf_name = "pack_keyfile"
kf_raw = raw_name(kf_name)
kf_enc = encrypt_key_file3_1(key_file_content, kf_raw, decrypt_key)
decrypt_buf = fill_decrypt_buf(key_file_content)

m2_name = "data/enc2.bin"
m2_enc = encrypt_file3_1(method2_payload, raw_name(m2_name), decrypt_key, decrypt_buf)

comp_name = "data/comp.bin"
comp_payload = encode_1pc(b"E" * 100)

entries_list = [
    (kf_name, kf_enc, 1, 0),
    (m2_name, m2_enc, 2, 0),
    (comp_name, comp_payload, 0, 1),  # is_packed
    ("data/scenario.txt", plain["data/scenario.txt"], 0, 0),
    ("cg/ev01.png", plain["cg/ev01.png"], 0, 0),
]

# entry data region: PackFileEntry records (namelen u16 + name + off u64 +
# size u32 + unpacked u32 + unk0 u32 + unk1 u32 + checksum u32)
payloads = bytearray()
records = []  # (name_str, raw_name, offset, size, unpacked, unk0(is_packed), unk1(method), id)
for i, (name, payload, method, is_packed) in enumerate(entries_list):
    raw = raw_name(name)
    records.append((name, raw, len(payloads), len(payload), len(payload), is_packed, method, i))
    payloads += payload

# names in PackFileEntry are UTF-16LE with namelen in u16 chars
# records first (akaibu reads them from entry_data_offset), payloads after;
# the record's file offset = len(entry_data) + position within payloads.
entry_data = bytearray()
for name, raw, off, size, unp, is_packed, method, eid in records:
    entry_data += struct.pack('<H', len(raw)//2)
    entry_data += raw
    entry_data += struct.pack('<Q', off)  # patched below once lengths known
    entry_data += struct.pack('<I', size)
    entry_data += struct.pack('<I', unp)
    entry_data += struct.pack('<I', is_packed)
    entry_data += struct.pack('<I', method)
    entry_data += struct.pack('<I', 0)
ed_len = len(entry_data)
# patch the offset fields (8 bytes at per-record offset: 2 + nlen + ... + 8)
for name, raw, off, size, unp, is_packed, method, eid in records:
    p = sum(2 + len(r) + 28 for r2, *_ in [] ) if False else None
# simpler: rebuild entry_data with corrected offsets in one pass
entry_data = bytearray()
for name, raw, off, size, unp, is_packed, method, eid in records:
    entry_data += struct.pack('<H', len(raw)//2)
    entry_data += raw
    entry_data += struct.pack('<Q', ed_len + off)
    entry_data += struct.pack('<I', size)
    entry_data += struct.pack('<I', unp)
    entry_data += struct.pack('<I', is_packed)
    entry_data += struct.pack('<I', method)
    entry_data += struct.pack('<I', 0)
ed_len = len(entry_data)
assert ed_len == sum(2 + len(raw) + 28 for _, raw, *_ in records)

# hash data region: HashVer1.4 header + encrypted blob of PackEntries
# PackEntry: namelen u16 + name (UTF-16LE) + id u64 + unk u32
pack_entries = bytearray()
# HashVer1.4 groups: per iter_count, a u16 count then that many entries.
pack_entries += struct.pack('<H', len(records))
for name, raw, off, size, unp, is_packed, method, eid in records:
    pack_entries += struct.pack('<H', len(raw)//2)
    pack_entries += raw
    pack_entries += struct.pack('<Q', eid)
    pack_entries += struct.pack('<I', 0)

# HashDataHeader (1.4 with compressed flag): magic[7]='HashVer', version[3],
# u16 unk, u32 unk, u32 iter_count, u32 unk, u32 unk, u32 data_size, u32 compressed
hdr = b"HashVer" + b"1.4" + struct.pack('<HIIIII', 0, 0, 1, 0, 0, 0)
hdr += struct.pack('<I', 0)  # compressed = 0
inner = bytes(pack_entries)
enc_blob = encrypt_with_decrypt_key(inner, decrypt_key)
hash_data = hdr + enc_blob

# trailer 0x440: key[32] + hash_data_size u32 at +0x20, key material at
# +0x24 (0x100 bytes), PackHeader at +0x424
trailer = bytearray(0x440)
trailer[0:0x20] = bytes(32)  # unused key field
trailer[0x20:0x24] = struct.pack('<I', len(hash_data))
trailer[0x24:0x124] = KEY_MATERIAL
pack_header = b"FilePackVer3.1" + struct.pack('<H', 0) + struct.pack('<I', 0) + struct.pack('<I', 0)
trailer[0x424:0x440] = pack_header + b'\x00' * (0x1C - len(pack_header))

entry_data_offset = 0  # entry data starts at 0
# akaibu layout: entry records first (from entry_data_offset), payloads
# after them, hash data, then the 0x440 trailer.
out = bytearray()
out += entry_data
out += payloads
out += hash_data
out += trailer
open("qlie3.pack", "wb").write(bytes(out))
print("qlie3.pack:", len(out), "bytes; decrypt_key =", hex(decrypt_key))

# ---- self-verify: decrypt everything back ----
raw = open("qlie3.pack", "rb").read()
tr = raw[-0x440:]
assert tr[0x424:0x434].startswith(b"FilePackVer3.1"), tr[0x424:0x434]
dk = generate_decrypt_key3_1(tr[0x24:0x124])
assert dk == decrypt_key
hds = int.from_bytes(tr[0x20:0x24], 'little')
hash_blob = raw[len(raw)-0x440-hds:len(raw)-0x440]
assert hash_blob[:10] == b"HashVer1.4"
inner_dec = decrypt_with_decrypt_key(hash_blob[len(hdr):], dk)
assert inner_dec == inner, "hash blob mismatch"
# walk PackEntries
pos = 2  # group count u16
names_ids = []
for _ in range(5):
    nl = int.from_bytes(inner_dec[pos:pos+2], 'little') * 2; pos += 2
    nm = inner_dec[pos:pos+nl]; pos += nl
    eid = int.from_bytes(inner_dec[pos:pos+8], 'little'); pos += 8
    pos += 4
    names_ids.append((nm.decode('utf-16-le'), eid))
print("names:", [n for n, _ in names_ids])
# entry data region starts at 0 (records first, payloads after)
ed_off = 0
pos = ed_off
for name, _id in names_ids:
    nl = int.from_bytes(raw[pos:pos+2], 'little') * 2; pos += 2
    nm = raw[pos:pos+nl]; pos += nl
    off = int.from_bytes(raw[pos:pos+8], 'little'); pos += 8
    size = int.from_bytes(raw[pos:pos+4], 'little'); pos += 4
    unp = int.from_bytes(raw[pos:pos+4], 'little'); pos += 4
    is_packed = int.from_bytes(raw[pos:pos+4], 'little'); pos += 4
    method = int.from_bytes(raw[pos:pos+4], 'little'); pos += 4
    pos += 4
    blob = raw[off:off+size]
    if method == 1:
        got = decrypt_key_file3_1(blob, nm, dk)
        assert got == key_file_content, f"{name}: keyfile decrypt failed"
        print(f"{name}: keyfile decrypt OK")
    elif method == 2:
        got = decrypt_file3_1(blob, nm, dk, decrypt_buf)
        assert got == method2_payload, f"{name}: method2 failed"
        print(f"{name}: method2 decrypt OK")
    elif is_packed:
        # 1pc
        assert blob[:4] == b'\x31\x50\x43\xFF'
        print(f"{name}: 1pc packed OK (decoded by rust)")
    else:
        assert blob == plain.get(name, None) or blob == comp_payload, name
        print(f"{name}: plain OK")
print("SELF-VERIFY ALL OK")
