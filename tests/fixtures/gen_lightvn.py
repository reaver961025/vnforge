#!/usr/bin/env python3
"""Light.vn engine fixtures: `.vndat` (ZIP container) and `.mcdat`.

Port of bungaku-moe/LightvnTools `LightvnTools.cs` (GPL-3 reference;
the format facts and the published XOR key — originally from
morkt/GARbro issue #440 — are used with original code here):

* `.vndat` is a ZIP file. Old games: traditional PKWARE ZipCrypto with
  the password `d6c5fKI3GgBWpZF3Tz6ia3kF0`. New games: a plain ZIP
  whose member payloads are XOR-scrambled by `XOR()`:
    len < 100: whole buffer ^ REVERSED_KEY[i % 25]
    else:      first 100 bytes ^ KEY[i % 25], last 99 bytes ^
               REVERSED_KEY[i % 25]
  (KEY = the password string above; note the tool applies the SAME
  function to encrypt and decrypt, so files with 100..198 bytes are
  only self-inverse outside the overlap — ported as-is.)
* `.mcdat` is a bare file scrambled with the same `XOR()`.

Free content. `lightvn.dat` = new layout (3 members covering the three
XOR branches); `lightvn_old.dat` = ZipCrypto layout; `lightvn.mcdat` =
bare scrambled file.
"""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

KEY = b"d6c5fKI3GgBWpZF3Tz6ia3kF0"
REVERSED_KEY = KEY[::-1]

def xor_scramble(data: bytes) -> bytes:
    buf = bytearray(data)
    if len(buf) < 100:
        for i in range(len(buf)):
            buf[i] ^= REVERSED_KEY[i % len(KEY)]
    else:
        for i in range(100):
            buf[i] ^= KEY[i % len(KEY)]
        for i in range(99):
            buf[len(buf) - 99 + i] ^= REVERSED_KEY[i % len(KEY)]
    return bytes(buf)

# ------------------------------------------------------------- ZipCrypto

def crc32_table():
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (0xEDB88320 ^ (c >> 1)) if (c & 1) else (c >> 1)
        table.append(c)
    return table

CRC_TABLE = crc32_table()

def _crc32(data, crc=0):
    crc ^= 0xFFFFFFFF
    for b in data:
        crc = CRC_TABLE[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF

def _crc32_update(crc, byte):
    """CRC32(c, b) = table[(c ^ b) & 0xff] ^ (c >> 8) — Info-ZIP crypt.c."""
    return CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)

def zcrc(data):
    return zlib.crc32(data) & 0xFFFFFFFF

def zipcrypto_keys(password: bytes):
    return [0x12345678, 0x23456789, 0x34567890]

def zipcrypto_update(keys, byte):
    """PKWARE update_keys (as in CPython zipfile._ZipDecrypter: key2 is
    fed the MOST SIGNIFICANT byte of the updated key1)."""
    keys[0] = _crc32_update(keys[0], byte) & 0xFFFFFFFF
    keys[1] = (keys[1] + (keys[0] & 0xFF)) & 0xFFFFFFFF
    keys[1] = (keys[1] * 0x08088405 + 1) & 0xFFFFFFFF
    keys[2] = _crc32_update(keys[2], (keys[1] >> 24) & 0xFF) & 0xFFFFFFFF

def zipcrypto_init(password: bytes):
    keys = zipcrypto_keys(password)
    for b in password:
        zipcrypto_update(keys, b)
    return keys

def zipcrypto_byte(keys) -> int:
    temp = (keys[2] | 2) & 0xFFFF
    return ((temp * (temp ^ 1)) >> 8) & 0xFF

def zipcrypto_encrypt(password: bytes, plain: bytes, check_byte: int) -> bytes:
    keys = zipcrypto_init(password)
    header = bytes(11) + bytes([check_byte])
    out = bytearray()
    for b in header:
        out.append(b ^ zipcrypto_byte(keys))
        zipcrypto_update(keys, b)
    for b in plain:
        out.append(b ^ zipcrypto_byte(keys))
        zipcrypto_update(keys, b)
    return bytes(out)

# ----------------------------------------------------------- zip writer

def dos_time():
    # fixed timestamp for determinism (2024-01-01 00:00:00)
    return (2024 - 1980) << 9 | 1 << 5 | 1, 0

def build_zip(members, password=None):
    """members: [(name, payload, scramble: bool)] — deflate compressed."""
    local_parts = []
    central = bytearray()
    out = bytearray()
    n = 0
    for name, payload, scramble in members:
        if scramble:
            payload = xor_scramble(payload)
        comp = zlib.compressobj(6, zlib.DEFLATED, -15)
        stream = comp.compress(payload) + comp.flush()
        crc = zcrc(payload)
        date, time_ = dos_time()
        enc = password is not None
        stored = zipcrypto_encrypt(password, stream, (crc >> 24) & 0xFF) if enc else stream
        method = 8
        flags = 0x0800 | (1 if enc else 0)  # UTF-8 names
        extra = b""
        name_b = name.encode("utf-8")
        local = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, flags, method, time_, date,
            crc, len(stored), len(payload), len(name_b), len(extra),
        ) + name_b + extra
        offset = len(out)
        out += local + stored
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, flags, method, time_, date,
            crc, len(stored), len(payload), len(name_b), len(extra), 0,
            0, 0, 3, offset,
        ) + name_b
        n += 1
    cd_offset = len(out)
    out += central
    out += struct.pack(
        "<IHHHHIIH", 0x06054B50, 0, 0, n, n, len(central), cd_offset, 0,
    )
    return bytes(out)

def build():
    script = "// Light.vn free-content script\nprint(\"Hello World\");\n".encode("utf-8")
    tiny = b"tiny-payload-98-bytes ".ljust(97, b"!")[:97]  # < 100 branch
    long_payload = bytes(range(256)) * 4  # >= 199 branch
    new_fmt = build_zip(
        [
            ("script.txt", script, True),
            ("tiny.bin", tiny, True),
            ("long.bin", long_payload, True),
        ]
    )
    with open(os.path.join(OUT, "lightvn.dat"), "wb") as f:
        f.write(new_fmt)
    print("lightvn.dat", len(new_fmt), "bytes (new layout: plain zip + XOR members)")

    old_fmt = build_zip(
        [("script.txt", script, False), ("data.bin", b"OLDFORMAT-BLOB" * 8, False)],
        password=KEY,
    )
    with open(os.path.join(OUT, "lightvn_old.dat"), "wb") as f:
        f.write(old_fmt)
    print("lightvn_old.dat", len(old_fmt), "bytes (ZipCrypto layout)")

    mcdat = xor_scramble(b"LIGHTVN-MCDAT-MEDIA-PLACEHOLDER" * 8)
    with open(os.path.join(OUT, "lightvn.mcdat"), "wb") as f:
        f.write(mcdat)
    print("lightvn.mcdat", len(mcdat), "bytes")

if __name__ == "__main__":
    build()
