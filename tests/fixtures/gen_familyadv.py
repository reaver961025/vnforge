#!/usr/bin/env python3
"""Generate FamilyAdvSystem CSAF fixtures (akiWagashi/CSAF_Tool, MIT).

Two files, free content:
- familyadv.csaf       : DataEncrypt variant (AES-256-CBC chunked)
- familyadv_plain.csaf : unencrypted variant

Layout (Csaf.cs):
  "CSAF" + flags u32 (0x10000 archive; | 0x80000000 encrypted) + entry_count
  u32 + catalog_size u32 + MD5[16] + info section (padded to
  ((count*24 + 0x1F) & ~0xFFF) + 0xFE0) + entry-name section
  (UTF-16LE C-strings, +8 unknown bytes after each NUL).
  Info entry: 16 unknown bytes + start_chunk i32 + size i32.
  Entry data lives at absolute `chunk << 12`, chunk-granular; encrypted
  archives decrypt each 0x1000 chunk with an AES-256-CBC key derived from
  the CSAF_Tool DefaultKey + the global chunk index, IV "FamilyAdvSystem ".
"""
import hashlib
import os
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

DEFAULT_KEY = bytes([
    0x60, 0x21, 0x7D, 0xC6, 0x5E, 0x7B, 0x5D, 0x67, 0xA6, 0x51, 0xEA, 0x9B, 0x30, 0x54, 0xEA, 0x36,
    0x0C, 0xD5, 0x62, 0x6E, 0xFA, 0xB8, 0x68, 0x6C, 0xD5, 0x87, 0xE7, 0x7B, 0x9C, 0xA3, 0x92, 0x40,
])
IV = b"FamilyAdvSystem "


def rotl8(x: int, n: int) -> int:
    n %= 8
    return ((x << n) | (x >> (8 - n))) & 0xFF if n else x


def chunk_key(chunk_index: int) -> bytes:
    start = (chunk_index >> 3) % 16
    key = bytearray(32)
    for half in (0, 1):
        base = DEFAULT_KEY[16 * half:16 * half + 16]
        k = bytes(rotl8(base[(start + i) % 16], chunk_index) for i in range(16))
        key[16 * half:16 * half + 16] = hashlib.md5(k).digest()
    return bytes(key)


def crypt_chunk(chunk: bytes, chunk_index: int) -> bytes:
    """AES-256-CBC with zero padding (encrypt direction)."""
    padded = chunk + b"\x00" * ((-len(chunk)) % 16)
    enc = Cipher(algorithms.AES(chunk_key(chunk_index)), modes.CBC(IV)).encryptor()
    return enc.update(padded) + enc.finalize()


def build(encrypted: bool, path: str):
    entries = [
        ("bg/ev01.png", b"\x89PNGfake-image-data" * 20),   # 420 bytes
        ("script/scn01.bin", b"scenario-bytes-" * 40),      # 600 bytes
        ("snd/bgm01.adp", b"adp-audio-payload" * 100),      # 1500 bytes -> 2 chunks
    ]
    count = len(entries)
    info_section_size = ((count * 24 + 0x1F) & ~0xFFF) + 0xFE0

    names = bytearray()
    for name, _ in entries:
        nb = name.encode("utf-16-le") + b"\x00\x00" + b"\x00" * 8
        names += nb
    # The CBC-encrypted name section must be block-aligned; the parser reads
    # exactly `count` names, so zero padding is inert.
    names += b"\x00" * ((-len(names)) % 16)
    catalog_size = len(names)

    # Lay out data at chunk-aligned offsets after the catalog.
    catalog_end = 32 + info_section_size + catalog_size  # 32 = hdr+md5+counts
    next_chunk = (catalog_end + 0xFFF) // 0x1000
    infos = []
    data_chunks = {}  # chunk_index -> plaintext
    for name, blob in entries:
        start = next_chunk
        pad = (-len(blob)) % 0x1000
        blob_padded = blob + b"\x00" * pad
        for i in range(len(blob_padded) // 0x1000):
            data_chunks[start + i] = blob_padded[i * 0x1000:(i + 1) * 0x1000]
        next_chunk += len(blob_padded) // 0x1000
        infos.append((start, len(blob)))

    info = bytearray()
    for start, size in infos:
        info += b"\x00" * 16 + struct.pack("<ii", start, size)
    info += b"\x00" * (info_section_size - len(info))

    flags = 0x10000 | (0x80000000 if encrypted else 0)
    md5 = hashlib.md5(bytes(info) + bytes(names)).digest()
    out = bytearray()
    out += b"CSAF" + struct.pack("<III", flags, count, catalog_size)
    out += md5
    out += info
    out += crypt_chunk(names, 0) if encrypted else names
    assert len(out) == catalog_end
    out += b"\x00" * (next_chunk * 0x1000 - len(out))
    for idx, blob in sorted(data_chunks.items()):
        chunk = crypt_chunk(blob, idx) if encrypted else blob
        out[idx * 0x1000:idx * 0x1000 + 0x1000] = chunk

    with open(os.path.join(OUT, path), "wb") as f:
        f.write(bytes(out))
    print(path, len(out), "bytes", "encrypted" if encrypted else "plain")


if __name__ == "__main__":
    build(True, "familyadv.csaf")
    build(False, "familyadv_plain.csaf")
