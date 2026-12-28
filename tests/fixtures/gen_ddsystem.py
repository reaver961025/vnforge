#!/usr/bin/env python3
"""Generate DDSystem DDP2/DDP3 fixtures (Cosetto/DDSystem ddp.py).

All content free. Two archives:
- ddsystem_ddp2.dat : DDP2 (unnamed entries) with an encrypted HXB script,
  one DDP-LZSS compressed entry and one raw entry.
- ddsystem_ddp3.dat : DDP3 (named entries, single pack) with an encrypted
  HXB script + raw entries.

The DDP compressor is the reference implementation (ddsystem_ref.py,
verbatim from Cosetto/DDSystem ddp.py) so the fixture exercises the real
compressed form.

HXB script layout (hxb.py): "DDSxHXB\\0" + u24be length at 8..10 + 5 unknown
bytes + instructions from 0x10, XOR-encrypted from 0x10 up to the length
with a key derived from the length (ddp.py hxb_crypto). Instruction stream:
`03 0D <sid> FF` script-call + arg list (`01 00 <sjis> 00` items, FF
separated, 00 terminated); sid 0x35 = dialogue [voice, name, msg],
0x36 = choices, 0x32 = name set. Op 0x26 carries a 3-byte BE pointer
(relocation test).
"""
import os
import struct

import ddsystem_ref

OUT = os.path.dirname(os.path.abspath(__file__)) or "."
sjis = lambda s: s.encode("shift-jis")


def hxb_key(seed: int) -> bytes:
    key = (((seed << 5) ^ 0xA5) * (seed + 0x6F349)) ^ 0x34A9B129
    key &= 0xFFFFFFFF
    return struct.pack("<I", key)


def hxb_crypto(data: bytearray) -> bytearray:
    """ddp.py hxb_crypto (symmetric)."""
    if len(data) < 0x10:
        return data
    seed = (data[8] << 16) | (data[9] << 8) | data[10]
    key_bits = hxb_key(seed)
    limit = min(len(data), seed)
    for i in range(0x10, limit):
        data[i] ^= key_bits[i % 4]
    return data


def build_hxb() -> bytes:
    body = bytearray()
    # call 0x32: name set ("春日")
    body += bytes([0x03, 0x0D, 0x32, 0xFF])
    body += bytes([0x01, 0x00]) + sjis("春日") + b"\x00"
    body += b"\x00"
    # call 0x35: dialogue [voice(0x80-prefixed, skipped), name, message]
    body += bytes([0x03, 0x0D, 0x35, 0xFF])
    body += bytes([0x01, 0x80]) + b"v_0001" + b"\x00"
    body += b"\xFF" + bytes([0x01, 0x00]) + sjis("春日") + b"\x00"
    body += b"\xFF" + bytes([0x01, 0x00]) + sjis("DDシステムのテストセリフです。") + b"\x00"
    body += b"\x00"
    # call 0x36: two choices
    body += bytes([0x03, 0x0D, 0x36, 0xFF])
    body += bytes([0x01, 0x00]) + sjis("はい") + b"\x00"
    body += b"\xFF" + bytes([0x01, 0x00]) + sjis("いいえ") + b"\x00"
    body += b"\x00"
    # op 0x26: fmt 0x41 -> exp + 3-byte BE pointer at the first instruction
    body += bytes([0x26, 0xFF]) + struct.pack(">I", 0x10)[1:]
    # unknown ops (skipped one byte at a time by the walker)
    body += bytes([0xAB, 0xCD])

    script = bytearray(b"DDSxHXB\x00" + b"\x00" * 8)
    script += body
    total = len(script)
    script[8:11] = struct.pack(">I", total)[1:]
    assert len(script) == total
    return bytes(hxb_crypto(script))


def sniff_ext(data: bytes) -> str:
    if len(data) >= 8 and data[:7] in (b"DDWuHXB", b"DDSxHXB"):
        return ".hxb"
    if data.startswith(b"BM"):
        return ".bmp"
    if data.startswith(b"\x89PNG"):
        return ".png"
    if len(data) >= 3 and data[:2] == b"\x00\x00" and data[2] in (0x0A, 0x02):
        return ".tga"
    return ".bin"


def build_ddp2():
    hxb = build_hxb()
    plain = b"DDSystem raw resource blob - free content " * 3
    compressible = bytes(range(256)) * 8  # highly repetitive -> compresses
    compressed = ddsystem_ref.ddp_compress(compressible)

    entries = [
        (hxb, 0),                       # (data, comprlen or 0 for raw)
        (compressed, len(compressed)),
        (plain, 0),
    ]
    num = len(entries)
    header_size = 0x20
    file_offset_start = header_size + 16 * num
    out = bytearray(b"DDP2" + struct.pack("<II", num, file_offset_start))
    out += b"\x00" * (0x20 - len(out))
    stored = []
    for data, comprlen in entries:
        stored.append((data, comprlen))
    offsets = []
    pos = file_offset_start
    for data, comprlen in stored:
        offsets.append(pos)
        pos += len(data)
    for (data, comprlen), off in zip(stored, offsets):
        uncomprlen = len(compressible) if comprlen else len(data)
        out += struct.pack("<IIII", off, uncomprlen, comprlen, 0)
    for data, _ in stored:
        out += data
    out += struct.pack("<I", len(out) + 4)
    with open(os.path.join(OUT, "ddsystem_ddp2.dat"), "wb") as f:
        f.write(bytes(out))
    print("ddsystem_ddp2.dat", len(out), "bytes; hxb entry name 00000000.hxb")


def build_ddp3():
    hxb = build_hxb()
    entries = [
        ("script01", hxb, 0),
        ("ev01", b"BM\x36\x00\x00\x00fake-bitmap", 0),
        ("bgm01", b"\x00\x00\x0araw-audio-ish-payload" * 2, 0),
    ]
    findex = bytearray()
    pack_size = 0
    for name, _data, _c in entries:
        nb = sjis(name) + b"\x00"
        entry_len = 17 + len(nb)
        pack_size += entry_len
    num_blocks = 1
    pack_offset = 0x20 + 8 * num_blocks
    file_offset_start = (pack_offset + pack_size + 15) & ~15

    out = bytearray(b"DDP3" + struct.pack("<II", num_blocks, file_offset_start))
    out += b"\x00" * (0x20 - len(out))
    out += struct.pack("<II", pack_size, pack_offset)
    # data first (offsets absolute), then the findex at pack_offset
    data = bytearray()
    metas = []
    for name, blob, comprlen in entries:
        metas.append((sjis(name) + b"\x00", file_offset_start + len(data), len(blob), comprlen))
        data += blob
    # pad from end of findex to file_offset_start
    findex_end = pack_offset + pack_size
    pad = b"\x00" * (file_offset_start - findex_end)
    out += data
    # write findex at pack_offset (we built data first; assemble manually)
    out = bytearray(b"DDP3" + struct.pack("<II", num_blocks, file_offset_start))
    out += b"\x00" * (0x20 - len(out))
    out += struct.pack("<II", pack_size, pack_offset)
    idx = bytearray()
    for nb, off, size, comprlen in metas:
        entry_len = 17 + len(nb)
        idx += struct.pack("<B", entry_len)
        idx += struct.pack("<III", off, size, comprlen)
        idx += struct.pack("<I", 0)
        idx += nb
    assert len(idx) == pack_size
    out += idx + pad + data
    out += struct.pack("<I", len(out) + 4)
    with open(os.path.join(OUT, "ddsystem_ddp3.dat"), "wb") as f:
        f.write(bytes(out))
    print("ddsystem_ddp3.dat", len(out), "bytes")


if __name__ == "__main__":
    build_ddp2()
    build_ddp3()
