#!/usr/bin/env python3
"""Generate Famous Writer FWD fixtures (lennylxx/gakuen_handsome).

Free content, formats per code/breakarc.cpp + buildarc.cpp (arc.fwd) and
code/parse.cpp + src_fwd_file_analysis.txt (src.fwd):

arc.fwd : "FmWrARCD" + ver[4] + code u32 + 4 u32 unknown (24-byte header) +
          entry data (first 16 bytes XOR the 16-byte key), then the offset
          table in REVERSE order, count u32, totalsize u32, NUL. Entries are
          unnamed (names live in an external filelist in the reference).
src.fwd : "FmWrSRCD" + ver[4] + marker u32 + u32(1) + 12 zero bytes +
          (0, offset) u32 pairs + 0 terminator + per-file header blocks +
          instruction streams. Strings: opcode INFO {option u32, key u8},
          key = getkey(option, key); tag byte and payload XOR key
          (0x88 = u8 length prefix; 0x89 = u16). Dialogue opcodes
          (0x3980/0xA180/0xA280) carry sub-string arrays (0x88/0x89 runs,
          0x98 = name placeholder). Strings are UTF-8.
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

ARC_KEY = bytes([0xC9, 0x5D, 0x55, 0x36, 0x9C, 0x6D, 0x5E, 0x55,
                 0x23, 0x9C, 0x6E, 0xA0, 0xA1, 0x24, 0x12, 0xA6])


def getkey(option: int, key: int) -> int:
    top = (option >> 24) & 0xFF
    if top == 0x00:
        return key & 0xFF
    if top == 0x01:
        return ((key ^ 0x40) + 0x24) % 0x80
    if top == 0x02:
        return ((key ^ 0x40) + 0x08) % 0x80
    if top == 0x03:
        return ((key ^ 0x40) - 0x14) % 0x80
    if top == 0x04:
        return ((key ^ 0x40) - 0x30) % 0x80
    return 0


def enc_str(payload: bytes, option: int, key: int) -> bytes:
    k = getkey(option, key)
    out = struct.pack("<IB", option, key)
    out += bytes([0x88 ^ k])
    assert len(payload) < 0x100
    out += bytes([len(payload) ^ k])
    out += bytes(b ^ k for b in payload)
    return out


def build_arc():
    entries = [
        b"scripts/scenario blob - free content padding padding" * 2,  # >16 bytes
        b"graphics blob with enough bytes to cross the 16-byte xor window!!",
        b"",  # folder marker (zero size, skipped)
        b"tiny sound entry",
    ]
    out = bytearray(b"FmWrARCD" + b"0163" + struct.pack("<IIIII", 0, 1, 0, 0, 0))
    offsets = []
    for blob in entries:
        # zero-size entries (folder markers) add no data: the next entry
        # shares their offset
        offsets.append(len(out))
        if blob:
            stored = bytes(blob[i] ^ ARC_KEY[i] for i in range(16)) + blob[16:]
            out += stored
    total = len(out)
    # offsets in REVERSE order, then count, totalsize, NUL
    for off in reversed(offsets):
        out += struct.pack("<I", off)
    out += struct.pack("<II", len(entries), total)
    out += b"\x00"
    with open(os.path.join(OUT, "famouswriter.fwd"), "wb") as f:
        f.write(bytes(out))
    print("famouswriter.fwd", len(out), "bytes")


def build_src():
    # File-header block for "setting.txt" (u32 count-ish + name, XOR 0x10).
    def file_block(name: str, key: int) -> bytes:
        nb = name.encode("ascii")
        return struct.pack("<I", 1) + b"\x00\x10" + b"\x10" * 4 + bytes(
            b ^ key for b in nb
        ) + b"\x00"

    setting = b""
    # *Game.Title (0xC000, group A, editable setting string)
    setting += struct.pack("<H", 0xC000) + enc_str("学園ハンサムもどき".encode("utf-8"), 0, 0x14)
    # *Game.Author (0xC001)
    setting += struct.pack("<H", 0xC001) + enc_str("テスト作者".encode("utf-8"), 0, 0x17)
    # chapter (0x2F00, group C: consumed but not exported)
    setting += struct.pack("<H", 0x2F00) + enc_str("第一章".encode("utf-8"), 0, 0x0F)
    # a group-E unknown opcode: INFO + len bytes XOR info.key
    setting += struct.pack("<H", 0x3918) + struct.pack("<IB", 0, 4) + bytes([1 ^ 4, 2 ^ 4, 3 ^ 4, 4 ^ 4])
    # group F (0x1010): 1 byte operand 0x10
    setting += struct.pack("<H", 0x1010) + b"\x10"

    # Scenario stream: dialogue opcode 0x3980 with sub-string array.
    def dialogue(subs: list) -> bytes:
        payload = bytearray()
        for kind, data in subs:
            if kind == "str":
                payload += b"\x88" + bytes([len(data)]) + data
            elif kind == "nl":
                payload += b"\x89" + struct.pack("<H", len(data)) + data
            elif kind == "name":
                payload += b"\x98" + bytes([data])  # 1=LASTNAME 4=FIRSTNAME
        # outer: INFO + tag 0x88 + u8 len + payload (all XOR key)
        option, key = 0, 0x2B
        k = getkey(option, key)
        out = struct.pack("<H", 0x3980) + struct.pack("<IB", option, key)
        out += bytes([0x88 ^ k, len(payload) ^ k])
        out += bytes(b ^ k for b in payload)
        return out

    scenario = b""
    scenario += dialogue([
        ("str", "これは".encode("utf-8")),
        ("str", "フェイマスライターの".encode("utf-8")),
        ("name", 4),
        ("str", "テストダイアログです。".encode("utf-8")),
    ])
    scenario += dialogue([
        ("str", "二行目：".encode("utf-8")),
        ("nl", "長い文は 0x89 プレフィックス。".encode("utf-8")),
    ])
    scenario += struct.pack("<H", 0x1000)  # END FILE

    header = b"FmWrSRCD" + b"0302" + struct.pack("<I", 0xFC64342C) + struct.pack("<I", 1) + b"\x00" * 12
    blocks = [file_block("setting.txt", 0x10), setting, file_block("scenario.txt", 0x0F), scenario]
    # offset table: (0, offset) pairs + terminator; offsets point at blocks
    offsets = []
    pos = len(header)
    # table size: (0, offset) pairs + a (0, 0) terminator pair
    n = len(blocks)
    table_size = 8 * n + 8
    pos = len(header) + table_size
    for b in blocks:
        offsets.append(pos)
        pos += len(b)
    # (0, offset) pairs + a (0, 0) terminator pair
    table = b"".join(struct.pack("<II", 0, off) for off in offsets) + struct.pack("<II", 0, 0)
    out = header + table + b"".join(blocks)
    with open(os.path.join(OUT, "src.fwd"), "wb") as f:
        f.write(bytes(out))
    print("src.fwd", len(out), "bytes")


if __name__ == "__main__":
    build_arc()
    build_src()
