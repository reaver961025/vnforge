#!/usr/bin/env python3
"""Generate free (non-copyrighted) test fixtures for vnforge.

All content is original. Formats follow the real engine specs:
- XP3: kirikiri2 XP3Archive.cpp (11-byte magic, current-version block,
  chunked index (File/info/time/adlr/segm), zlib flag, adler32 adlr).
- RPA: renpy archiver.rpy (RPA-3.0 header, pickle protocol 2 index,
  zlib-compressed, XOR key 0x42424242).
- YPF: akaibu ypf.rs (decrypt name tables, bitwise-NOT names, entry table at 32).
"""
import json, os, pickle, struct, zlib, random

HERE = os.path.dirname(os.path.abspath(__file__))
random.seed(42)

XP3_MAGIC = bytes([0x58, 0x50, 0x33, 0x0D, 0x0A, 0x20, 0x0A, 0x1A, 0x8B, 0x67, 0x01])

def adler32(b):
    return zlib.adler32(b) & 0xFFFFFFFF

def xp3_index_entry(name, protect, size, archive_size, checksum, timestamp, segments):
    info_name = name.encode("utf-16-le")
    info = struct.pack("<IQQH", protect, size, archive_size, len(name)) + info_name
    assert len(info) == 22 + 2 * len(name)
    chunks = b"".join([
        struct.pack("<IQ", 0x6F666E69, len(info)) + info,                      # info
        struct.pack("<IQ", 0x656D6974, 8) + struct.pack("<Q", timestamp),       # time
        struct.pack("<IQ", 0x726C6461, 4) + struct.pack("<I", checksum),        # adlr
        struct.pack("<IQ", 0x6D676573, 28 * len(segments)) +
        b"".join(struct.pack("<IQQQ", f, o, u, c) for f, o, u, c in segments),  # segm
    ])
    return struct.pack("<IQ", 0x656C6946, len(chunks)) + chunks                 # File

def build_xp3(path, version_block):
    files = [
        ("first.ks",
         ";\tコンパイル後に作成された物です\nこんにちは。[voice vo001]\n【選択肢１】\nエフェクト表示。[cg bg01]\n".encode("shift-jis"),
         True),
        ("data/bg.png", bytes(random.randrange(256) for _ in range(128)), False),
        ("readme.txt", "vnforge test fixture\nsecond line\n".encode("ascii"), True),
    ]
    body = b""
    entries = []
    for name, raw, compress in files:
        offset = len(version_block) + len(body)
        stored = zlib.compress(raw) if compress else raw
        entries.append((name, 0, offset, 1 if compress else 0, len(raw), len(stored), adler32(raw)))
        body += stored
    index = b"".join(
        xp3_index_entry(n, p, u, c, a, 1701273600, [(f, o, u, c)])
        for (n, p, o, f, u, c, a) in entries
    )
    comp = zlib.compress(index)
    index_block = struct.pack("<BQQ", 1, len(comp), len(index)) + comp
    index_offset = len(version_block) + len(body)
    out = bytearray(version_block + body + index_block)
    if len(version_block) == 40:
        struct.pack_into("<Q", out, 32, index_offset)
    else:
        struct.pack_into("<Q", out, 0x0B, index_offset)
    with open(path, "wb") as f:
        f.write(bytes(out))

cur = XP3_MAGIC + struct.pack("<QIBQQ", 0x17, 1, 0x80, 0, 0)
assert len(cur) == 40, len(cur)
build_xp3(os.path.join(HERE, "kirikiri.xp3"), cur)
build_xp3(os.path.join(HERE, "kirikiri_old.xp3"), XP3_MAGIC + struct.pack("<Q", 0))

# ---------- RPA ----------
def build_rpa(path):
    KEY = 0x42424242
    files = [
        ("script.rpy",
         "# Ren'Py script (vnforge fixture)\n"
         "define e = Character(\"エレナ\")\n"
         "label start:\n"
         "    e \"おはよう、世界。\"\n"
         "    \"今日もいい天気だね。\"\n"
         "    menu:\n"
         "        \"散歩に行く\":\n"
         "            jump walk\n"
         "        \"家にいる\":\n"
         "            jump home\n".encode("utf-8")),
        ("images/logo.png", bytes(random.randrange(256) for _ in range(64))),
    ]
    body = b""
    index = {}
    for name, data in files:
        body += b"Made with Ren'Py."
        offset = 34 + len(body)
        body += data
        index[name] = [(offset ^ KEY, len(data) ^ KEY, b"")]
    indexoff = 34 + len(body)
    pickled = pickle.dumps(index, 2)
    print("PICKLE-HEX:", pickled.hex())
    out = ("RPA-3.0 %016x %08x\n" % (indexoff, KEY)).encode("ascii")
    with open(path, "wb") as f:
        f.write(out + body + zlib.compress(pickled))

build_rpa(os.path.join(HERE, "renpy.rpa"))

# ---------- YPF ----------
tables = json.load(open(os.path.join(HERE, "ypf_decrypt_tables.json")))
TABLE = tables["481"]
inv = {}
for i in range(256):
    inv[TABLE[~i & 0xFF]] = i

def build_ypf(path):
    files = [
        ("scenario\\first.ybn", True,
         "system.begin();\nこんにちは、世界。\n選択肢：はい / いいえ\n".encode("shift-jis")),
        ("data\\title.png", False, bytes(random.randrange(256) for _ in range(96))),
        ("readme.txt", False,
         "「ゆーりす」の説明。\n二行目のテキスト。\n".encode("shift-jis")),
    ]
    header_size = 32
    ypf_files = []
    for name, compress, raw in files:
        stored = zlib.compress(raw) if compress else raw
        sjis = name.encode("shift-jis")
        enc_name = bytes(b ^ 0xFF for b in sjis)
        s = inv[len(sjis)]  # stored byte satisfying TABLE[!s] == len(sjis)
        entry = struct.pack("<I", 0) + bytes([s]) + enc_name + bytes([0, 1 if compress else 0])
        entry += struct.pack("<II", len(raw), len(stored)) + struct.pack("<Q", 0) + struct.pack("<I", 0)
        ypf_files.append((entry, stored))
    entry_table = b"".join(e for e, _ in ypf_files)
    offset = header_size + len(entry_table)
    patched = b""
    for entry, stored in ypf_files:
        e = bytearray(entry)
        struct.pack_into("<Q", e, len(e) - 12, offset)
        patched += bytes(e)
        offset += len(stored)
    body = b"".join(s for _, s in ypf_files)
    out = struct.pack("<4sIIII", b"YPF\x00", 481, len(ypf_files), len(patched), 0) + b"\x00" * 12
    assert len(out) == 32
    with open(path, "wb") as f:
        f.write(out + patched + body)

build_ypf(os.path.join(HERE, "yuris.ypf"))
print("fixtures written:", sorted(os.listdir(HERE)))
