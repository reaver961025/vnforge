#!/usr/bin/env python3
"""Tier-2 batch-1 fixtures: Edoire, C,system, EAGLS, AIL, WildBug, Whale,
Minato Soft, Minori, NeXAS, LucaSystem — generated from public reference
implementations (all free content)."""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def sjis(s): return s.encode("shift-jis", errors="replace")
def le32(v): return struct.pack("<I", v)
def le64(v): return struct.pack("<Q", v)

# ---------------------------------------------------------------- Edoire
# EdoireTools ArchiveTool/ArchiveFile.cs: @ARCH000 + 0x0E + timestamp, data,
# index (count, name shortstr, position i64, length i64, 0x4E, path
# shortstr), trailing i64 index position.
def build_edoire():
    def short_string(s):
        b = s.encode("utf-8")
        return bytes([len(b)]) + b
    entries = [
        # (name, path, blob) — payloads must start with "UnityFS" (7 bytes)
        ("bg01", "", b"UnityFS\x00\x00\x01payload-A"),
        ("s01", "/data/scenario", b"UnityFS\xf0\x9f\x92\xadscenario-blob"),
    ]
    # Reference Create() sorts by name (FileNameComparer natural order).
    entries.sort(key=lambda e: e[0])
    header = b"@ARCH000" + bytes([0x0E]) + b"20260101000000"
    out = bytearray(header)
    positions = []
    for name, _path, blob in entries:
        positions.append(len(out))
        out += blob
    index_pos = len(out)
    out += le32(len(entries))
    for (name, path, blob), pos in zip(entries, positions):
        out += short_string(name)
        out += le64(pos)
        out += le64(len(blob))
        out += bytes([0x4E])
        out += short_string(path)
    out += le64(index_pos)
    with open(os.path.join(OUT, "edoire.arc"), "wb") as f:
        f.write(bytes(out))
    print("edoire.arc", len(out), "bytes")



# ---------------------------------------------------------------- C,system
# CSystemTools (arcusmaximus, MIT): Arc01.dat index (BCD sizes + Okumura
# LZSS LSB-first), Arc04.dat content. Entries: version, id, sizes, offset,
# type, subtype, -1, [content index when version > 0x16].
def csys_lzss_pack(data):
    """Greedy compressor matching LzssStream.cs (LSB-first flags, N=4096,
    FILL=0, F=18, THRESHOLD=2 -> count = nibble + 3, absolute ring pos)."""
    N, F, TH = 0x1000, 18, 2
    frame = bytearray(N)
    r = N - F
    out = bytearray()
    i = 0
    flags = 0
    flag_count = 0
    flag_pos = len(out)
    out.append(0)
    while i < len(data):
        best_len = 0
        best_pos = 0
        if i + TH + 1 <= len(data):
            max_len = min(F - 1, len(data) - i)
            # Search ring positions whose span never touches the write
            # head r (crossing r reads bytes the copy itself writes —
            # the classic LZSS self-overlap trap).
            for start in range(N):
                if start == r:
                    continue
                # span limit: distance forward from start until r
                dist = (r - start) % N
                if dist == 0:
                    continue
                limit = min(max_len, dist, F - 1)
                l = 0
                while l < limit and frame[(start + l) & (N - 1)] == data[i + l]:
                    l += 1
                if l > best_len + TH:
                    best_len = l - TH - 1
                    best_pos = start
        if best_len > 0:
            nibble = best_len if best_len < 15 else 15
            flags |= 0 << flag_count
            flag_count += 1
            out.append(best_pos & 0xFF)
            out.append(((best_pos >> 8) << 4) | (nibble & 0x0F))
            for k in range(nibble + TH + 1):
                if i >= len(data):
                    break
                frame[r] = data[i]
                i += 1
                r = (r + 1) & (N - 1)
        else:
            flags |= 1 << flag_count
            flag_count += 1
            out.append(data[i])
            frame[r] = data[i]
            i += 1
            r = (r + 1) & (N - 1)
        if flag_count == 8:
            out[flag_pos] = flags & 0xFF
            flag_count = 0
            flags = 0
            flag_pos = len(out)
            out.append(0)
    if flag_count > 0:
        out[flag_pos] = flags & 0xFF
    else:
        out.pop()
    return bytes(out)

def csys_bcd_write(value):
    v = max(0, value)
    digits = [0] * 8
    for i in range(7, -1, -1):
        rem = v % 10
        digits[i] = (rem ^ 0x7F) if rem else 0xFF
        v //= 10
    return bytes(digits)

def csys_shs_script(strings):
    """SHSysSC script (VNTranslationTools ShSystemDisassembler.cs):
    header + one script-call 0x33 (literal id, 5-arg list whose arg 4 is a
    string literal) per string."""
    import struct as st
    body = bytearray()
    # opcode 0x03 script call: literal expression 0x33 then a list
    body.append(0x03)
    # literal expression: tag (op 0, idx 13 = u8 literal), value 0x33, 0xFF
    body.append((0 << 4) | 13)
    body.append(0x33)
    body.append(0xFF)
    # list of 5 values, arg 4 = string literal (type 1), then terminator 0
    body.append(2)   # expression (type 2)
    body.append(0xFF)
    body.append(2)
    body.append(0xFF)
    body.append(2)
    body.append(0xFF)
    body.append(2)
    body.append(0xFF)
    body.append(1)   # string literal
    for ch in strings.encode("shift-jis"):
        body.append(ch)
    body.append(0)   # NUL terminator
    body.append(0)   # list terminator
    # opcode 0xFF (no operands) as a final instruction
    body.append(0xFF)
    size = 8 + 3 + 1 + 4 + len(body)
    out = bytearray(b"SHSysSC\x00")
    out.append((size >> 16) & 0xFF)
    out.append((size >> 8) & 0xFF)
    out.append(size & 0xFF)
    out.append(0)        # hasSourceInfo = 0
    out += b"\x00" * 4  # reserved
    out += body
    assert len(out) == size, (len(out), size)
    return bytes(out)

def build_csystem():
    # SHSysSC strings carry the two-byte \\n escape (the engine's line
    # break inside a z-string, per VNTranslationTools).
    a0 = csys_shs_script("主人公\\nこれはテストメッセージです。")
    a0b = csys_shs_script("タイトル\\n二つ目のメッセージ。")
    raw2 = b"raw-payload-2\x00tail"
    text3 = "compressed-text\x00セカンドのテキスト、圧縮されました。".encode("shift-jis")
    # type e0 -> LZSS-compressed payload
    comp3 = csys_lzss_pack(text3)
    entries = [
        # (id, type, subtype, payload, compressed_type)
        (1, ord('a'), ord('0'), a0, False),
        (2, ord('e'), ord('0'), raw2, True),
        (3, ord('c'), ord('0'), text3, True),
        (4, ord('a'), ord('0'), a0b, False),
    ]
    version = 23  # > 0x16: entry has the content-archive-index byte
    # content file layout
    content = bytearray()
    records = []
    for id_, kind, sub, payload, comp in entries:
        stored = csys_lzss_pack(payload) if comp else payload
        offset = len(content)
        content += stored
        rec = struct.pack("<iiiii", version, id_, len(payload), len(stored), offset)
        rec += bytes([kind, sub])
        rec += struct.pack("<i", -1)
        rec += bytes([0])  # content archive index 0
        records.append(rec)
    raw_index = b"".join(records)
    comp_index = csys_lzss_pack(raw_index)
    index = csys_bcd_write(len(raw_index)) + csys_bcd_write(len(comp_index)) + comp_index
    with open(os.path.join(OUT, "Arc01.dat"), "wb") as f:
        f.write(index)
    with open(os.path.join(OUT, "Arc04.dat"), "wb") as f:
        f.write(bytes(content))
    print("Arc01.dat", len(index), "bytes; Arc04.dat", len(content), "bytes")


# ---------------------------------------------------------------- EAGLS
# vagmr/Eagls_engine_tool (MIT): IDX = encrypted 28-byte slot table (10000
# slots) + plaintext u32 seed; cipher = XOR with INDEX_KEY[msvc_rand % 46]
# per byte. Offsets carry base 5963. DAT scripts: 3600-byte header (100
# label records) + body with every-other-byte XOR (EAGLS_SYSTEM, msvc rand
# seeded by the last byte, sign-extended) + NUL + seed byte.
EAGLS_INDEX_KEY = b"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/-@:^[]"
EAGLS_DAT_KEY = b"EAGLS_SYSTEM"

class MsvcRand:
    def __init__(self, seed):
        self.state = seed & 0xFFFFFFFF
    def next(self):
        self.state = (self.state * 214013 + 2531011) & 0xFFFFFFFF
        return (self.state >> 16) & 0x7FFF

def eagls_dat_body_xor(data, seed):
    signed = seed - 256 if seed >= 128 else seed
    r = MsvcRand(signed & 0xFFFFFFFF)
    i = 3600
    while i + 1 < len(data):
        data[i] ^= EAGLS_DAT_KEY[r.next() % 12]
        i += 2

def build_eagls():
    # scenario.dat: header with 2 labels pointing at body text, then the
    # body '#主人公\r\n&1「こんにちは、世界。」\0' + seed byte.
    labels = [(0, "start", 0), (1, "end", 34)]
    body = ('#主人公\r\n&1"こんにちは、世界。"\n&2"二行目のテキスト。"\n').encode("shift-jis") + b"\x00"
    dat = bytearray(b"\x00" * 3600)
    for slot, name, off in labels:
        rec = bytearray(36)
        nb = name.encode("ascii")
        rec[:len(nb)] = nb
        struct.pack_into("<I", rec, 32, off)
        dat[slot * 36:(slot + 1) * 36] = rec
    dat += body
    seed = 0x5A
    dat.append(seed)
    eagls_dat_body_xor(dat, seed)
    title_gr = b"\x47\x52" + b"\x00" * 14   # fake GR blob (opaque payload)
    data_blob = bytes(range(32))
    entries = [
        ("scenario.dat", bytes(dat)),
        ("title.gr", title_gr),
        ("data.bin", data_blob),
    ]
    pak = bytearray()
    table = bytearray(28 * 10000)
    for (name, blob), slot in zip(entries, range(len(entries))):
        off = len(pak) + 5963
        rec = bytearray(28)
        nb = name.encode("ascii")
        rec[:len(nb)] = nb
        struct.pack_into("<I", rec, 20, off)
        struct.pack_into("<I", rec, 24, len(blob))
        table[slot * 28:(slot + 1) * 28] = rec
        pak += blob
    seed = 0x1234
    r = MsvcRand(seed)
    for i in range(len(table)):
        table[i] ^= EAGLS_INDEX_KEY[r.next() % 46]
    idx = bytes(table) + struct.pack("<I", seed)
    with open(os.path.join(OUT, "game.idx"), "wb") as f:
        f.write(idx)
    with open(os.path.join(OUT, "game.pak"), "wb") as f:
        f.write(bytes(pak))
    print("game.idx", len(idx), "bytes; game.pak", len(pak), "bytes")


# ---------------------------------------------------------------- AIL
# crskycode/AIL_Tools Arc.cs: count + length table + entries (u16 flags,
# u32 original length, payload). LZSS = Okumura with 0x20 fill.
def ail_lzss_pack(data):
    N, F, TH = 0x1000, 18, 2
    frame = bytearray([0x20] * N)
    r = N - F
    out = bytearray()
    i = 0
    flags = 0
    flag_count = 0
    flag_pos = len(out)
    out.append(0)
    while i < len(data):
        best_len = 0
        best_pos = 0
        if i + TH + 1 <= len(data):
            max_len = min(F - 1, len(data) - i)
            for start in range(N):
                if start == r:
                    continue
                dist = (r - start) % N
                if dist == 0:
                    continue
                limit = min(max_len, dist, F - 1)
                l = 0
                while l < limit and frame[(start + l) & (N - 1)] == data[i + l]:
                    l += 1
                if l > best_len + TH:
                    best_len = l - TH - 1
                    best_pos = start
        if best_len > 0:
            nibble = min(best_len, 15)
            flags |= 0 << flag_count
            flag_count += 1
            out.append(best_pos & 0xFF)
            out.append(((best_pos >> 8) << 4) | nibble)
            for k in range(nibble + TH + 1):
                if i >= len(data):
                    break
                frame[r] = data[i]
                i += 1
                r = (r + 1) & (N - 1)
        else:
            flags |= 1 << flag_count
            flag_count += 1
            out.append(data[i])
            frame[r] = data[i]
            i += 1
            r = (r + 1) & (N - 1)
        if flag_count == 8:
            out[flag_pos] = flags & 0xFF
            flag_count = 0
            flags = 0
            flag_pos = len(out)
            out.append(0)
    if flag_count > 0:
        out[flag_pos] = flags & 0xFF
    else:
        out.pop()
    return bytes(out)

def build_ail():
    plain = "AIL plain payload.\n".encode("shift-jis")
    compressible = ("圧縮されたテキスト、長い繰り返し。" * 3).encode("shift-jis")
    entries = [
        bytes([0, 0]) + struct.pack("<I", len(plain)) + plain,          # raw
        bytes([1, 0]) + struct.pack("<I", len(compressible)) + ail_lzss_pack(compressible),
        b"",                                                             # empty
    ]
    out = struct.pack("<I", len(entries)) + b"".join(struct.pack("<I", len(e)) for e in entries)
    out += b"".join(entries)
    with open(os.path.join(OUT, "ail.dat"), "wb") as f:
        f.write(out)
    print("ail.dat", len(out), "bytes")


# ---------------------------------------------------------------- WildBug
# crskycode/WildBugTools Arc.cs (ARCFORM4) + Script.cs (WBUG_SCN v2.0).
def sjis_bytes(s):
    return s.encode("shift-jis", errors="replace")

def wb_hash(text):
    h = 0
    for b in sjis_bytes(text):
        h = (h + b) & 0xFF
    return h

def wb_scn_script(strings):
    """WBUG_SCN v2.0: header at 0x10, labels, commands (36 bytes each) with
    packed args, constant strings. One command with one string-ref arg."""
    header_size = 0x10 + 48
    # constant strings region (4-aligned entries)
    str_region = bytearray()
    str_offsets = []
    for s in strings:
        str_offsets.append(len(str_region))
        str_region += sjis_bytes(s) + b"\x00"
        while len(str_region) & 3:
            str_region.append(0)
    # commands: one command referencing string[0] (arg code 0x20 = string
    # ref with 2-byte value? code&0xF selects width; 0x25 = string ref +
    # 2-byte value)
    cmd_list = bytearray()
    arg_region = bytearray()
    # ArgPosition is relative to the command-list START and the command
    # records precede the args (the reference seeks CommandListPosition +
    # ArgPosition for the argument stream).
    for off in str_offsets:
        arg_pos = len(str_offsets) * 16 + len(arg_region)
        cmd = struct.pack("<iiBBHi", 0x100, arg_pos, 1, 0, 1, -1)
        cmd_list += cmd
        # arg: code 0x25 (high nibble 2 = string ref, low nibble 5 = u16)
        arg_region += bytes([0x25])
        arg_region += struct.pack("<H", off)
    label_region = b""
    header = bytearray(b"WBUG_SCN v2.0")
    header += b"\x00" * 3  # pad the 13-byte signature to 0x10
    flags = 0
    entry_point = 0
    cmd_pos = header_size
    cmd_len = len(cmd_list) + len(arg_region)  # commands + args
    str_pos = cmd_pos + len(cmd_list) + len(arg_region)
    str_len = len(str_region)
    label_pos = 0
    label_len = 0
    src_pos = 0
    src_len = 0
    cmd_count = len(str_offsets)
    features = 0
    header += struct.pack("<iiiiiiiiiiii",
                          flags, entry_point,
                          cmd_pos, cmd_len,
                          str_pos, str_len,
                          label_pos, label_len,
                          src_pos, src_len,
                          cmd_count, features)
    # The string region must start 4-aligned inside the script (the
    # reference AlignPosition(4) works on the script stream).
    while (header_size + len(cmd_list) + len(arg_region)) & 3:
        arg_region.append(0)
    str_pos = header_size + len(cmd_list) + len(arg_region)
    # rebuild the header with the corrected str_pos
    header = bytearray(b"WBUG_SCN v2.0")
    header += b"\x00" * 3  # pad the 13-byte signature to 0x10
    header += struct.pack("<iiiiiiiiiiii",
                          flags, entry_point,
                          cmd_pos, cmd_len,
                          str_pos, str_len,
                          label_pos, label_len,
                          src_pos, src_len,
                          cmd_count, features)
    out = bytes(header) + bytes(cmd_list) + bytes(arg_region) + bytes(str_region)
    return out

def build_wildbug():
    strings = ["ワイルドバグのテキスト。", "二行目のメッセージ。"]
    scn = wb_scn_script(strings)
    entries = [
        ("bg.png", "\\", b"\x89PNG-wbp"),
        ("scenario.scn", "\\data\\", scn),
        ("voice.wav", "\\data\\", b"\x00" * 12),
    ]
    # Create discipline: entries ordered by hash then name; dirs unique
    # paths ordered by hash then path.
    items = sorted(entries, key=lambda e: (wb_hash(e[0]), e[0]))
    dir_paths = sorted({e[1] for e in entries}, key=lambda d: (wb_hash(d), d))
    dir_ids = {p: i for i, p in enumerate(dir_paths)}
    out = bytearray(b"ARCFORM4")
    out += struct.pack("<Q", 0x1A204755425720) + struct.pack("<I", 0)
    out += struct.pack("<iiiii", len(entries), 0, 0, 0, 0)  # 0x10..0x24
    out += struct.pack("<256i", *([0] * 256))
    out += struct.pack("<256i", *([0] * 256))
    dir_pos_table = [0] * 256
    entry_pos_table = [0] * 256
    index_pos = len(out)
    for path in dir_paths:
        h = wb_hash(path)
        if dir_pos_table[h] == 0:
            dir_pos_table[h] = len(out)
        pb = sjis_bytes(path)
        out += bytes([h, len(pb)]) + struct.pack("<H", dir_ids[path]) + pb + b"\x00"
        while len(out) & 3:
            out.append(0)
    out += b"\x00\x00" + b"\x00\x00"  # dir terminator + pad
    record_positions = []
    data_positions = []
    for name, dirpath, blob in items:
        h = wb_hash(name)
        if entry_pos_table[h] == 0:
            entry_pos_table[h] = len(out)
        record_positions.append(len(out))
        nb = sjis_bytes(name)
        out += bytes([h, len(nb)]) + struct.pack("<H", dir_ids[dirpath])
        out += struct.pack("<i", 0) + struct.pack("<i", 0) + struct.pack("<q", 0)
        out += nb + b"\x00"
        while len(out) & 3:
            out.append(0)
    out += b"\x00\x00" + b"\x00" * 16 + b"\x00\x00"  # entry terminator + pad
    while len(out) & 3:
        out.append(0)
    index_length = len(out) - index_pos
    data_pos = len(out)
    for (name, dirpath, blob) in items:
        data_positions.append(len(out))
        out += blob
        while len(out) & 3:
            out.append(0)
    for (name, dirpath, blob), rec, dpos in zip(items, record_positions, data_positions):
        struct.pack_into("<i", out, rec + 4, dpos)
        struct.pack_into("<i", out, rec + 8, len(blob))
        struct.pack_into("<q", out, rec + 12, 0x1D00000000000)  # some filetime
    out[0x24:0x24 + 0x400] = struct.pack("<256i", *dir_pos_table)
    out[0x24 + 0x400:0x24 + 0x800] = struct.pack("<256i", *entry_pos_table)
    struct.pack_into("<i", out, 0x10, len(entries))
    struct.pack_into("<i", out, 0x14, index_pos)
    struct.pack_into("<i", out, 0x18, index_length)
    struct.pack_into("<i", out, 0x1C, data_pos)
    with open(os.path.join(OUT, "wildbug.wbp"), "wb") as f:
        f.write(bytes(out))
    print("wildbug.wbp", len(out), "bytes")

if __name__ == "__main__":
    build_edoire()
    build_csystem()
    build_eagls()
    build_ail()
    build_wildbug()
