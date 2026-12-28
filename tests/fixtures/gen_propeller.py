#!/usr/bin/env python3
"""Propeller MPK/MSC/MGR fixture generator (100% free content).

Layout per vn-tools/propeller-tools: MPK (keyed 40-byte index at the tail),
MSC scripts (u16 0, script_start, two 9-byte label dirs, typed opcode
stream with (5,0) dialogue), MGR image containers (offset table + the
reference's LZ streams)."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u16(v): return struct.pack("<H", v)
def u32(v): return struct.pack("<I", v)


# ---------------------------------------------------------------- MSC
def build_msc():
    def s_str(s):
        b = s.encode("shift-jis")
        return u32(len(b)) + b

    # opcodes: (5,0) "ND" = [u8, i32, D-string]
    def op_50(n, d):
        return bytes([5, 0]) + bytes([1]) + struct.pack("<i", n) + s_str(d)

    def op_60(bgm):                     # (6,0) SBN
        return bytes([6, 0]) + s_str(bgm) + bytes([7]) + struct.pack("<i", 99)

    def op_10():                          # (0,10) B
        return bytes([0, 10, 4])

    stream = b""
    stream += op_10()
    stream += op_60("bgm01.ogg")
    stream += op_50(1000, "放課後の教室には、まだ彼女が残っていた。")
    stream += op_50(1001, "「待ち合わせの時間、過ぎちゃってるよ」")
    stream += op_50(1002, "彼女は窓の外を眺めながら小さく笑った。")
    stream += op_50(1003, "電車の音が遠くから聞こえてくる。")
    stream += op_10()

    # two label directories; labels point at opcode starts (relative to
    # script_start): op index 2 (first dialog) and 4
    dirs = [
        [(1, 2 * 10), (2, 4 * 10)],   # keys 1, 2 -> opcode starts
        [(5, 5 * 10 + 2)],            # a second-dir label mid-stream
    ]
    # opcode starts: op0 (0,10) B = 3 bytes; op (6,0) SBN = 2+len(s)+1+4
    starts = []
    pos = 0
    # recompute precisely below instead of the placeholders
    starts = []
    return stream, dirs, starts

def build_msc2():
    """Precise builder that computes label positions."""
    def s_str(s):
        b = s.encode("shift-jis")
        return u32(len(b)) + b

    ops = []
    ops.append(bytes([0, 10, 4]))                                      # (0,10) B
    ops.append(bytes([6, 0]) + s_str("bgm01.ogg") + bytes([7]) + bytes([1]) + struct.pack("<i", 99))  # (6,0) SBN
    ops.append(bytes([5, 0, 1]) + struct.pack("<i", 1000) + s_str("放課後の教室には、まだ彼女が残っていた。"))
    ops.append(bytes([5, 0, 1]) + struct.pack("<i", 1001) + s_str("「待ち合わせの時間、過ぎちゃってるよ」"))
    ops.append(bytes([5, 0, 1]) + struct.pack("<i", 1002) + s_str("彼女は窓の外を眺めながら小さく笑った。"))
    ops.append(bytes([5, 0, 1]) + struct.pack("<i", 1003) + s_str("電車の音が遠くから聞こえてくる。"))
    ops.append(bytes([0, 10, 4]))                                      # (0,10) B

    starts = [0]
    for op in ops[:-1]:
        starts.append(starts[-1] + len(op))
    stream = b"".join(ops)

    dirs = [
        [(1, starts[2]), (2, starts[4])],   # dir 0
        [(5, starts[5])],                    # dir 1
    ]
    out = bytearray()
    out += u16(0)
    script_start = 2 + 4 + (4 + 9 * len(dirs[0])) + (4 + 9 * len(dirs[1]))
    out += u32(script_start)
    for d in dirs:
        out += u32(9 * len(d))
        for key, pos in d:
            out += bytes([0]) + u32(key) + u32(pos)
    out += stream
    with open(os.path.join(OUT, "propeller.msc"), "wb") as f:
        f.write(bytes(out))
    return bytes(out)


# ---------------------------------------------------------------- MGR
def mgr_compress(data):
    """Simplified-RLE compressor in the spirit of mgr_converter compress()
    (literal runs + look-behind 1 runs)."""
    out = bytearray()
    i = 0
    buffer = bytearray()
    while i < len(data):
        c = data[i]
        run = 1
        while i + run < len(data) and data[i + run] == c and run < 255 + 0b111:
            run += 1
        if run > 3:
            # flush pending literals
            while buffer:
                n = min(0x20, len(buffer))
                out.append(n - 1)
                out.extend(buffer[:n])
                del buffer[:n]
            # look-behind 1 run
            run -= 2
            if run >= 0b111:
                out.append(0b111 << 5 | 0)
                out.append(run - 0b111)
            else:
                out.append(run << 5 | 0)
            out.append(0)  # look_behind - 1 = 0
        else:
            buffer.extend([c] * run)
        i += run
    while buffer:
        n = min(0x20, len(buffer))
        out.append(n - 1)
        out.extend(buffer[:n])
        del buffer[:n]
    return bytes(out)


def build_mgr():
    bmp1 = b"BM" + b"\x36\x00" + b"A" * 62          # 64 bytes total
    bmp2 = b"BM" + b"\x36\x00" + b"B" * 62
    entries = [mgr_compress(bmp1), mgr_compress(bmp2)]
    count = 2
    out = bytearray(u16(count))
    cursor = 2 + 4 * count
    offsets = []
    for e in entries:
        offsets.append(cursor)
        cursor += 8 + len(e)
    for off in offsets:
        out += u32(off)
    for orig, e in zip([bmp1, bmp2], entries):
        out += u32(len(orig)) + u32(len(e)) + e
    with open(os.path.join(OUT, "propeller.mgr"), "wb") as f:
        f.write(bytes(out))
    return bytes(out)


# ---------------------------------------------------------------- MPK
def build_mpk():
    msc = build_msc2()
    mgr = build_mgr()
    ogg = b"OggS" + b"payload-free" + bytes(range(8))

    entries = [
        ("ev01.msc", msc),
        ("title.mgr", mgr),
        ("bgm01.ogg", ogg),
    ]
    key = 0x5A
    key32 = struct.unpack("<I", bytes([key] * 4))[0]
    out = bytearray()
    blobs_len = sum(len(b) for _, b in entries)
    table_offset = 8 + blobs_len
    out += u32(table_offset) + u32(len(entries))
    cursor = 8
    recs = bytearray()
    for name, blob in entries:
        raw = ("\\" + name).encode("shift-jis")
        field = bytes(b ^ key for b in raw) + bytes([key] * (32 - len(raw)))
        recs += field
        recs += u32(cursor ^ key32) + u32(len(blob) ^ key32)
        out += blob
        cursor += len(blob)
    out += recs
    with open(os.path.join(OUT, "propeller.mpk"), "wb") as f:
        f.write(bytes(out))
    return bytes(out)


if __name__ == "__main__":
    build_msc2()
    build_mgr()
    m = build_mpk()
    print("propeller.msc/mpk/mgr written; mpk =", len(m), "bytes")
