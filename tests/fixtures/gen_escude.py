#!/usr/bin/env python3
"""Escude `.BIN` (ESC-ARC2) fixture generator (100% free content).

Layout per TheVNConnoisseur/Bincude (Bin.cs/Helper.cs): ESC-ARC2 magic,
u32 XOR seed, obfuscated count/names_len/metadata (NextKey keystream),
CP932 names region, NUL-terminated contents. One entry is ACP-compressed
(`acp\\0` + BE size + MSB-first LZW, classic encoder whose dictionary
strings cover the decoder's +1 overlap byte)."""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u32(v):
    return struct.pack("<I", v)


def next_key(seed):
    seed ^= 0x65AC9365
    seed = (seed ^ ((((seed >> 1) ^ seed) >> 3) ^ ((((seed << 1) & 0xFFFFFFFF) ^ seed) << 3))) & 0xFFFFFFFF
    return seed


def lzw_compress(data):
    """Classic LZW matching Helper.LZW_Uncompresss: 9-bit start, MSB-first,
    0x100 EOF / 0x101 widen / 0x102 reset; entry k's string spans
    dict[k]..dict[k+1]+1 (the +1 overlap byte)."""
    entries = {bytes([i]): i for i in range(256)}
    next_code = 0x103
    width = 9
    tokens = []

    def emit(code):
        nonlocal width
        while code >= (1 << width):
            tokens.append((0x101, width))
            width += 1
        tokens.append((code, width))

    w = b""
    for c in data:
        wc = w + bytes([c])
        if wc in entries:
            w = wc
        else:
            emit(entries[w])
            entries[wc] = next_code
            next_code += 1
            w = bytes([c])
    if w:
        emit(entries[w])
    tokens.append((0x100, width))  # EOF marker with the final width

    out = bytearray()
    acc = 0
    n = 0
    for code, wdt in tokens:
        for i in range(wdt - 1, -1, -1):
            acc = (acc << 1) | ((code >> i) & 1)
            n += 1
            if n == 8:
                out.append(acc)
                acc = 0
                n = 0
    if n:
        out.append(acc << (8 - n))
    return bytes(out)


def escr(strings, vm=b"\x01\x02\xffVM-bytes-free-content\x00"):
    """ESCR1_00 per EscudeEditor BinScript.cs: sig, u32 count, u32 offsets
    (strings-region-relative), u32 vm_len + vm, u32 unk, NUL-terminated
    half-width-kana strings."""
    out = bytearray(b"ESCR1_00" + u32(len(strings)))
    offset = 0
    raws = []
    for t in strings:
        b = t.encode("shift-jis")
        raws.append(b)
    for b in raws:
        out += u32(offset)
        offset += len(b) + 1
    out += u32(len(vm)) + vm
    out += u32(0x11223344)
    for b in raws:
        out += b + b"\x00"
    return bytes(out)


def to_halfwidth(text):
    half = "!?\uf8f0\uff61\uff62\uff63\uff64\uff65\uff66\uff67\uff68\uff69\uff6a\uff6b\uff6c\uff6d\uff6e\uff6f\uff70\uff71\uff72\uff73\uff74\uff75\uff76\uff77\uff78\uff79\uff7a\uff7b\uff7c\uff7d\uff7e\uff7f\uff80\uff81\uff82\uff83\uff84\uff85\uff86\uff87\uff88\uff89\uff8a\uff8b\uff8c\uff8d\uff8e\uff8f\uff90\uff91\uff92\uff93\uff94\uff95\uff96\uff97\uff98\uff99\uff9a\uff9b\uff9c\uff9d\uff9e\uff9f"
    full = "！？　。「」、…をぁぃぅぇぉゃゅょっーあいうえおかきくけこさしすせそたちつてとなにぬねのはひふへほまみむめもやゆよらりるれろわん\u3099\u309a"
    table = str.maketrans(full, half)
    return text.translate(table)


def build():
    # half-width kana strings (the engine's storage form)
    ev01_strings = [
        to_halfwidth("夜の校舎で、少女は静かに歩いていた。"),
        to_halfwidth("「ここはどこ？」と彼女は呟いた。"),
        to_halfwidth("SYSTEM:SKIP"),
    ]
    ev01 = escr(ev01_strings)
    # a second script stored ACP-compressed (scripts are the compressed
    # class of files per Bincude's README)
    sys_strings = [to_halfwidth("セーブしますか？"), to_halfwidth("はい")]
    ev02 = escr(sys_strings, vm=b"\x03VM2\x00\x01")
    acp = b"acp\x00" + struct.pack(">I", len(ev02)) + lzw_compress(ev02)

    entries = [
        ("script/ev01.s", ev01),
        ("script/ev02.s", acp),
        ("data/bg01.png", b"\x89PNGraw-bytes-here" + bytes(range(24))),
        ("readme.txt", b"free-content fixture\r\n" * 3),
    ]
    seed = 0x0BADC0DE
    names = bytearray()
    name_offsets = []
    for name, _ in entries:
        name_offsets.append(len(names))
        names += name.encode("shift-jis") + b"\x00"

    k = seed
    out = bytearray(b"ESC-ARC2" + u32(seed))
    out += u32(len(entries) ^ (k := next_key(k)))
    out += u32(len(names) ^ (k := next_key(k)))
    cursor = 0x14 + len(entries) * 12 + len(names)
    for (name, blob), noff in zip(entries, name_offsets):
        out += u32(noff ^ (k := next_key(k)))
        out += u32(cursor ^ (k := next_key(k)))
        out += u32(len(blob) + 1 ^ (k := next_key(k)))  # size incl. terminator
        cursor += len(blob) + 1
    out += names
    for _, blob in entries:
        out += blob + b"\x00"
    with open(os.path.join(OUT, "escude.bin"), "wb") as f:
        f.write(bytes(out))
    print("escude.bin", len(out), "bytes")


if __name__ == "__main__":
    build()
