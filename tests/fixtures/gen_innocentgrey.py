#!/usr/bin/env python3
"""InnocentGrey fixture: an `IGA0` archive with FLOWERS-style `.s` scripts.

Two public references, both by shimamura-sakura:
- FlowerScript `iglib/igarchive.py` + `iglib/flowerscript.py` — the
  archive writer (VLQ layout, entry transform `data[i] ^ (i+2) ^ xor`)
  and the script opcode table (ops: `opcode u8 | opsize u8 | fields`,
  opsize = 2 + fixed field sizes, string bytes appended after the fixed
  fields; OFFSET fields are absolute label targets).
- zIGA `main.zig` — the reader cross-check: 16-byte header, names blob
  decoded per-byte VLQ, desc triples (name_beg, offset, size), and the
  per-entry transform with the extra 0xFF pass for names ending `.s`.

Free content, cp932 strings.
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def vlq(value):
    """ig_encode: 7-bit groups, MSB first, bit0 = terminator."""
    out = bytearray()
    while True:
        out.append((value & 0x7F) << 1)
        value >>= 7
        if value == 0:
            break
    out.reverse()
    out[-1] |= 1
    return bytes(out)

def vlq_decode(data, pos):
    v = 0
    while True:
        b = data[pos]
        pos += 1
        v = (v << 7) | (b >> 1)
        if b & 1:
            break
    return v, pos

def transform(data, xor=0x00):
    return bytes((b ^ ((i + 2) & 0xFF) ^ xor) & 0xFF for i, b in enumerate(data))

# ---------------------------------------------------------------- scripts

class Asm:
    """FlowerScript Assembler port (ops the fixture needs)."""
    def __init__(self):
        self.bytes = bytearray()
        self.refs = []  # (label_name, offset, size)

    def op_raw(self, opcode, fixed: bytes, opsize):
        self.bytes.append(opcode)
        self.bytes.append(opsize)
        self.bytes.extend(fixed)

    def dlg_str(self, arg, text):
        s = text.encode("cp932")
        self.op_raw(0x00, bytes([arg, len(s)]) + s, 4)

    def jmp_script(self, arg, name):
        s = name.encode("cp932")
        self.op_raw(0x02, bytes([arg, len(s)]) + s, 4)

    def val_set(self, addr, value):
        self.op_raw(0x04, struct.pack("<Hi", addr, value), 8)

    def jmp(self, arg, label):
        pos = len(self.bytes)
        self.op_raw(0x0D, struct.pack("<H", arg), 8)
        self.refs.append((label, pos + 4, 4))
        self.bytes.extend(b"\xFF\xFF\xFF\xFF")

    def sel_beg(self, arg):
        self.op_raw(0x1C, struct.pack("<H", arg), 4)

    def sel_add(self, label, text):
        # fields in table order: STRLEN u16, OFFSET u32 — the string is
        # read AFTER all fixed fields (FlowerScript Op.r), so the byte
        # order is [op][opsize][strlen][offset][string].
        s = text.encode("cp932")
        self.bytes.append(0x1D)
        self.bytes.append(8)  # opsize = 2 + 2 + 4
        self.bytes.extend(struct.pack("<H", len(s)))
        self.refs.append((label, len(self.bytes), 4))
        self.bytes.extend(b"\xFF\xFF\xFF\xFF")
        self.bytes.extend(s)

    def sel_end(self, arg):
        self.op_raw(0x1B, struct.pack("<H", arg), 4)

    def exit(self, arg):
        self.op_raw(0x01, struct.pack("<H", arg), 4)

    def label(self, name, labels):
        labels[name] = len(self.bytes)

    def finish(self, labels):
        for name, offset, size in self.refs:
            self.bytes[offset : offset + size] = struct.pack("<I", labels[name])
        return bytes(self.bytes)


def script_001():
    a = Asm()
    labels = {}
    a.dlg_str(0, "白い花びらが舞い落ちる。")
    a.val_set(0x64, 0)
    a.jmp(0x00, "L_SEL")
    a.label("L_SEL", labels)
    a.sel_beg(0x00)
    a.sel_add("L_A", "最初から見る")
    a.sel_add("L_B", "続きから始める")
    a.sel_end(0x64)
    a.label("L_A", labels)
    a.jmp_script(0x00, "002.s")
    a.exit(0x00)
    a.label("L_B", labels)
    a.dlg_str(1, "彼女の声が遠くで響いた。")
    a.exit(0x00)
    return a.finish(labels)

def script_002():
    a = Asm()
    a.dlg_str(0, "風が丘を渡っていく。")
    a.exit(0x00)
    return a.finish(labels={})


# ---------------------------------------------------------------- archive

def iga_create(files):
    descs = bytearray()
    names = bytearray()
    datas = bytearray()
    fn_beg = 0
    for name, data in files:
        nb = name.encode("ascii")
        stored = transform(data, xor=0xFF if name.endswith(".s") else 0x00)
        descs += vlq(fn_beg)
        descs += vlq(len(datas))
        descs += vlq(len(stored))
        names += b"".join(vlq(b) for b in nb)
        datas += stored
        fn_beg += len(nb)
    header = b"IGA0" + b"\x00" * 4 + b"\x02\x00\x00\x00" * 2
    return (
        header
        + vlq(len(descs)) + descs
        + vlq(len(names)) + names
        + datas
    )

def build():
    files = [
        ("001.s", script_001()),
        ("002.s", script_002()),
        ("ui.dat", b"INNOCENT-GREY-UI-BLOB" * 3),
    ]
    out = iga_create(files)
    with open(os.path.join(OUT, "innocentgrey.iga"), "wb") as f:
        f.write(out)
    with open(os.path.join(OUT, "innocentgrey.s"), "wb") as f:
        f.write(files[0][1])
    print(
        "innocentgrey.iga", len(out), "bytes,", len(files), "entries;",
        "innocentgrey.s", len(files[0][1]), "bytes (loose 001.s)",
    )

if __name__ == "__main__":
    build()
