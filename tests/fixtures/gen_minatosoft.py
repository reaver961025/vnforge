#!/usr/bin/env python3
"""Minato Soft `.pac` + `.bin` fixture generator (100% free content).

Layout follows Jannabie/Minato-Arch `minatosoft_pac.py` (PAC\\0 header,
76-byte table records, MSB-first pre-order Huffman table XOR 0xFF at the
tail) and `majikoi_bin_tool.py` (script marker 1C 00*7 + NUL-separated
CP932 segments with @n/@v/@s tags)."""
import heapq
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."


def u32(v):
    return struct.pack("<I", v)


# ---------------------------------------------------------------- Huffman
# (same discipline as minatosoft_pac.py: MSB-first writer, pre-order tree
# serialization, freq-then-value heap ordering)


class MsbBitWriter:
    def __init__(self):
        self._buf = 0
        self._bits = 0
        self._out = bytearray()

    def write(self, n, value):
        mask = (1 << n) - 1
        self._buf = (self._buf << n) | (value & mask)
        self._bits += n
        while self._bits >= 8:
            self._bits -= 8
            self._out.append((self._buf >> self._bits) & 0xFF)

    def flush(self):
        result = bytearray(self._out)
        if self._bits > 0:
            result.append((self._buf << (8 - self._bits)) & 0xFF)
        return bytes(result)


class Node:
    __slots__ = ("freq", "value", "left", "right", "order")

    def __init__(self, freq, value=None, left=None, right=None, order=0):
        self.freq = freq
        self.value = value
        self.left = left
        self.right = right
        self.order = order

    def __lt__(self, other):
        ka = (self.freq, 1, self.order) if self.value is None else (self.freq, 0, self.value)
        kb = (other.freq, 1, other.order) if other.value is None else (other.freq, 0, other.value)
        return ka < kb


def huffman_encode(data):
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    order = 0
    heap = []
    for i in range(256):
        if freq[i]:
            heapq.heappush(heap, Node(freq[i], value=i))
    if len(heap) == 1:
        only = heap[0]
        sib = Node(0, value=(only.value + 1) % 256)
        heap.append(sib)
        heapq.heappush(heap, Node(only.freq, left=only, right=sib))
    while len(heap) > 1:
        a = heapq.heappop(heap)
        b = heapq.heappop(heap)
        order += 1
        heapq.heappush(heap, Node(a.freq + b.freq, left=a, right=b, order=order))

    codes = {}

    def collect(node, prefix):
        if node.value is None:
            collect(node.left, prefix + "0")
            collect(node.right, prefix + "1")
        else:
            codes[node.value] = prefix if prefix else "0"

    collect(heap[0], "")

    w = MsbBitWriter()

    def ser(node):
        if node.value is None:
            w.write(1, 1)
            ser(node.left)
            ser(node.right)
        else:
            w.write(1, 0)
            w.write(8, node.value)

    ser(heap[0])
    for b in data:
        for ch in codes[b]:
            w.write(1, int(ch))
    return w.flush()


# ---------------------------------------------------------------- script
def build_script():
    head = bytes(range(0x00, 0x0C))  # opaque engine code, 12 bytes
    marker = bytes([0x1C] + [0] * 7)
    segments = [
        b"ev01",                      # NAME (short ascii)
        b"@n",                         # SYSTEM
        b"",                           # EMPTY (system)
        b"bg01.bmp",                   # RESOURCE
        b"@vMEI0001",                  # voice tag only -> VOICE_DIALOGUE (stripped empty?) no: not empty
        "@vMEI0001霧の街から来た少女は静かに微笑んだ。".encode("shift-jis"),
        "「今夜は冷えるね」と彼女は言った。".encode("shift-jis"),
        "@s1地@s2下@s1の@s2酒@s1場@s2で@s1待@s2ち@s1合@s2わ@s1せ@s2を@s1し@s2た@s1。@s1".encode("shift-jis"),
        b"@wThis line uses an unknown tag but carries text.",
        "終端セグメント（NUL なし）".encode("shift-jis"),
    ]
    blob = head + marker
    for i, s in enumerate(segments):
        blob += s
        if i != len(segments) - 1:
            blob += b"\x00"
    return blob


def build():
    entries = [
        ("script/ev01.bin", build_script()),
        ("readme.txt", b"vnforge free-content fixture for the Minato Soft PAC "
                        b"archive format.\n" * 12),
        ("data/logo.bmp", bytes((i * 7 + 3) & 0xFF for i in range(64))),
    ]
    out = bytearray(b"PAC\x00" + u32(len(entries)) + u32(3))
    records = bytearray()
    for name, blob in entries:
        comp = zlib.compress(blob, 9)
        if len(comp) >= len(blob):
            comp = blob  # store raw
        nb = name.encode("shift-jis")
        records += nb + b"\x00" * (64 - len(nb))
        records += u32(len(out)) + u32(len(blob)) + u32(len(comp))
        out += comp
    encoded = huffman_encode(bytes(records))
    out += bytes(b ^ 0xFF for b in encoded)
    out += u32(len(encoded))
    with open(os.path.join(OUT, "minatosoft.pac"), "wb") as f:
        f.write(bytes(out))
    print("minatosoft.pac", len(out), "bytes")


if __name__ == "__main__":
    build()
