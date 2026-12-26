#!/usr/bin/env python3
"""Generate an encrypted CatSystem2 INT fixture (GARbro ArcINT.cs
OpenEncrypted semantics) with self-verification.

- KIF\0 + count (includes the __key__.dat pseudo-entry)
- seed u32 at first record's +0x44; MT(seed) → Blowfish key
- names: DecipherName with per-entry twister SRand(main_key + i)
- offset/size pairs Blowfish-enciphered (so decipher recovers them)
- payloads Blowfish-enciphered; 8-aligned sizes (real packs store padded
  sizes; GARbro decrypts data.Length/8*8)
"""
import struct
import re

class MT:
    def __init__(self, seed):
        self.mt = [0] * 624
        self.mti = 624
        self.srand(seed)
    def srand(self, seed):
        s = seed & 0xFFFFFFFF
        for i in range(624):
            upper = s & 0xFFFF0000
            s = (69069 * s + 1) & 0xFFFFFFFF
            self.mt[i] = upper | ((s & 0xFFFF0000) >> 16)
            s = (69069 * s + 1) & 0xFFFFFFFF
        self.mti = 624
    def rand(self):
        if self.mti >= 624:
            for kk in range(624 - 397):
                y = (self.mt[kk] & 0x80000000) | (self.mt[kk + 1] & 0x7FFFFFFF)
                self.mt[kk] = self.mt[kk + 397] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            for kk in range(624 - 397, 623):
                y = (self.mt[kk] & 0x80000000) | (self.mt[kk + 1] & 0x7FFFFFFF)
                self.mt[kk] = self.mt[kk + (397 - 624)] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            y = (self.mt[623] & 0x80000000) | (self.mt[0] & 0x7FFFFFFF)
            self.mt[623] = self.mt[396] ^ (y >> 1) ^ (0x9908B0DF if (y & 1) else 0)
            self.mti = 0
        y = self.mt[self.mti]
        self.mti += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9D2C5680
        y ^= (y << 15) & 0xEFC60000
        y &= 0xFFFFFFFF
        y ^= y >> 18
        return y
    def rand64(self):
        v = self.rand()
        return v | (self.rand() << 32)

# Blowfish (GARbro ArcFormats/Blowfish.cs) with S-boxes parsed from source.
_SRC = open('/tmp/garbro-ref/ArcFormats/Blowfish.cs').read()
_P = [0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344, 0xa4093822, 0x299f31d0,
      0x082efa98, 0xec4e6c89, 0x452821e6, 0x38d01377, 0xbe5466cf, 0x34e90c6c,
      0xc0ac29b7, 0xc97c50dd, 0x3f84d5b5, 0xb5470917, 0x9216d5d9, 0x8979fb1b]
_m = re.search(r'static uint\[,\]\s+_S\s*=\s*\{(.*?)\};', _SRC, re.S)
_rows = re.findall(r'\{(.*?)\}', _m.group(1), re.S)
S = [[int(x, 16) for x in re.findall(r'0x[0-9a-fA-F]+', r)] for r in _rows[:4]]
assert all(len(r) == 256 for r in S)

class Blowfish:
    N = 16
    def __init__(self, key):
        self.P = list(_P)
        self.S = [list(r) for r in S]
        j = 0
        for i in range(self.N + 2):
            data = 0
            for _k in range(4):
                data = (data << 8) | key[j]
                j += 1
                if j >= len(key):
                    j = 0
            self.P[i] ^= data
        xl = xr = 0
        for i in range(0, self.N + 2, 2):
            xl, xr = self._enc(xl, xr)
            self.P[i], self.P[i + 1] = xl, xr
        for i in range(4):
            for jj in range(0, 256, 2):
                xl, xr = self._enc(xl, xr)
                self.S[i][jj], self.S[i][jj + 1] = xl, xr
    def F(self, x):
        a = (x >> 24) & 0xFF
        b = (x >> 16) & 0xFF
        c = (x >> 8) & 0xFF
        d = x & 0xFF
        y = (self.S[0][a] + self.S[1][b]) & 0xFFFFFFFF
        y ^= self.S[2][c]
        y = (y + self.S[3][d]) & 0xFFFFFFFF
        return y
    def _enc(self, xl, xr):
        Xl, Xr = xl, xr
        for i in range(self.N):
            Xl ^= self.P[i]
            Xr = self.F(Xl) ^ Xr
            Xl, Xr = Xr, Xl
        Xl, Xr = Xr, Xl
        Xr ^= self.P[self.N]
        Xl ^= self.P[self.N + 1]
        return Xl, Xr
    def _dec(self, xl, xr):
        Xl, Xr = xl, xr
        for i in range(self.N + 1, 1, -1):
            Xl ^= self.P[i]
            Xr = self.F(Xl) ^ Xr
            Xl, Xr = Xr, Xl
        Xl, Xr = Xr, Xl
        Xr ^= self.P[1]
        Xl ^= self.P[0]
        return Xl, Xr
    def decipher(self, data):
        out = bytearray(len(data))
        n = (len(data) // 8) * 8
        for i in range(0, n, 8):
            xl = int.from_bytes(data[i:i + 4], 'little')
            xr = int.from_bytes(data[i + 4:i + 8], 'little')
            xl, xr = self._dec(xl, xr)
            out[i:i + 4] = xl.to_bytes(4, 'little')
            out[i + 4:i + 8] = xr.to_bytes(4, 'little')
        for i in range(n, len(data)):
            out[i] = data[i]
        return bytes(out)

ALPHABET = "zyxwvutsrqponmlkjihgfedcbaZYXWVUTSRQPONMLKJIHGFEDCBA"

def encipher_name(name: bytes, name_key: int) -> bytes:
    # true inverse of GARbro DecipherName (k advances on EVERY character;
    # substitution j -> alphabet[0x33 - ((j - k%0x34) mod 0x34)] is an
    # involution for a fixed k)
    k = ((name_key >> 24) + (name_key >> 16) + (name_key >> 8) + name_key) & 0xFF
    out = bytearray(name)
    for i, ch in enumerate(out):
        if ch == 0:
            break
        try:
            j = ALPHABET.index(chr(ch))
        except ValueError:
            k += 1
            continue
        j = (j - (k % 0x34)) % 0x34
        out[i] = ord(ALPHABET[0x33 - j])
        k += 1
    return bytes(out)

def decipher_name(name: bytes, name_key: int) -> bytes:
    k = ((name_key >> 24) + (name_key >> 16) + (name_key >> 8) + name_key) & 0xFF
    out = bytearray(name)
    for i, ch in enumerate(out):
        if ch == 0:
            break
        try:
            j = ALPHABET.index(chr(ch))
        except ValueError:
            k += 1
            continue
        j -= k % 0x34
        if j < 0:
            j += 0x34
        out[i] = ord(ALPHABET[0x33 - j])
        k += 1
    return bytes(out)

def main():
    # payloads padded to 8-byte multiples (real packs store padded sizes)
    files = [
        (b"00Start.cst", "「暗号テスト」の行。\nlinea2\n".encode("shift-jis")),
        (b"evbg.png", b"\x89PNG-catsys-enc-fake"),
        (b"bgm01.ogg", b"OggS-enc-88"),  # 11 → pad below
    ]
    padded = []
    for nm, data in files:
        pad = (-len(data)) % 8
        padded.append((nm, data + b"\x00" * pad, len(data)))
    count = 1 + len(padded)
    MAIN_KEY = 0x1A2B3C4D
    SEED = 0x1E2F3A4B

    out = bytearray()
    out += b"KIF\x00" + struct.pack("<i", count)
    recs = bytearray()
    rec0 = bytearray(0x48)
    rec0[0:12] = b"__key__.dat\x00"
    rec0[0x40:0x44] = struct.pack("<I", 0)
    rec0[0x44:0x48] = struct.pack("<I", SEED)
    recs += rec0

    tw = MT(SEED)
    bf_key = struct.pack("<I", tw.rand())
    bf = Blowfish(bf_key)

    data_blobs = []
    for i, (name, blob, orig_len) in enumerate(padded):
        idx = i + 1
        tw2 = MT(0)
        tw2.srand((MAIN_KEY + idx) & 0xFFFFFFFF)
        name_key = tw2.rand()
        enc_name = encipher_name(name, name_key)
        offset = 8 + count * 0x48 + sum(len(b) for b in data_blobs)
        size = len(blob)  # padded size in the record
        el, er = bf._enc(offset, size)
        rec = bytearray(0x48)
        rec[0:len(enc_name)] = enc_name
        rec[0x40:0x44] = struct.pack("<I", el)
        rec[0x44:0x48] = struct.pack("<I", er)
        recs += rec
        enc = bytearray()
        for j in range(0, len(blob), 8):
            xl = int.from_bytes(blob[j:j + 4], 'little')
            xr = int.from_bytes(blob[j + 4:j + 8], 'little')
            el, er = bf._enc(xl, xr)
            enc += struct.pack("<II", el, er)
        data_blobs.append(bytes(enc))

    out += recs
    for b in data_blobs:
        out += b
    open("catsystem_enc.int", "wb").write(bytes(out))
    print("catsystem_enc.int:", len(out), "bytes; seed =", hex(SEED),
          "main_key =", hex(MAIN_KEY), "bf_key =", bf_key.hex())

    # self-verify
    raw = open("catsystem_enc.int", "rb").read()
    seed = int.from_bytes(raw[8 + 0x44:8 + 0x48], 'little')
    tw = MT(seed)
    bf = Blowfish(struct.pack("<I", tw.rand()))
    ok = True
    for i in range(len(padded)):
        p = 8 + (i + 1) * 0x48
        nm = raw[p:p + 0x40]
        off_e = int.from_bytes(raw[p + 0x40:p + 0x44], 'little')
        size_e = int.from_bytes(raw[p + 0x44:p + 0x48], 'little')
        off, size = bf._dec(off_e, size_e)
        tw3 = MT(0)
        tw3.srand((MAIN_KEY + i + 1) & 0xFFFFFFFF)
        nk = tw3.rand()
        name = decipher_name(nm, nk).split(b"\x00")[0].decode("cp932")
        assert name == padded[i][0].decode("cp932"), f"name mismatch: {name}"
        blob = raw[off:off + size]
        dec = bf.decipher(blob)
        want = padded[i][1]
        got = dec[:len(want)]
        ok &= got == want
        print(name, "→", "OK" if got == want else "MISMATCH")
    print("SELF-VERIFY:", "ALL OK" if ok else "FAILED")

if __name__ == "__main__":
    main()
