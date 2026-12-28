#!/usr/bin/env python3
"""Fixture generator for the December 2026 engines pass (free content, all original).

Formats reproduced from public reference implementations:
- RealLive SEEN.TXT: rldev kprl/archiver.ml (10 000-entry LE TOC) + bytecode.ml
  (0x1d0/KPRL scenario headers) + siglus_rs crates/reallive compression.rs
  (LZ77 + 256-byte XOR mask) + bytecode.rs/expr.rs (element grammar).
- PDT10/PDT11: rldev vaconv/pdt.ml, siglus_rs crates/avg32 pdt.rs (MSB-first
  LZ77 tokens, 3-byte BGR pixels / 16-colour palette + index table).
- Siglus Scene.pck (ss-era): siglus_rs crates/siglus_assets scene_pck.rs
  (pack_scn header 23×i32, easy/exe angou XOR, LZSS), scene_stream.rs
  (33×i32 scn header, UTF-16LE string table XOR key 28807*id, CD_* opcodes).
- AliceSoft .ain: libsys4 ain.c (tagged section stream) + alice-tools
  repack.c (AI2 zlib framing) + mt19937int.c (0x5D3E3 XOR cipher), MSG1
  obfuscation plain[i] = enc[i] - i - 0x60.
- LiveMaker .exe / LSB: pylivemaker archive.py (MZ + `lv` trailer, VF
  directory, TpRandom keystream), lmscript.py/command.py/core.py (LSB
  header, command structs, LiveParser/Param), novel.py (TpWord/TWd).
"""
import os
import struct
import zlib

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

def le16(v): return struct.pack("<H", v)
def le32(v): return struct.pack("<I", v)
def i32(v): return struct.pack("<i", v)
def u16(v): return struct.pack("<H", v)
def sjis(s): return s.encode("shift-jis", errors="replace")

# ---------------------------------------------------------------- RealLive
# siglus_rs crates/reallive/src/compression.rs XOR_MASK (captured x86 snippet;
# hex extracted mechanically from the reference source).
REALLIVE_XOR_MASK = bytes.fromhex(
    "8be55dc3a1e030440085c074095f5e33c05b8be55dc38b450c85c075148b55ec"
    "83c220526a00e8f528010083c40889450c8b45e46a006a005053ff1534b14300"
    "8b451085c074058b4dec89088a45f084c07578a1e03044008b7de88b750c85c0"
    "75448b1dd0b0430085ff763781ff000004006a0076438b45f88d55fc52680000"
    "04005650ff152cb143006a05ffd3a1e030440081ef0000040081c60000040085"
    "c074c58b5df853e8f4fbffff8b450c83c4045f5e5b8be55dc38b55f88d4dfc51"
    "575652ff152cb14300ebd88b45e883c020506a00e8472801008b7de88945f48b"
    "f0a1e030440083c40885c075568b1dd0b0430085ff764981ff000004006a0076"
)
assert len(REALLIVE_XOR_MASK) == 256, len(REALLIVE_XOR_MASK)

def rl_compress_literal(data: bytes) -> bytes:
    """Literal-only LZ77 stream (siglus_rs compression.rs compress_literal)."""
    raw = bytearray(8)
    for chunk in (data[i:i + 8] for i in range(0, len(data), 8)):
        flag = 0xFF if len(chunk) == 8 else (1 << len(chunk)) - 1
        raw.append(flag)
        raw.extend(chunk)
    raw[0:4] = le32(len(raw))
    raw[4:8] = le32(len(data))
    out = bytearray(raw)
    for i in range(8, len(out)):
        out[i] ^= REALLIVE_XOR_MASK[i % 256]
    return bytes(out)

def rl_textout(text: bytes) -> bytes:
    return text + b"\x00"

def rl_command(modtype, module, opcode, argc, overload, params=b""):
    out = bytearray(b"#")
    out.append(modtype)
    out.append(module)
    out += le16(opcode)
    out += le16(argc)
    out.append(overload)
    if params:
        out += b"(" + params + b")"
    return bytes(out)

RL_INT = lambda v: b"$\xff" + i32(v)          # integer literal token
RL_QUOTED = lambda s: b'"' + s + b'"'

def rl_line(n): return b"\n" + struct.pack("<h", n)
def rl_marker(n): return b"@" + struct.pack("<h", n)

def rl_scenario_plain(code, kidoku=(1_000_000,), dramatis=()):
    out = bytearray(0x1D0)
    out[0:4] = b"KPRL"
    out[4:8] = i32(10002)
    kidoku_ofs = 0x1D0
    out[0x08:0x0C] = i32(kidoku_ofs)
    out[0x0C:0x10] = i32(len(kidoku))
    out[0x10:0x14] = i32(len(kidoku) * 4)
    for v in kidoku:
        out += i32(v)
    dramatis_ofs = len(out)
    out[0x14:0x18] = i32(dramatis_ofs)
    out[0x18:0x1C] = i32(len(dramatis))
    for name in dramatis:
        out += i32(len(name) + 1)
        out += name + b"\x00"
    out[0x1C:0x20] = i32(len(out) - dramatis_ofs)
    out[0x20:0x24] = i32(len(out))
    out[0x24:0x28] = i32(len(code))
    out[0x28:0x2C] = i32(len(code))
    out += code
    return bytes(out)

def rl_scenario_packed(code, kidoku=(1_000_000,), dramatis=()):
    """Compressed (0x1d0-magic) scenario block around a literal LZ77 stream."""
    packed = rl_compress_literal(code)
    out = bytearray(rl_scenario_plain(b"", kidoku, dramatis))
    out[0:4] = i32(0x1D0)
    out[0x24:0x28] = i32(len(code))
    out[0x28:0x2C] = i32(len(packed))
    out += packed
    return bytes(out)

def make_seen_txt():
    # Scenario 12 (plain): entrypoint, line, dialogue, voice-ish command, halt.
    code12 = bytearray()
    code12 += rl_marker(0)
    code12 += rl_line(1)
    code12 += rl_textout(sjis("「こんにちは」だね。"))
    code12 += rl_command(1, 23, 0, 2, 0, RL_INT(1) + RL_QUOTED(sjis("voice01")))
    code12 += rl_line(2)
    code12 += rl_textout(sjis("また会えたね。"))
    code12 += b"\x00"
    # Scenario 13 (packed): exercise the mask + LZSS path.
    code13 = bytearray()
    code13 += rl_marker(0)
    code13 += rl_line(1)
    code13 += rl_textout(sjis("圧縮されたシナリオ。"))
    code13 += b"\x00"
    toc = bytearray(80000)
    data = bytearray()
    blocks = [(12, rl_scenario_plain(bytes(code12))), (13, rl_scenario_packed(bytes(code13)))]
    for number, block in blocks:
        offset = 80000 + len(data)
        toc[number * 8:number * 8 + 4] = le32(offset)
        toc[number * 8 + 4:number * 8 + 8] = le32(len(block))
        data += block
    return bytes(toc) + bytes(data)

def make_loose_seen():
    code = bytearray()
    code += rl_marker(0)
    code += rl_line(1)
    code += rl_textout(sjis("単体のSEENブロック。"))
    code += b"\x00"
    return rl_scenario_plain(bytes(code))

def make_pdt10():
    w, h = 2, 2
    pixels = bytes([0xFF, 0x00, 0x00,  0x00, 0xFF, 0x00,  0x00, 0x00, 0xFF,  0xFF, 0xFF, 0xFF])  # BGR
    mask = bytes([0x40, 0x80, 0xC0, 0x10])
    colour = b"\xF0" + pixels          # 4 literal tokens, MSB-first
    mask_stream = b"\xF0" + mask
    mask_ofs = 0x20 + len(colour)
    out = bytearray(0x20)
    out[0:5] = b"PDT10"
    out[0x08:0x0C] = le32(0)           # patched below
    out[0x0C:0x10] = le32(w)
    out[0x10:0x14] = le32(h)
    out[0x1C:0x20] = le32(mask_ofs)
    out += colour
    out += mask_stream
    out[0x08:0x0C] = le32(len(out))
    return bytes(out)

def make_pdt11():
    w, h = 2, 1
    palette = [0x00FF0000, 0x0000FF00]  # LE u32: B, G, R, 0 → red, green
    out = bytearray(0x20)
    out[0:5] = b"PDT11"
    out[0x0C:0x10] = le32(w)
    out[0x10:0x14] = le32(h)
    out[0x1C:0x20] = le32(0)           # no mask
    for i, colour in enumerate(palette):
        out[0x20 + i * 4:0x24 + i * 4] = le32(colour)
    out += bytearray(0x420 - len(out))  # index table at 0x420
    for i in range(16):
        out[0x420 + i * 4:0x424 + i * 4] = le32(4 * (i % 2))  # distance table
    indices = b"\xC0" + bytes([0x00, 0x01])  # two literals, MSB-first
    out += indices
    out[0x08:0x0C] = le32(len(out))
    return bytes(out)

# ------------------------------------------------------------------ Siglus
# siglus_rs crates/siglus_assets/src/keys.rs SCENE_KEY (easy angou; identical
# to FuckGalEngine SceUnPacker decrypt_2's first 256 bytes). Extracted
# mechanically from the reference source.
SIGLUS_SCENE_KEY = bytes.fromhex(
    "70f8a6b0a1a5284fb52f48fae1e94bdeb74f62958be00380e7cf0f6b9201ebf8"
    "a288ce630438d26d8cd28876a792718f4eb68d017988830af9e92cdb67db9114"
    "d59a4e79172308960e1d15f9a5a06f5817c8a946da22fffd871242fba9b8676c"
    "916764f9d11ee450646ff20bde40e747f103cc2aad7f3421a06426986ced69f4"
    "b523086e7d92f6eb93f07a895ef9f87aafe8a948c2ac116b2b33a7400ddc7da7"
    "5bcfc831d177528d82ac41b873a54f267c0f39da5b374adea4490b7c17a343ae"
    "77066473c043a3185a0f9f024c7e8b019f2dae725413ff96ae0b3458cfe30078"
    "bee3f561e4877cfc80afc48d463a5dd036bce5607768084fbbabe27807e873bf"
)
assert len(SIGLUS_SCENE_KEY) == 256, len(SIGLUS_SCENE_KEY)

FM_STR = 20
FM_VOID = 0

def sg_xor_units(units, str_id):
    key = (28807 * str_id) & 0xFFFF
    return bytes(
        b for unit in units
        for b in struct.pack("<H", unit ^ key)
    )

def sg_push(form, value):
    return bytes([0x02]) + i32(form) + i32(value)

def sg_elm_point():
    return bytes([0x08])

def sg_text(read_flag=0):
    return bytes([0x31]) + i32(read_flag)

def sg_name():
    return bytes([0x32])

def sg_goto(label):
    return bytes([0x10]) + i32(label)

def sg_build_scene(strings, code):
    """Serialise a .ss scene (compiler.rs finish() order)."""
    out = bytearray(132)
    header = [0] * 33
    header[0] = 132
    # String index (offset/length in UTF-16 units).
    header[3] = len(out)
    header[4] = len(strings)
    unit_ofs = 0
    for value in strings:
        units = len(value.encode("utf-16-le")) // 2
        out += i32(unit_ofs)
        out += i32(units)
        unit_ofs += units
    header[5] = len(out)
    header[6] = len(strings)
    for sid, value in enumerate(strings):
        units = list(struct.unpack("<%dH" % (len(value.encode("utf-16-le")) // 2), value.encode("utf-16-le")))
        out += sg_xor_units(units, sid)
    # scn stream.
    header[1] = len(out)
    header[2] = len(code)
    out += code
    # Empty label / z_label / cmd_label / prop / cmd / namae / read_flag
    # tables (offset 0, count 0) — the engine tolerates absent sections and
    # the fixtures keep only the fields the text layer needs.
    for (i, v) in enumerate(header):
        out[i * 4:i * 4 + 4] = i32(v)
    return bytes(out)

def sg_easy_scene():
    strings = ["\u30b9\u30c8\u30fc\u30ea\u30fc\u547c\u3073", "\u300c\u30c6\u30b9\u30c8\u300d\u3060\u3088\u3002",
               "\u6b21\u306e\u30da\u30fc\u30b8\u3002"]
    code = bytearray()
    code += sg_elm_point()
    code += sg_push(FM_STR, 0)
    code += sg_name()
    code += sg_elm_point()
    code += sg_push(FM_STR, 1)
    code += sg_text(0)
    code += sg_elm_point()
    code += sg_push(FM_STR, 2)
    code += sg_text(1)
    code += sg_goto(0)
    return sg_build_scene(strings, bytes(code))

def sg_command_scene():
    strings = ["\u30b3\u30de\u30f3\u30c9\u4ed8\u304d", "\u4f1a\u8a71\u3060\u3088"]
    code = bytearray()
    code += bytes([0x01]) + i32(1)              # NL line 1
    code += sg_push(10, 5)                      # PUSH FM_INT (non-string)
    code += bytes([0x30]) + i32(0) + i32(0) + i32(0) + i32(-1)  # COMMAND empty form list
    code += sg_elm_point()
    code += sg_push(FM_STR, 0)
    code += sg_name()
    code += sg_elm_point()
    code += sg_push(FM_STR, 1)
    code += sg_text(0)
    code += bytes([0x16])                       # EOF
    return sg_build_scene(strings, bytes(code))

def sg_pack_header(scene_count, name_index_ofs, name_pool_ofs, name_cnt, data_index_ofs, data_ofs, compressed):
    """pack_scn header: signature + 23 x i32 (scene_pck.rs field order)."""
    out = bytearray()
    out += b"pack_scn"
    fields = [92]
    fields += [0, 0] * 6  # inc_prop .. inc_cmd_name (ofs,cnt pairs, empty)
    # scn_name_index(13,14) + scn_name(15,16)
    fields += [name_index_ofs, name_cnt, name_pool_ofs, name_cnt]
    # scn_data_index(17,18) + scn_data(19,20)
    fields += [data_index_ofs, scene_count, data_ofs, scene_count]
    # scn_data_exe_angou_mod(21), original_source_header_size(22)
    fields += [0, 92 if compressed else 0]
    for v in fields:
        out += i32(v)
    return bytes(out)

def sg_make_pack(scenes, compressed, with_names=True):
    # Name tables (plain UTF-16LE) for the scene files.
    names = [f"scene{n:02}" for n in range(len(scenes))] if with_names else [""] * len(scenes)
    name_index = bytearray()
    name_pool = bytearray()
    for n in names:
        unit_count = len(n.encode("utf-16-le")) // 2
        name_index += i32(len(name_pool) // 2) + i32(unit_count)
        name_pool += n.encode("utf-16-le")
    # Layout: header(100) + name index + name pool + data index + chunks.
    header_len = 100
    name_index_ofs = header_len
    name_pool_ofs = name_index_ofs + len(name_index)
    data_index_ofs = name_pool_ofs + len(name_pool)
    data_ofs = data_index_ofs + len(scenes) * 8
    head = sg_pack_header(len(scenes), name_index_ofs, name_pool_ofs, len(scenes), data_index_ofs, data_ofs, compressed)
    assert len(head) == header_len, len(head)
    out = bytearray(head)
    out += name_index
    out += name_pool
    index = bytearray()
    body = bytearray()
    for scene in scenes:
        stored = scene
        if compressed:
            payload = sg_lzss_pack(scene)
            stored = sg_xor_cycle(payload, SIGLUS_SCENE_KEY)
        index += i32(len(body)) + i32(len(stored))
        body += stored
    out += index
    assert len(out) == data_ofs, (len(out), data_ofs)
    out += body
    return bytes(out)

def sg_xor_cycle(data, key):
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))

def sg_lzss_pack(data):
    """Greedy Siglus LZSS (mirror of the Rust adapter's compressor)."""
    payload = bytearray()
    flags = 0
    bit = 0
    flag_pos = len(payload)
    payload.append(0)
    i = 0
    while i < len(data):
        best_len, best_dist = 0, 0
        if i + 2 <= len(data):
            for dist in range(1, min(0xFFF, i) + 1):
                start = i - dist
                l = 0
                while l < 17 and i + l < len(data) and data[start + l] == data[i + l]:
                    l += 1
                if l > best_len:
                    best_len, best_dist = l, dist
        if best_len >= 2:
            token = (best_dist << 4) | (best_len - 2)
            payload += le16(token)
            i += best_len
        else:
            flags |= 1 << bit
            payload.append(data[i])
            i += 1
        bit += 1
        if bit == 8:
            payload[flag_pos] = flags
            flags = 0
            bit = 0
            flag_pos = len(payload)
            payload.append(0)
    if bit > 0:
        payload[flag_pos] = flags
    else:
        payload.pop()
    out = bytearray()
    out += le32(len(payload) + 8)
    out += le32(len(data))
    out += payload
    return bytes(out)

# ------------------------------------------------------------- AliceSoft .ain
def ain_str(s):
    return sjis(s) + b"\x00"

def ain_type(data, struc, rank):
    return i32(data) + i32(struc) + i32(rank)

def ain_variable(name, atype, initval=False):
    # v≥12 variable record: name + name2 + type + [has_initval]
    out = ain_str(name) + ain_str("") + atype
    if initval:
        out += i32(0)  # has_initval = 0
    return out

def ain_msg1(strings):
    out = i32(len(strings)) + i32(0)  # count, msg1_uk
    for sid, s in enumerate(strings):
        plain = bytearray(sjis(s))
        enc = bytes((b + i + 0x60) & 0xFF for i, b in enumerate(plain))
        out += i32(len(enc)) + enc
    return out

def ain_build():
    version = 12
    body = bytearray()
    # VERS
    body += b"VERS" + i32(version)
    # CODE (plausible opcode stream: S_PUSH(0x41) + MSG(0x59) + ENDFUNC)
    code = bytearray()
    code += le16(0x0041) + i32(0)   # S_PUSH s[0]
    code += le16(0x0059) + i32(0)   # MSG m1[0]
    code += le16(0x007e) + i32(0)   # ENDFUNC fn0
    body += b"CODE" + i32(len(code)) + code
    # FUNC (v12: no is_label; full return types; is_lambda; crc)
    funcs = bytearray()
    funcs += i32(0) + ain_str("0") + ain_type(0, -1, 0) + i32(0) + i32(0) + i32(0) + i32(0)
    funcs += i32(6) + ain_str("main") + ain_type(0, -1, 0) + i32(0) + i32(0) + i32(0) + i32(0xABCD)
    funcs += i32(12) + ain_str("msg_test") + ain_type(0, -1, 0) + i32(0) + i32(1) + i32(0) + i32(0)
    funcs += ain_variable("local", ain_type(10, -1, 0), initval=True)
    body += b"FUNC" + i32(3) + funcs
    # GLOB (v12: name2 present, group_index present)
    glob = bytearray()
    glob += ain_str("gFlag") + ain_str("gFlag2") + ain_type(10, -1, 0) + i32(0)
    body += b"GLOB" + i32(1) + glob
    # STRT (v11+: interfaces; members with name2 + initval flag)
    strt = bytearray()
    strt += ain_str("CItem")
    strt += i32(0)  # nr_interfaces
    strt += i32(-1) + i32(-1)  # constructor, destructor
    strt += i32(1)  # nr_members
    strt += ain_variable("name", ain_type(12, -1, 0), initval=True)
    body += b"STRT" + i32(1) + strt
    # MSG1 (Rance IX+ obfuscated table)
    body += b"MSG1" + ain_msg1(["「テストメッセージ」", "二行目も表示。"])
    # MAIN / HLL0 / SWI0 / GVER
    body += b"MAIN" + i32(1)
    body += b"HLL0" + i32(0)
    body += b"SWI0" + i32(0)
    body += b"GVER" + i32(100)
    # STR0
    strings = ["テスト文字列", "AliceSoft", "", "アイテム"]
    str0 = i32(len(strings))
    for s in strings:
        str0 += ain_str(s)
    body += b"STR0" + str0
    # DELG (v≥7), OBJG (v≥5), ENUM (v≥12)
    body += b"DELG" + i32(0) + i32(0)
    body += b"OBJG" + i32(0)
    body += b"ENUM" + i32(0)
    return bytes(body), version

def ain_frame_plain(body):
    return body

def ain_frame_ai2(body):
    z = zlib.compress(body)
    return b"AI2\0\0\0\0\0" + le32(len(body)) + le32(len(z)) + z

# MT19937 (mt19937int.c), used to "encrypt" the alternate fixture.
class MT:
    N, M = 624, 397
    def __init__(self, seed):
        self.mt = [0] * self.N
        self.mt[0] = seed & 0xFFFFFFFF
        for i in range(1, self.N):
            self.mt[i] = (1812433253 * (self.mt[i-1] ^ (self.mt[i-1] >> 30)) + i) & 0xFFFFFFFF
        self.mti = self.N
    def genrand(self):
        N, M = self.N, self.M
        if self.mti >= N:
            MATRIX_A = 0x9908b0df
            for kk in range(N - M):
                y = (self.mt[kk] & 0x80000000) | (self.mt[kk+1] & 0x7fffffff)
                self.mt[kk] = self.mt[kk+M] ^ (y >> 1) ^ (MATRIX_A if y & 1 else 0)
            for kk in range(N - M, N - 1):
                y = (self.mt[kk] & 0x80000000) | (self.mt[kk+1] & 0x7fffffff)
                self.mt[kk] = self.mt[kk + (M - N)] ^ (y >> 1) ^ (MATRIX_A if y & 1 else 0)
            y = (self.mt[N-1] & 0x80000000) | (self.mt[0] & 0x7fffffff)
            self.mt[N-1] = self.mt[M-1] ^ (y >> 1) ^ (MATRIX_A if y & 1 else 0)
            self.mti = 0
        y = self.mt[self.mti]; self.mti += 1
        y ^= y >> 11
        y ^= (y << 7) & 0x9d2c5680
        y ^= (y << 15) & 0xefc60000
        y ^= y >> 18
        return y & 0xFFFFFFFF

def ain_frame_mt19937(body, seed=0x5D3E3):
    mt = MT(seed)
    return bytes(b ^ (mt.genrand() & 0xFF) for b in body)


# ------------------------------------------------------- LiveMaker exe + LSB
def lm_pstr(s):
    b = sjis(s)
    return le32(len(b)) + b

def lm_lp_simple(var_name, value):
    """LiveParser: one OpeData (To) with one Var operand and one Int operand."""
    ope = bytes([1]) + lm_pstr(var_name) + le32(2)  # type To, result var, 2 operands
    ope += bytes([0]) + lm_pstr(var_name)           # Param Var
    ope += bytes([1]) + i32(value)                  # Param Int
    return le32(1) + ope

def lm_twd_char(ch, condition=0, link=0, speed=10, decorator=0):
    code = int.from_bytes(sjis(ch), "big")
    out = bytes([0x01]) + i32(condition) + i32(link) + le32(speed)
    out += struct.pack("<H", code & 0xFFFF)  # u16 LE of big-endian CP932
    out += i32(decorator)
    return out

def lm_twd_return(break_type, condition=0):
    return bytes([0x03]) + i32(condition) + bytes([break_type])

def lm_tpword(chars, version=105):
    body = b"".join(lm_twd_char(c) for c in chars) + lm_twd_return(1) + b"".join(lm_twd_char(c) for c in "あいう")
    out = b"TpWord" + b"105"
    out += le32(1)                      # decorators
    # TDecorate: count, unk2..unk4 (u32), unk5/unk6 (u8), unk7 (u32, v>=100),
    # unk8, ruby, unk10, unk11 (u32, v>=100).
    out += le32(len(chars) + 3) + le32(0) * 3 + bytes([0, 0]) + le32(0)
    out += lm_pstr("") + lm_pstr("")    # unk8, ruby
    out += le32(0) + le32(0)            # unk10, unk11
    out += le32(1)                      # conditions (v>=104)
    out += le32(len(chars) + 3) + lm_pstr("hist")
    out += le32(0)                      # links (v>=105)
    out += le32(len(chars) + 1 + 3) + body  # glyph COUNT (not bytes)
    return out

def lm_text_ins(tpword, line_no=0, indent=0):
    header = bytes([0x14]) + le32(indent) + bytes([0, 0]) + le32(line_no)
    return header + le32(len(tpword)) + tpword + lm_lp_simple("____target", 0) + lm_lp_simple("____hist", 0) + lm_lp_simple("____wait", 0) + lm_lp_simple("____stop", 0)

def lm_command(cmd_type, payload, line_no=0, indent=0):
    return bytes([cmd_type]) + le32(indent) + bytes([0, 0]) + le32(line_no) + payload

def lm_build_lsb():
    version = 117
    out = bytearray()
    out += le32(version)
    out += bytes([0])                   # flags
    out += le32(64)                     # command types
    out += le32(22)                     # param stream size (ceil(174/8))
    out += bytes(64 * 22)               # all param flags clear
    commands = bytearray()
    commands += lm_command(0x03, lm_pstr("start"))                # Label
    commands += lm_command(0x0E, lm_lp_simple("____dummy", 0))    # Calc
    commands += lm_text_ins(lm_tpword("「テスト」"))
    commands += lm_command(0x03, lm_pstr("end"), line_no=40)      # Label
    commands += lm_command(0x04, lm_pstr("") + le32(40) + lm_lp_simple("____cond", 0))  # Jump
    out += le32(5)
    out += commands
    return bytes(out)

def lm_obfuscate_names(names):
    key = 0
    stream = []
    for _ in range(1024):
        key = ((key << 2) + key + 0x75D6EE39) & 0xFFFFFFFF
        stream.append(key & 0xFF)
    out = bytearray()
    idx = 0
    for n in names:
        b = sjis(n)
        out += le32(len(b))
        for byte in b:
            out.append(byte ^ stream[idx % 1024])
            idx += 1
    return bytes(out), stream

# pylivemaker scramble.py LMScramble (== GARbro TpScramble) for the
# LiveMaker Pro chunk-shuffle payloads.
class LmScramble:
    FACTORS = (0x7DD4FFC7, 0x5D4, 0x6F0, 0x13FB)
    def __init__(self, seed=0):
        if seed == 0:
            seed = 0xFFFFFFFF
        self.state = []
        for _ in range(5):
            seed ^= (seed << 13) & 0xFFFFFFFF
            seed ^= seed >> 17
            seed ^= (seed << 5) & 0xFFFFFFFF
            self.state.append(seed)
        for _ in range(19):
            self.rand()
    def rand(self):
        x = (self.FACTORS[0] * self.state[3] + self.FACTORS[1] * self.state[2]
             + self.FACTORS[2] * self.state[1] + self.FACTORS[3] * self.state[0]
             + self.state[4]) & 0xFFFFFFFFFFFFFFFF
        self.state[4] = x >> 32
        self.state[3] = self.state[2]
        self.state[2] = self.state[1]
        self.state[1] = self.state[0]
        self.state[0] = x & 0xFFFFFFFF
        return self.state[0]
    def random(self):
        return self.rand() / 0x100000000
    def randint(self, low, high):
        return low + int(self.random() * (high - low + 1))
    @classmethod
    def randseq(cls, count, seed):
        s = cls(seed)
        values = list(range(count))
        seq = [0] * count
        i = 0
        while values:
            n = 0 if len(values) == 1 else s.randint(0, len(values) - 2)
            seq[values.pop(n)] = i
            i += 1
        return seq

def lm_scramble_bytes(data, chunk_size, stored_seed):
    """Inverse of pylivemaker scramble.decrypt: stored chunk seq[p] := plain p."""
    out = struct.pack("<iI", chunk_size, stored_seed)
    if not data:
        return out
    n = (len(data) + chunk_size - 1) // chunk_size
    seq = LmScramble.randseq(n, stored_seed ^ 0xF8EA)
    chunks = [b""] * n
    for p in range(n):
        chunks[seq[p]] = data[p * chunk_size:(p + 1) * chunk_size]
    return out + b"".join(chunks)

def lm_build_exe():
    lsb = lm_build_lsb()
    import zlib as _z
    lsb_stored = _z.compress(lsb)
    txt = sjis("readme")
    # LiveMaker Pro entry (compress type 2): pylivemaker scramble.py
    # LMScramble chunk-shuffle of a small LSB payload.
    pro_lsb = lm_build_lsb()
    pro_stored = lm_scramble_bytes(pro_lsb, 9, 0x5EED)
    names = ["ゲームメイン.lsb", "readme.txt", "プロ.lsb"]
    enc_names, stream = lm_obfuscate_names(names)
    # Directory layout: 'vf' + version + count + names + offsets + types +
    # unk1 + checksums + encrypt flags + data.
    count = 3
    names_region = enc_names
    offsets_region_len = (count + 1) * 8
    stub_len = 0x40
    dir_len = stub_len + 10 + len(names_region) + offsets_region_len + count * (1 + 4 + 4 + 1)
    data_start = dir_len
    # Entry offsets are directory-relative (pylivemaker: archive_offset +
    # offset), so the first entry starts after the whole directory.
    dir_size = 10 + len(names_region) + offsets_region_len + count * (1 + 4 + 4 + 1)
    offs = [dir_size, dir_size + len(lsb_stored), dir_size + len(lsb_stored) + len(txt),
            dir_size + len(lsb_stored) + len(txt) + len(pro_stored)]
    def crc32_py(data):
        crc = 0xFFFFFFFF
        for byte in data:
            crc ^= byte
            for _ in range(8):
                mask = (crc & 1) * 0xEDB88320
                crc = (crc >> 1) ^ mask
        return crc ^ 0xFFFFFFFF
    out = bytearray()
    out += b"MZ"                       # PE stub header
    out += bytes(0x40 - 2)             # pad the stub to 0x40
    out += b"vf" + le32(102) + le32(count)
    out += names_region
    low, high = [], []
    key_lo = 0
    key_hi = 0
    for i in range(count + 1):
        key_lo = ((key_lo << 2) + key_lo + 0x75D6EE39) & 0xFFFFFFFF
        key_hi = ((key_hi << 2) + key_hi + 0x75D6EE39) & 0xFFFFFFFF
        low.append(offs[i] ^ key_lo)
        high.append((0 if offs[i] < (1 << 32) else 0xFFFFFFFF) ^ key_hi)
    for i in range(count + 1):
        out += le32(low[i]) + le32(high[i])
    out += bytes([0, 1, 2])           # zlib, raw, LM-Pro encrypted
    out += le32(0) * 3                 # unk1
    out += le32(crc32_py(lsb_stored)) + le32(crc32_py(txt)) + le32(crc32_py(pro_stored))
    out += bytes([0, 0, 1])           # encrypt flags (nonzero for LM-Pro)
    assert len(out) == data_start, (len(out), data_start)
    out += lsb_stored + txt + pro_stored
    out += le32(0x40) + b"lv"          # trailer: archive offset + 'lv'
    return bytes(out)

# ------------------------------------------------------------------ main
def main():
    with open(os.path.join(OUT, "seen.txt"), "wb") as f:
        f.write(make_seen_txt())
    with open(os.path.join(OUT, "seen9001.txt"), "wb") as f:
        f.write(make_loose_seen())
    with open(os.path.join(OUT, "cursor.pdt"), "wb") as f:
        f.write(make_pdt10())
    with open(os.path.join(OUT, "palette.pdt"), "wb") as f:
        f.write(make_pdt11())
    easy = sg_easy_scene()
    cmd = sg_command_scene()
    with open(os.path.join(OUT, "scene_single.ss"), "wb") as f:
        f.write(easy)
    with open(os.path.join(OUT, "scene.pck"), "wb") as f:
        f.write(sg_make_pack([easy, cmd], compressed=False))
    with open(os.path.join(OUT, "scene_compressed.pck"), "wb") as f:
        f.write(sg_make_pack([easy, cmd], compressed=True))
    with open(os.path.join(OUT, "gamemain.lsb"), "wb") as f:
        f.write(lm_build_lsb())
    with open(os.path.join(OUT, "livemaker_game.exe"), "wb") as f:
        f.write(lm_build_exe())
    body, _version = ain_build()
    with open(os.path.join(OUT, "game.ain"), "wb") as f:
        f.write(ain_frame_ai2(body))
    with open(os.path.join(OUT, "game_enc.ain"), "wb") as f:
        f.write(ain_frame_mt19937(body))
    print("tier3 fixtures written")

if __name__ == "__main__":
    main()
