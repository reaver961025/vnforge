#!/usr/bin/env python3
"""Circus "Mes" engine `.mes` script fixtures (two header layouts).

Python port of cokkeijigen/MesTextTool `script_view.cpp` /
`script_info.cpp` / `script_helper.cpp` semantics (the GPL-3 reference;
values used here are the published format facts):

offset1 layout (init_by_offset1):
  0x00 head[0]: i32 label_count
  0x04 labels: i32 × label_count (at 0x08 when head[1] == 3)
  head[1]==3 ? version token is 3 bytes : (version & 0xFF00) ? 2 : 1
  code_off = label_count*4 + 4; version token at code_off; tokens after

offset2 layout (init_by_offset2):
  0x00 head[0]: i32 stride count
  0x08 labels: i32 view of (code_off-4)/4 entries
  code_off = head[0]*6 + 4; u16 version + 1 byte; tokens after

Token stream (inclusive opcode ranges, per-game):
  uint8x2  [op][a][b]                      len 3
  uint8str [op][u8][NUL string]            len 2 + strlen+1
  string   [op][NUL string]                len 1 + strlen+1
  encstr   [op][NUL string]                stored = plain - enckey per byte
  uint16x4 [op][u16 x4]                    len 9
Text export: encstr tokens (bytes + enckey) and plain-string tokens whose
opcode is in the per-game opstrs list. Import: opcode + text + NUL, with
encstr bytes - enckey; labels are re-anchored exactly like
`script_helper::script_import` (start-match for labels at 0x04, the
0x03/0x04-opcode walk for labels at 0x08, top byte preserved).

Fixtures use free content. `circus.mes` = game "ef" (Eternal Fantasy,
offset1, version 0x466A); `circus2.mes` = "dc4" (offset2, version
0xAAB6) — both from the published table.
"""
import os
import struct

OUT = os.path.dirname(os.path.abspath(__file__)) or "."

EF = dict(
    name="ef", offset=1, version=0x466A,
    sections=[(0x00, 0x28), (0x2A, 0x2F), (0x30, 0x4A), (0x4B, 0x4E), (0x4F, 0xFF)],
    enckey=0x20, opstrs=[0x36, 0x46],
)
DC4 = dict(
    name="dc4", offset=2, version=0xAAB6,
    sections=[(0x00, 0x3A), (0x3B, 0x47), (0x48, 0x68), (0x69, 0x6D), (0x6E, 0xFF)],
    enckey=0x20, opstrs=[0x5D],
)


def enc(game, text):
    """encstr on-disk form: each byte minus the enckey."""
    b = text.encode("shift-jis")
    return bytes((x - game["enckey"]) & 0xFF for x in b)


def token_uint8x2(op, a, b):
    return bytes([op, a, b]), None


def token_uint8str(op, arg, s):
    return bytes([op, arg]) + s.encode("shift-jis") + b"\x00", None


def token_string(op, s):
    return bytes([op]) + s.encode("shift-jis") + b"\x00", ("plain", op, s)


def token_encstr(op, s, game):
    return bytes([op]) + enc(game, s) + b"\x00", ("enc", op, s)


def token_uint16x4(op, vals):
    assert len(vals) == 4
    return bytes([op]) + b"".join(struct.pack("<H", v) for v in vals), None


def sec_contains(sec, op):
    beg, end = sec
    return not (beg == end == 0xFF) and beg <= op <= end


def parse_tokens(game, asmbin):
    """Mirror of script_view::token_parse (validation on generation)."""
    s1, s2, s3, s4, s5 = game["sections"]
    toks = []
    off = 0
    while off < len(asmbin):
        op = asmbin[off]
        if sec_contains(s1, op):
            length = 3
        elif sec_contains(s2, op):
            length = 2
            while asmbin[off + length - 1] != 0:
                length += 1
        elif sec_contains(s3, op) or sec_contains(s4, op):
            length = 1
            while asmbin[off + length - 1] != 0:
                length += 1
        elif sec_contains(s5, op):
            length = 9
        else:
            raise ValueError(f"opcode {op:#x} outside every section at {off:#x}")
        toks.append((off, length, op))
        off += length
    assert off == len(asmbin)
    return toks


def build_offset1(game, tokens, label_targets):
    """tokens: list of (bytes, export_info); label_targets: token indexes.

    Layout per script_view::init_by_offset1: i32 label_count at 0, then
    the label_count i32 labels at 4 (the reference's `head[1]` check
    reads labels[0] — == 3 selects the alt layout). code_off =
    label_count*4 + 4, version token there, tokens after.
    """
    label_count = len(label_targets)
    version_len = 2 if game["version"] & 0xFF00 else 1
    code_off = label_count * 4 + 4
    version_token = {1: bytes([game["version"] & 0xFF]),
                     2: struct.pack("<H", game["version"])}[version_len]
    asmbin = b"".join(t[0] for t in tokens)
    parse_tokens(game, asmbin)  # self-validation
    token_offsets = []
    acc = 0
    for t in tokens:
        token_offsets.append(acc)
        acc += len(t[0])
    labels = [token_offsets[i] + version_len for i in label_targets]
    assert labels[0] != 3, "labels[0] == 3 would select the alt layout"
    out = struct.pack("<i", label_count)
    out += b"".join(struct.pack("<i", v) for v in labels)
    assert len(out) == code_off
    out += version_token + asmbin
    return out


def build_offset2(game, tokens, label_ops):
    """label_ops: number of 0x03/0x04 tokens that re-anchor labels."""
    n = 4  # stride count -> code_off = 6*4 + 4 = 28
    code_off = n * 6 + 4
    version_token = struct.pack("<H", game["version"]) + b"\x00"
    asmbin = b"".join(t[0] for t in tokens)
    parse_tokens(game, asmbin)
    # header region [0, code_off): head[0], head[1], then label bytes at 8.
    # The i32 label view spans (code_off-4)/4 entries from offset 8, which
    # per the reference overlaps the version token — lay the image out and
    # read the label slots back from the final bytes, exactly as the tool's
    # reinterpret_cast does.
    label_slot_count = (code_off - 4) // 4
    image = bytearray(code_off)
    struct.pack_into("<i", image, 0, n)
    # script_info::query requires head[1] == 3 for offset2 games.
    struct.pack_into("<i", image, 4, 3)
    # token-anchored label values (start + length like script_import);
    # only the slots reached by 0x03/0x04 tokens are ever written, and
    # they always land inside the header image in this fixture.
    token_offsets = []
    acc = 0
    for t in tokens:
        token_offsets.append((acc, len(t[0])))
        acc += len(t[0])
    li = 0
    for idx, (t, info) in enumerate(tokens):
        op = t[0]
        if op in (0x03, 0x04) and li < label_slot_count:
            slot = 8 + li * 4
            assert slot + 4 <= code_off, "label slot outside header image"
            # value: token start + token length, top byte zero
            val = token_offsets[idx][0] + token_offsets[idx][1]
            struct.pack_into("<I", image, slot, val & 0x00FFFFFF)
            li += 1
    out = bytes(image) + version_token + asmbin
    return out


def build():
    # --- offset1: "ef" -------------------------------------------------
    ef_tokens = [
        token_uint8x2(0x10, 1, 2),
        token_string(0x36, "最初から始める"),                    # opstr → text
        token_encstr(0x4B, "「おはよう」と彼女は言った。", EF),  # encstr → text
        token_uint16x4(0x60, [1, 2, 3, 4]),
        token_encstr(0x4C, "風の音だけが響いている。", EF),
        token_uint8str(0x2A, 1, "system-string"),
        token_string(0x30, "bg01.png"),                          # plain, not opstr
    ]
    # labels anchored to token 0 and token 2
    ef_out = build_offset1(EF, ef_tokens, label_targets=[0, 2])
    with open(os.path.join(OUT, "circus.mes"), "wb") as f:
        f.write(ef_out)
    print("circus.mes", len(ef_out), "bytes (ef, offset1, version 0x466A)")

    # --- offset2: "dc4" ------------------------------------------------
    dc4_tokens = [
        token_uint8x2(0x03, 0, 1),                # label re-anchor opcode
        token_string(0x5D, "物語のはじまりに戻る"),  # opstr → text
        token_encstr(0x69, "「また会えたね」と笑う。", DC4),
        token_uint8x2(0x04, 0, 2),                # label re-anchor opcode
        token_encstr(0x6A, "白い雪が積もっている。", DC4),
        token_uint16x4(0x70, [5, 6, 7, 8]),
    ]
    dc4_out = build_offset2(DC4, dc4_tokens, label_ops=2)
    with open(os.path.join(OUT, "circus2.mes"), "wb") as f:
        f.write(dc4_out)
    print("circus2.mes", len(dc4_out), "bytes (dc4, offset2, version 0xAAB6)")


if __name__ == "__main__":
    build()
