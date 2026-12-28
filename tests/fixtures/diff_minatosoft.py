#!/usr/bin/env python3
"""Differential harness: run Jannabie/Minato-Arch (the public reference
implementation) over vnforge's minatosoft fixtures and byte-compare with the
vnforge CLI. Usage:

    VNFORGE_MINATO_REF=/path/to/Minato-Arch python3 diff_minatosoft.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(os.path.join(HERE, "..", "..", "target", "debug", "vnforge"))
REF = os.environ.get("VNFORGE_MINATO_REF")
FIX = os.path.join(HERE, "minatosoft.pac")

sys.path.insert(0, REF)  # noqa: E402
import minatosoft_pac  # type: ignore
import majikoi_bin_tool  # type: ignore


def digest(root):
    out = {}
    for r, _, files in os.walk(root):
        for f in files:
            full = os.path.join(r, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
    return out


def reference_segments(pac_path):
    """(index -> raw bytes) of TEXT/VOICE_DIALOGUE segments, per the
    reference's own classifier."""
    entries, pac_data, _ = minatosoft_pac.read_pac(pac_path)
    script_entry = next(e for e in entries if e["name"].endswith(".bin"))
    blob = minatosoft_pac.extract_file(script_entry, pac_data)
    script = blob[majikoi_bin_tool.find_script_start(blob) + len(majikoi_bin_tool.MARKER):]
    segs = majikoi_bin_tool.split_script_blob(script)
    return {
        s.index: majikoi_bin_tool.escaped_text_to_bytes(s.raw)
        for s in segs
        if s.kind in ("TEXT", "VOICE_DIALOGUE")
    }


def main():
    ok = True
    td = tempfile.mkdtemp()

    # 1. unpack: reference vs vnforge CLI, byte-identical files.
    rd, vd = os.path.join(td, "ref"), os.path.join(td, "vn")
    minatosoft_pac.unpack(FIX, rd)
    subprocess.run([BIN, "unpack", FIX, "--output", vd], check=True, capture_output=True)
    r, v = digest(rd), digest(vd)
    r.pop("manifest.json", None)
    match = r == v
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] unpack: {len(v)} files identical")

    # 2. script segments: the reference's classifier vs vnforge extract-text.
    ref_texts = reference_segments(FIX)
    text_json = os.path.join(td, "text.json")
    subprocess.run(
        [BIN, "extract-text", FIX, "--output", text_json], check=True, capture_output=True
    )
    with open(text_json, encoding="utf-8") as f:
        vn = json.load(f)
    v_texts = {}
    for e in vn:
        _file, idx = e["id"].rsplit(":", 1)
        v_texts[int(idx)] = e["source"].encode("shift-jis", errors="replace")
    match = ref_texts == v_texts
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] script text: {len(ref_texts)} TEXT/"
          f"VOICE_DIALOGUE segments identical")

    # 3. repack: vnforge rebuild with translations, re-read by the reference.
    tmap = {e["id"]: e["source"] + "★" for e in vn}
    tpath = os.path.join(td, "t.json")
    outp = os.path.join(td, "out.pac")
    with open(tpath, "w", encoding="utf-8") as f:
        json.dump(tmap, f, ensure_ascii=False)
    subprocess.run(
        [BIN, "repack", FIX, "--translations", tpath, "--output", outp],
        check=True, capture_output=True,
    )
    # The reference must be able to read the rebuilt archive back.
    t2 = reference_segments(outp)
    expect = {i: b + "★".encode("shift-jis") for i, b in ref_texts.items()}
    match = t2 == expect
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] repack: reference re-reads the "
          f"rebuilt archive, translations present")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
