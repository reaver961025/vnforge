#!/usr/bin/env python3
"""Differential harness: run vn-tools/propeller-tools (the public reference
implementation) over vnforge's propeller fixtures and compare with the
vnforge CLI. Usage:

    VNFORGE_PROPELLER_REF=/path/to/propeller-tools python3 diff_propeller.py
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(os.path.join(HERE, "..", "..", "target", "debug", "vnforge"))
REF = os.environ.get("VNFORGE_PROPELLER_REF")

sys.path.insert(0, REF)  # noqa: E402


def digest(root):
    out = {}
    for r, _, files in os.walk(root):
        for f in files:
            full = os.path.join(r, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
    return out


def main():
    ok = True
    td = tempfile.mkdtemp()

    # 1. MPK unpack: reference vs vnforge CLI, byte-identical files.
    from importlib.machinery import SourceFileLoader
    mpk = SourceFileLoader("mpk_archiver", os.path.join(REF, "mpk_archiver")).load_module()
    mgr = SourceFileLoader("mgr_converter", os.path.join(REF, "mgr_converter")).load_module()

    rd, vd = os.path.join(td, "ref"), os.path.join(td, "vn")
    mpk.unpack_mpk(os.path.join(HERE, "propeller.mpk"), rd)
    subprocess.run([BIN, "unpack", os.path.join(HERE, "propeller.mpk"), "--output", vd],
                   check=True, capture_output=True)
    r, v = digest(rd), digest(vd)
    match = r == v
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] mpk unpack: {len(v)} files identical")

    # 2. MGR unpack: compare BMPs.
    rd2, vd2 = os.path.join(td, "refmgr"), os.path.join(td, "vnmgr")
    mgr.unpack_mgr(os.path.join(HERE, "propeller.mgr"), rd2)
    subprocess.run([BIN, "unpack", os.path.join(HERE, "propeller.mgr"), "--output", vd2],
                   check=True, capture_output=True)
    r, v = digest(rd2), digest(vd2)
    match = r == v
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] mgr unpack: {len(v)} BMPs identical")

    # 3. MSC decompile: the reference's text view vs vnforge extract-text.
    from importlib.machinery import SourceFileLoader
    msc = SourceFileLoader("msc_compiler", os.path.join(REF, "msc_compiler")).load_module()
    decomp = os.path.join(td, "ref.txt")
    msc.decompile_msc(os.path.join(HERE, "propeller.msc"), decomp)
    ref_lines = open(decomp, encoding="utf-8").read().splitlines()
    ref_dialogs = [json.loads(l.split(" ", 2)[2])[2] for l in ref_lines
                   if l.startswith("05 00 ")]
    tj = os.path.join(td, "text.json")
    subprocess.run([BIN, "extract-text", os.path.join(HERE, "propeller.msc"), "--output", tj],
                   check=True, capture_output=True)
    vn_dialogs = [e["source"] for e in json.load(open(tj, encoding="utf-8"))]
    match = ref_dialogs == vn_dialogs
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] msc text: {len(ref_dialogs)} dialogs identical")

    # 4. Translated rebuild: reference decompiles our rebuilt MSC.
    # ids for the MPK repack come from extract-text on the MPK itself
    tj_mpk = os.path.join(td, "text_mpk.json")
    subprocess.run([BIN, "extract-text", os.path.join(HERE, "propeller.mpk"), "--output", tj_mpk],
                   check=True, capture_output=True)
    tmap = {e["id"]: "【" + e["source"] + "】" for e in json.load(open(tj_mpk, encoding="utf-8"))}
    tpath, outp = os.path.join(td, "t.json"), os.path.join(td, "out.mpk")
    with open(tpath, "w", encoding="utf-8") as f:
        json.dump(tmap, f, ensure_ascii=False)
    subprocess.run([BIN, "repack", os.path.join(HERE, "propeller.mpk"),
                    "--translations", tpath, "--output", outp],
                   check=True, capture_output=True)
    rd3 = os.path.join(td, "ref3")
    mpk.unpack_mpk(outp, rd3)
    decomp2 = os.path.join(td, "re2.txt")
    msc.decompile_msc(os.path.join(rd3, "ev01.msc"), decomp2)
    lines2 = open(decomp2, encoding="utf-8").read().splitlines()
    dialogs2 = [json.loads(l.split(" ", 2)[2])[2] for l in lines2 if l.startswith("05 00 ")]
    expect = ["【" + d + "】" for d in ref_dialogs]
    match = dialogs2 == expect
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] translated repack: reference re-decompiles "
          f"the rebuilt MPK with translations")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
