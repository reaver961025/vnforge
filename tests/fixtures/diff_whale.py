#!/usr/bin/env python3
"""Differential harness: run vn-tools/whale-tools (the public reference
implementation) over vnforge's whale fixtures and byte-compare with the
vnforge CLI. The reference hardcodes the game title; the repo's own README
documents that adapting to another game means changing that constant, so
the harness patches it to the fixture's title. Usage:

    VNFORGE_WHALE_REF=/path/to/whale-tools python3 diff_whale.py
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(os.path.join(HERE, "..", "..", "target", "debug", "vnforge"))
REF = os.environ.get("VNFORGE_WHALE_REF")
FIX = os.path.join(HERE, "whale.dat")
LST = os.path.join(HERE, "whale_names.lst")
TITLE = "vnforge whale fixture"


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
    # Patched copy of the reference (title constant only).
    refdir = os.path.join(td, "refsrc")
    os.makedirs(refdir)
    for f in ("archiver", "open_ext.py", "crc64.py"):
        shutil.copy(os.path.join(REF, f), os.path.join(refdir, f))
    src = open(os.path.join(refdir, "archiver"), encoding="utf-8").read()
    src = re.sub(r'GAME_TITLE = ".*"', f'GAME_TITLE = "{TITLE}"', src)
    with open(os.path.join(refdir, "archiver"), "w", encoding="utf-8") as fh:
        fh.write(src)

    # 1. reference unpack (with the names list) vs vnforge CLI.
    rd, vd = os.path.join(td, "ref"), os.path.join(td, "vn")
    res = subprocess.run(
        [sys.executable, os.path.join(refdir, "archiver"), "-u", FIX, rd, "--filenames", LST],
        capture_output=True, text=True,
    )
    if res.returncode != 0:
        print("reference unpack failed:", res.stderr[-500:])
        return 1
    env = dict(os.environ)
    env["VNFORGE_WHALE_TITLE"] = TITLE
    env["VNFORGE_WHALE_NAMES"] = LST
    subprocess.run([BIN, "unpack", FIX, "--output", vd], check=True, capture_output=True, env=env)
    r, v = digest(rd), digest(vd)
    match = r == v
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] unpack: {len(v)} files identical "
          f"(scripts, de-obfuscated assets, plain assets)")

    # 2. reference pack over the reference-unpacked folder re-reads clean.
    packed = os.path.join(td, "refpack.dat")
    res = subprocess.run(
        [sys.executable, os.path.join(refdir, "archiver"), "-p", rd, packed],
        capture_output=True, text=True,
    )
    if res.returncode != 0:
        print("reference pack failed:", res.stderr[-500:])
        return 1
    rd2 = os.path.join(td, "ref2")
    subprocess.run(
        [sys.executable, os.path.join(refdir, "archiver"), "-u", packed, rd2, "--filenames", LST],
        capture_output=True, text=True, check=True,
    )
    r2 = digest(rd2)
    match = r == r2
    ok &= match
    print(f"[{'MATCH' if match else 'MISMATCH'}] reference pack/unpack round-trip of the "
          f"same files (context check)")

    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
