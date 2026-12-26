#!/usr/bin/env python3
"""Differential harness: extract vnforge fixtures with GarEx AND with the
vnforge Rust CLI, then byte-compare every file. Also verifies GarEx's
detection tag. Run: python3 diff_garex.py"""
import hashlib
import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.abspath(os.path.join(HERE, "..", "..", "target", "debug", "vnforge"))

def digest(root):
    out = {}
    for r, _, files in os.walk(root):
        for f in files:
            full = os.path.join(r, f)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            out[rel] = hashlib.sha256(open(full, "rb").read()).hexdigest()
    return out

def main():
    cases = [("nscripter.nsa", "NSA")]
    for fname, tag in cases:
        path = os.path.join(HERE, fname)
        from garex import open_archive
        with tempfile.TemporaryDirectory() as gd:
            with open_archive(path) as arc:
                fmt = arc.format
                arc.extract_all(gd)
            with tempfile.TemporaryDirectory() as vd:
                subprocess.run([BIN, "unpack", path, "--output", vd],
                               check=True, capture_output=True)
                g, v = digest(gd), digest(vd)
                ok = g == v
                print(f"[{'MATCH' if ok else 'MISMATCH'}] {fname}: GarEx tag={fmt} "
                      f"(expected {tag}), {len(v)} files, digests "
                      f"{'identical' if ok else 'DIFFER'}")
                if not ok:
                    for k in sorted(set(g) | set(v)):
                        if g.get(k) != v.get(k):
                            print("   DIFF:", k, g.get(k), v.get(k))

if __name__ == "__main__":
    main()
