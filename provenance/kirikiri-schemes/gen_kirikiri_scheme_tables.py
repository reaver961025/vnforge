#!/usr/bin/env python3
"""Regenerate kirikiri_scheme_tables.rs from scripts/xp3_embedded_schemes.json
(data extracted from GARbro Formats.dat v148 with a NRBF parser)."""

import json

SRC = "/home/z/my-project/scripts/xp3_embedded_schemes.json"
DST = "/home/z/my-project/vnforge/crates/vnforge-engines/src/kirikiri_scheme_tables.rs"


def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def main() -> None:
    keep = json.load(open(SRC))
    lines = [
        "//! Embedded per-title XP3 crypt parameters, extracted from GARbro",
        "//! `ArcFormats/Resources/Formats.dat` (v148) with a NRBF parser.",
        "//! These cover the parameterized ICrypt schemes whose key material",
        "//! GARbro ships in its scheme database; users select the scheme by",
        "//! title or by explicit parameters via `VNFORGE_KIRIKIRI_CRYPT`.",
        "",
    ]

    lines.append("/// (title, mask, key_seq) for SmxCrypt.")
    lines.append("pub(crate) static SMX_TABLES: &[(&str, u32, &[u8])] = &[")
    for e in keep["smx"]:
        seq = ", ".join(str(b) for b in e["key_seq"])
        lines.append(f'    ("{esc(e["title"])}", {e["mask"]}, &[{seq}]),')
    lines.append("];")
    lines.append("")

    lines.append("/// (title, seed) for AkabeiCrypt (MadoCrypt inherits with its own seeds).")
    lines.append("pub(crate) static AKABEI_SEEDS: &[(&str, u32)] = &[")
    for e in keep["akabei"]:
        lines.append(f'    ("{esc(e["title"])}", {e["seed"]}),')
    lines.append("];")
    lines.append("pub(crate) static MADO_SEEDS: &[(&str, u32)] = &[")
    for e in keep["mado"]:
        lines.append(f'    ("{esc(e["title"])}", {e["seed"]}),')
    lines.append("];")
    lines.append("")

    lines.append("/// (title, key_xor, first_xor, zero_xor) for SmileCrypt.")
    lines.append("pub(crate) static SMILE_PARAMS: &[(&str, u32, u8, u8)] = &[")
    for e in keep["smile"]:
        lines.append(
            f'    ("{esc(e["title"])}", {e["key_xor"]}, {e["first_xor"]}, {e["zero_xor"]}),'
        )
    lines.append("];")
    lines.append("")

    lines.append("/// (title, byte key) for StripeCrypt.")
    lines.append("pub(crate) static STRIPE_KEYS: &[(&str, u8)] = &[")
    for e in keep["stripe"]:
        lines.append(f'    ("{esc(e["title"])}", {e["key"]}),')
    lines.append("];")
    lines.append("")

    lines.append("/// (title, byte key) for XorCrypt.")
    lines.append("pub(crate) static XOR_KEYS: &[(&str, u8)] = &[")
    for e in keep["xor"]:
        lines.append(f'    ("{esc(e["title"])}", {e["key"]}),')
    lines.append("];")
    lines.append("")

    lines.append("/// PURELY x CATION PuCa override tables (hash → key byte).")
    lines.append("pub(crate) static PUCA_HASH_TABLE: &[u32] = &[")
    puca = keep["puca"][0]
    ht = ", ".join(str(x) for x in puca["hash_table"])
    lines.append(f"    {ht},")
    lines.append("];")
    lines.append("pub(crate) static PUCA_KEY_TABLE: &[u8] = &[")
    kt = ", ".join(str(x) for x in puca["key_table"])
    lines.append(f"    {kt},")
    lines.append("];")
    lines.append("")

    open(DST, "w").write("\n".join(lines))
    print(f"written {len(lines)} lines to {DST}")


if __name__ == "__main__":
    main()
