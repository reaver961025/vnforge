# Kirikiri scheme table provenance

These files document how `src/kirikiri_scheme_tables.rs` was generated:

- `gen_kirikiri_scheme_tables.py` — scanner that extracts the 256-byte decryption tables for CzCrypt/Rhapsody/PuCa/Gensou/Smx from a game exe (GARbro `Formats.dat` signature-driven).
- `xp3_embedded_schemes.json` — scheme descriptors (signature, filters, param layout) taken from GARbro `Formats.dat`.
- `xp3_scheme_params.json` — full parameter tables extracted from the GARbro database (used to generate the embedded Rust tables).

Regenerate: `python provenance/kirikiri-schemes/gen_kirikiri_scheme_tables.py` (needs a GARbro `Formats.dat`). The generated file is committed; end users never run this.
