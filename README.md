# vnforge

Universal unpacking, text-extraction and reassembly tool for Japanese visual novels, written in Rust.

vnforge identifies the engine of a VN archive, unpacks it byte-faithfully, extracts translatable text into a normalized JSON intermediate format, and rebuilds a loadable archive with translations applied — preserving structure, encoding (Shift-JIS / UTF-8 / UTF-16) and per-format compression.

```
vnforge detect   game.xp3                # → kirikiri (confidence 1.00)
vnforge unpack   game.xp3 -o out/         # byte-faithful extraction
vnforge extract-text game.xp3 -o text.json
#   …translate text.json…
vnforge repack   game.xp3 --translations text.json -o game_es.xp3
vnforge unpack   game_enc.xp3 --key VNFORGE_KIRIKIRI_CRYPT=hash
#   …or the GUI (drag & drop, entry browsing, previews, progress):
cargo run -p vnforge-gui --release            # needs a desktop; Rust ≥ 1.95
vnforge-gui game.xp3                          # same flow, scriptable boot
```

## Design credits

This project stands on the shoulders of these references (also cited inline in the code):

| Reference | What vnforge took from it |
| --- | --- |
| [akaibu](https://github.com/Forlos/akaibu) (Forlos) | Core/CLI/(GUI) workspace split, magic-number detection, rayon parallel extraction, YPF entry layout + v481 name table |
| [VNTools-rs](https://github.com/Yamato6/VNTools-rs) (Yamato6) | Engine-per-module isolation, text export to an interchange format, `unsafe_code = "forbid"`, safe path guards |
| [xp3-tool](https://github.com/storycraft/xp3-tool) / [xp3-rs](https://github.com/storycraft/xp3-rs) (storycraft) | XP3 chunk layout (File/info/time/adlr/segm), v1/v2 version blocks, round-trip writer discipline |
| [kaitai-rs](https://github.com/Rog3rSm1th/kaitai-rs) (Rog3rSm1th) | Declarative-parsing option (build.rs .ksy → zero-copy parser) for future formats |
| [krkr2](https://github.com/krkrz/krkr2) `XP3Archive.cpp` | Authoritative XP3 semantics: u16 name length, zlib-only segments, adler32 |
| [renpy](https://github.com/renpy/renpy) `loader.py` + `archiver.rpy` | Authoritative RPA-3.0 header + pickled index semantics, XOR key |
| [unrpa](https://github.com/Lattyware/unrpa) | Cross-check of RPA index pickle opcodes in the wild |
| [awesome-game-file-format-reversing](https://github.com/VelocityRa/awesome-game-file-format-reversing) | Format catalog for prioritizing future engines |
| [rldev](https://github.com/eglaysher/rldev) (Haeleth) | Authoritative RealLive toolkit: SEEN.TXT TOC + bytecode grammar, compressor mask, PDT codecs (cross-checked with RLVM) |
| [siglus_rs](https://github.com/xmoezzz/siglus_rs) (xmoezzz) | Rust RealLive/AVG32/Siglus port: scenario headers, expression parser, scene packs, LZSS, angou keys |
| [libsys4 / alice-tools](https://github.com/nunuhara/alice-tools) (nunuhara) | System 4 `.ain` section reader + version gates + MSG1 obfuscation + MT19937 framing |
| [pylivemaker](https://github.com/pmrowla/pylivemaker) (pmrowla) | LiveMaker 3: exe trailer/VF directory, LSB command structs, TpWord glyph records, LNS decompiler |
| [GARbro](https://github.com/morkt/GARbro) (morkt) | The cross-check baseline for ~half of the adapters: archive readers, `ICrypt` ciphers, keytables (Abogado, Marble, Tanuki) and its CanWrite=false verdicts |
| [arcusmaximus/VNTranslationTools](https://github.com/arcusmaximus/VNTranslationTools) | C,system `ShSystem` + Tmr-Hiro `AdvSystemCode` + Whale script grammars |
| [vagmr/Eagls_engine_tool](https://github.com/vagmr/Eagls_engine_tool) | EAGLS: IDX/PAK index cipher, DAT script layer |
| [crskycode tool suites](https://github.com/crskycode) | AIL_Tools, WildBugTools, EdoireTools, NekoGameSDK_PackTool |
| [marcussacana/EscudeEditor](https://github.com/marcussacana/EscudeEditor) + [bungaku-moe/LightvnTools](https://github.com/bungaku-moe/LightvnTools) + [minirop/nexas-datu8](https://github.com/minirop/nexas-datu8) | Escude BIN scripts, Light.vn `.vndat`, NeXAS `datu8` (Rust, verified line-by-line) |
| [vn-tools/whale-tools](https://github.com/vn-tools/whale-tools) + [ZQF-ReVN](https://github.com/ZQF-ReVN) (RxPJADV, RxValkyria) | Whale v1/v2 tables, PJADV text ops, Valkyria SDT trampoline rebuild |
| [lennylxx/gakuen_handsome](https://github.com/lennylxx/gakuen_handsome) + [Karaik/DebonosuWorks_Tools](https://github.com/Karaik/DebonosuWorks_Tools) + [mnakamura1337/engine_ikura](https://github.com/mnakamura1337/engine_ikura) | Famous Writer arc/src, Debonosu Lua-chunk `.scb`, Ikura GDL (Kaitai specs as executable references) |

## Supported engines

| Engine | Container | unpack | repack | text | Notes |
| --- | --- | --- | --- | --- | --- |
| Kirikiri | `.xp3` | ✅ | ✅ (byte-identical with empty map; rebuild path rewrites index) | ✅ `.ks` (Shift-JIS) | v1 & v2 headers; zlib segments; adler32 verified; **encrypted entries (protect flag 0x80000000)**: 24 plain + 6 parameterized GARbro `ICrypt` schemes (plus the cZ container filter) selected via `VNFORGE_KIRIKIRI_CRYPT` (see "Encrypted archives & external keys"), typed error if absent |
| Ren'Py | `.rpa` | ✅ | ✅ (own pickle protocol-2 codec, XOR-correct offsets) | ✅ `.rpy` (UTF-8) | RPA-3.0; empty-translation repack is verbatim copy |
| YU-RIS | `.ypf` | ✅ (v481 name table) | ✅ (records rebuilt, absolute offsets, unk fields verbatim; unmodified blobs verbatim, translated `.txt` re-stored raw) | ⚠️ plain `.txt`/`.s` only | YBN string-pool semantics not publicly documented; documented limitation, not invented |
| NScripter | `.nsa` | ✅ | ✅ (rebuild uncompressed, GARbro writer layout; **encrypted NSAs re-encrypt on repack**) | ✅ `0.ks` (Shift-JIS) | big-endian index; ONScripter LZSS (MSB-first, ring 256, len j+2); SPB/NBZ = typed Unsupported; **whole-file password encryption (GARbro `EncryptedStream.cs`)**: per-block (1 KiB) RC4-style keystream keyed by MD5‖SHA1 of the block number, HMAC-SHA512 with the game password from `VNFORGE_NSCRYPTER_KEY` |
| Artemis | `.pfs` | ✅ | ✅ (re-derives SHA1 key from rebuilt index) | ✅ `.txt` (UTF-8/SJIS fallback) | pf2/pf6/pf8; data XOR = SHA1(index), per-entry restart; SCR `.s` blob text undocumented |
| Majiro | `.arc` | ✅ | ✅ (GARbro writer: CRC32-sorted records) | ⚠️ plain `.txt`/`.s` only | `MajiroArcV1-3.000`; CRC32 name hashes; `.mjo` string pool undocumented — not guessed |
| AdvHD | `.arc` | ✅ | ✅ | ⚠️ plain `.txt`/`.s` only | `BURIKO ARC20`, 0x80 entries; `bw  ` sound header (0x40) skipped like akaibu; **`.ws2`/`.json` scripts decode on unpack / re-encode on repack** (GARbro `ArcPulltop.DecodeScript`: per-byte ROR2) — the opcode stream itself stays opaque, so text extraction remains on plain files |
| Willplus | `.arc` | ✅ | ✅ | ⚠️ plain `.txt` only | `LINK6\x86\x31`, size-prefixed records, UTF-16LE names; cg-BMP XOR needs sibling `params.dat` — out of single-file scope |
| CatSystem2 | `.int` | ✅ | ✅ | ✅ `.cst` (Shift-JIS) | `KIF\0`; 0x48 v2 + legacy 0x28 v1 records; **encrypted Frontwing variant**: Blowfish key derived from the in-file seed (MT port), names via per-game key in `VNFORGE_CATSYSTEM_KEY` (typed error if absent); plain variant differentially verified vs GarEx |
| QLIE | `.pack` | ✅ (V1/V2/V3.0/V3.1) | ⚠️ verbatim-only (GARbro CanWrite=false) | ⚠️ plain `.txt`/`.s` only | footer `FilePackVerX.Y`; V1/V2 name+entry XOR (MMX lanes); **V3.x: key material embedded in the 0x440 trailer** (researched via akaibu/GARbro — no external key.fkey needed), hash-data stream decrypt, `pack_keyfile` method-1/2 chains, `'1PC\xFF'` decompression |
| BGI / Ethornell v1 | `.arc` | ✅ (DSC entries decompress) | ✅ (stored blobs untouched; translated `.txt` re-stored raw — no public DSC encoder) | ⚠️ plain `.txt` only | `Pack`+`File    ` header, 0x20 entries; **DSC FORMAT 1.00**: keyed-LCG Huffman table + 12-bit LZSS (port of GARbro `DscDecoder`), keystream seeded in-file |
| Eushully | `.alf` (+`sys4ini.bin`) | ✅ | ⚠️ same-size text edits only | ⚠️ plain `.txt` only | headerless blob; entries via sibling `S4IC`/`S3IC` (LZSS index) / `S3IN` / `S4AC` — auto-probes `sys4ini.bin`/`sys3ini.bin`, else `VNFORGE_EUSHULLY_INDEX`; unpack is driven by the INI (differentially verified vs GARbro `ArcALF`) |
| Malie | `.lib` | ✅ (nested containers flattened) | ⚠️ same-size text edits only | ⚠️ plain `.txt` only | `LIB\0`, 0x30 entries, container-relative offsets; nested LIB recursion like GARbro `ArcLIB` |
| Liar-soft | `.xfl` | ✅ (nested `.xfl` containers flattened) | ✅ (GARbro `Create` writer layout; nesting preserved) | ⚠️ plain `.txt` only | sig 0x0001424C, 40-byte entries, data-region-relative offsets |
| Silky's AI6WIN | `.arc` | ✅ (LZSS entries decompress) | ✅ (stored rebuild) | ⚠️ plain `.txt` only | count BE + 0x104+12 entries; names stored obfuscated (`name[j] -= len+1-j`), BE size/unpacked/offset |
| AliceSoft ALK | `.alk` | ✅ | ✅ | ⚠️ cp932 text-bearing rows only | `ALK0` + 8-byte offset/size rows, unnamed entries (`base#NNNN`, GARbro naming) |
| Key/PAK | `.pak`/`.pck` | ✅ | ✅ (block-aligned rebuild, names region preserved) | ⚠️ plain `.txt` (UTF-16LE/SJIS sniff) | Siglus `Scene.pck` & RealLive family: block-aligned entries, optional UTF-8 names region (flags bit 1), index located by GARbro's first-offset scan |
| LiveMaker | `.dat` (vff) | ✅ (zlib flag 0; flag 2/3 chunk-shuffle via the `TpScramble` port) | ✅ (names/offsets re-encrypted; unmodified blobs verbatim, translated `.txt` re-stored raw) | ⚠️ plain `.txt` only | `vff` header; TpRandom keystream on names + offsets (seed 0x75D6EE39, reset between phases); flag 2/3 payloads decode through the pylivemaker-verified `LMScramble` port (`livemaker_scramble`) |
| RealLive | `SEEN.TXT` + loose `SEEN*.TXT` | ✅ (blocks re-emitted as plain KPRL; LZ77+mask decoded; xor2 keys embedded/statistically derived) | ✅ (byte-identical empty; same-size textout edits — jump targets are absolute) | ✅ textouts (cp932/GBK/…; RLdev metadata encoding honored) | rldev `bytecode.ml`+`archiver.ml` ≡ siglus_rs `reallive` ≡ RLVM, all little-endian; 10 000-entry TOC; AVG2000 (KP2K/0x1cc) headers parsed; `.pdt`/`.pdt11` → PNG; **`.gdb` = documented decision** (zero references, see roadmap) |
| Siglus (ss-era) | `Scene.pck` (`pack_scn`) + `.ss` | ✅ (easy-link + compressed: easy/exe angou XOR + Siglus LZSS) | ✅ (byte-identical empty; translated = string-pool rebuild + re-chunk) | ✅ `CD_TEXT`/`CD_NAME` (UTF-16LE, XOR `28807*id`) | siglus_rs `scene_pck`/`scene_stream` ≡ FuckGalEngine `SceUnPacker`; 132-byte `S_tnm_scn_header`, 23×i32 pack header, opcode scan operand-exact |
| Cyberworks C,system | `Arc00`–`Arc09.dat` | ✅ (BCD(8) header + LZSS-compressed index records; content in the sibling `Arc{NN+3}[a-z]?.dat`, Okumura LZSS for types b/c/e/n/o/p) | ⚠️ same-size text splices only (`.a0` scripts re-compiled + re-compressed, index BCD-re-packed, every other entry verbatim) | ✅ ShSystem `.a0` scripts (SJIS string literals, 5th argument of script-call 0x33, `name\r\n` speaker prefix) | Port of arcusmaximus/CSystemTools (MIT): `ArchiveReader/Writer.cs`, `Bcd.cs`, `LzssStream.cs` + VNTranslationTools `ShSystemDisassembler.cs`; Arc01→Arc04 scenario pairing, missing content files error typed |
| EAGLS | `.idx` + same-stem `.pak` (DAT scripts inside) | ✅ (slot table XORed with an MSVC `rand()` LCG keystream — seed in the IDX tail; two exact-size layouts, 28- and 40-byte records, slot offsets carry base 5963) | ⚠️ same-size DAT text splices only (patched DAT re-encrypts with its own seed; the table re-encrypts with the ORIGINAL seed) | ✅ DAT `\"…\"` literals ≥ 0x80 with `&id` prefixes and `#name` speaker markers (cp932) | Port of vagmr/Eagls_engine_tool (MIT, C++17): `1qaz2wsx…` index cipher, `EAGLS_SYSTEM` body cipher (every other byte from 3600) |
| AILSystem | `.DAT` / `.SNL` | ✅ (count + length table + per-entry `flags u16 / orig-len u32`; LZSS = canonical Okumura variant, ring filled with 0x20) | ✅ (length table rebuilt, stored payloads verbatim) | ❌ not ported — ScriptTool's 5 700-line disassembler grammar is future work (documented gap, same policy as the YU-RIS `.ybn` pool) | Port of crskycode/AIL_Tools (MIT) `ArcTool/Arc.cs` + `Lzss.cs`; entries numbered `{index:05}` |
| WildBug | `.wbp` (`ARCFORM4`) | ✅ (dirPos/entryPos hash tables, z-string paths, 4-aligned payloads) | ⚠️ same-size splices into the constant-string region (typed error for longer translations) | ✅ WBUG_SCN v2.0 constant strings (36-byte commands, LSB-first packed args, `0x20`-nibble string refs) | Port of crskycode/WildBugTools (MIT): `ArcTool/Arc.cs` writer discipline (hash-ordered entries) + `ScriptTool/Script.cs`; text ids `(command << 8) \| arg index` |
| Edoire | `.arc` (`@ARCH000`) | ✅ (index at the tail; short-string names/paths) | ✅ (header preserved verbatim, positions recomputed, index re-emitted) | ❌ payloads are UnityFS asset bundles — the Unity layer is out of scope (documented gap) | Port of crskycode/EdoireTools (MIT) `ArchiveTool/ArchiveFile.cs` |
| AliceSoft .ain | `.ain` | ✅ (section dump: info/code/strings/messages/functions) | ✅ (byte-identical empty; STR0/MSG0/MSG1 splice, framing preserved) | ✅ STR0 + MSG0/MSG1 (CP932) | libsys4 `ain.c` section stream + version gates (v1–14.1), MSG1 de-obfuscation `-i-0x60`, MT19937(0x5D3E3) framing, AI2-zlib |
| LiveMaker exe/LSB | `game.exe` (+`lv` trailer), `.lsb` | ✅ (VF directory entries + LNS side-cars; LM-Pro types 2/3 decode) | ✅ (byte-identical empty; TextIns TpWord splice, patched `.lsb` re-stored raw, other stored blobs verbatim) | ✅ TpWord text blocks (swapped-CP932 chars) | pylivemaker `archive.py`/`lmscript.py`/`command.py`/`novel.py` + `scramble.py` (LM-Pro chunk shuffle, differentially verified); TpRandom keystreams, CRC-32 checksums, LSB v103–117 command table |
| NekoGameSDK (Neko Works) | `.pak` (`NEKOPACK4A`) | ✅ (zlib- and raw-deflate generations both read; u32 trailer verified) | ✅ (byte-identical empty; rebuild keeps stored blobs verbatim, PackTool writer layout) | ⚠️ documented limitation | crskycode/NekoGameSDK_PackTool `NekoPack4A.cs`+`ZipLib.cs` (writer) vs GARbro `ArcFormats/NekoSDK/ArcPAK.cs` (reader) — the two disagree on the deflate framing, both honored; `NEKOSDK_ADVSCRIPT2` string-slot semantics undocumented (engine_nekosdk kaitai spec only) so no text layer, not guessed |
| LUCA System (ProtoDB) | `.pak`/`.dat` (SCRIPT.PAK family) | ✅ via the `keypak` adapter | ✅ via `keypak` | ❌ planned | PAK container is the same Key/PAK family `keypak` implements — cross-verified with a LuckSystem/LB_repack-layout fixture (`tests/fixtures/gen_lucasystem.py`, `lucasystem.rs` tests); script text needs per-game opcode tables (LuckSystem `data/*.py` OPCODE plugins, `StringParam`/`HasLen`), no game-independent reference |
| Minori | `.paz` | ✅ (simple-key XOR + Blowfish TOC/data + unobfuscate3 crud pass + zlib) | ✅ (byte-identical empty; translated `.sc` rebuild with recomputed TOC, verbatim untouched blobs) | ✅ `.sc` `.message`/`.select` lines (Shift-JIS) | FuckGalEngine `Minori/Minori/fuckpaz/main.cpp`+`blowfish.cpp` (asmodean's fuckpaz — the tool MinoriEngine-Arch wraps); published per-game key table embedded (`minori_keys.rs`), selected via `VNFORGE_MINORI_GAME` (MinoriEngine-Arch index); sc layer per `sc_text_out.py`/`sc_text_in.py` |
| Circus (Mes) | `.mes` scripts | ✅ (script + `.export.txt`) | ✅ (byte-identical empty; token re-emit with label re-anchoring, both header layouts) | ✅ `encstr` (±enckey) + `opstrs` tokens (Shift-JIS) | cokkeijigen/MesTextTool (GPL-3) `script_info.cpp`/`script_view.cpp`/`script_helper.cpp`; published 76-game opcode table embedded (`circus_tables.rs`, factual data); token ids are absolute offsets like the reference export |
| InnocentGrey | `.iga` archives + `.s` scripts | ✅ (IGA0 VLQ index; `.s` XOR-0xFF transform) | ✅ (byte-identical empty; archive rebuild + script rebuild with u32 label remapping) | ✅ `dlg_str`/`sel_add`/`add_backlog` (cp932) | shimamura-sakura/FlowerScript `iglib/igarchive.py`+`flowerscript.py` and zIGA `main.zig` (read side); published 69-opcode FLOWERS-era table embedded (`innocentgrey_ops.rs`); opcodes outside the table are a typed error |
| Light.vn | `.vndat` (ZIP), `.mcdat` | ✅ (both generations: ZipCrypto with the published password, or plain ZIP + `XOR()` member scramble; in-crate zip/ZipCrypto, no new deps) | ✅ (byte-identical empty; rebuild re-emits member streams verbatim in a fresh ZIP) | ⚠️ documented limitation | bungaku-moe/LightvnTools `LightvnTools.cs` (GPL-3); XOR key from morkt/GARbro issue #440; ZipCrypto differentially verified against CPython's `zipfile`; script format has no public reference |
| GXC (GSC) | `.sce` (`CRPT`) | ✅ (per-0x400 page cipher: MSVC-rand LCG keystream + 23-stride diffusion; decrypted GSCE written as `.dec.bin`) | ✅ (byte-identical empty; pool rebuild + `text_span` patch + re-encrypt, CRPT stored length updated) | ✅ GSCE text pool (Shift-JIS or UTF-16LE; ids are the stored pool ids) | Karaik/GXC_engine_tools `sce_common.py` + `script/gsce_common.py`/`sections/textpool.py`; opcode/struct semantics are WIP upstream and not interpreted; tail after the pool kept verbatim |
| Minato Soft | `.pac` + `.bin` scripts | ✅ | ✅ (byte-identical empty; rebuild reuses stored zlib streams, translated `.bin` re-spliced) | ✅ `.bin` TEXT/VOICE_DIALOGUE segments | Jannabie/Minato-Arch (`minatosoft_pac.py`, arc_unpacker `pac_archive_decoder.cc` lineage): `PAC\x00`, XOR-0xFF Huffman table (MSB-first pre-order tree, zero-padded tail), 76-byte records; scripts = last `1C 00×7` marker + NUL-separated CP932 segments with `@n`/`@v`/`@s` tags — **differentially verified** against the reference (unpack bytes, segment sets, translated rebuild re-read by the tool) |
| Unison Shift | `PAC` / `DAT` | ✅ | ✅ (byte-identical empty; DAT re-encrypted with the original header) | ✅ `$TEXT_LIST__` records (CP932) | marcussacana/UnisonShiftManager (`PAC.cs`/`DAT.cs`, aluigi `leyline_dat.bms` scheme): `PAC ` 0x804-byte header + 0x28 records; DAT bodies per-dword rotate-left + XOR `0x084DF873^0xFF987DEE` with a zero first-body-dword marking plain files |
| Tmr-Hiro ADV | `.PAC` v1/v2 | ✅ (PACkager extension sniffer: `.srp`/`.grd`/`.ogg`/`.var`/`.twav`) | ✅ (byte-identical empty; translated `.srp` spliced with patched i16 length words, offsets recomputed) | ✅ `.srp` messages (`name,text` with `\\n` escapes) + select choices (` dchoice,label`) | TheVNConnoisseur/PACkager: 7-byte header (u16 count, u8 name_len, u32 data offset), v1 u32 / v2 u64 relative offsets, the version is *arithmetic*; script layer per arcusmaximus/VNTranslationTools `TmrHiroAdvSystemCodeScript.cs` (MIT) |
| Escude | `.BIN` | ✅ (ACP entries LZW-decoded) | ✅ (byte-identical empty; translated `ESCR1_00` scripts re-stored uncompressed — Bincude's Compile discipline) | ✅ `ESCR1_00` scripts (half-width kana mapped to full-width on extract, back on repack) | TheVNConnoisseur/Bincude (`Bin.cs`/`Helper.cs`): `ESC-ARC2`, `NextKey` XOR-stream index (seed ^= 0x65AC9365 …), `acp\0` + BE size + MSB-first LZW (9–24 bits, offset dictionary, overlapped copies); **`ESC-ARC1` = typed Unsupported**; script layer per marcussacana/EscudeEditor `BinScript.cs` (kana table from regomne/chinesize `ACPX/extBin.py`) |
| Propeller | MPK (archives), MSC (scripts), MGR (images) | ✅ (MGR → `%04d.bmp`) | ✅ (byte-identical empty; MSC label positions relocated, MPK table re-keyed) | ✅ MSC dialog strings (opcode `05 00`) | vn-tools/propeller-tools: MPK 40-byte keyed index (key = first name[31]), MSC label dirs + typed opcode stream, MGR LZ streams — **differentially verified** (unpack BMPs, dialog sets, translated MPK re-decompiled by the reference's msc_compiler) |
| Kaguya | `message.dat` + own LINK6 | ✅ | ✅ (byte-identical empty; string lists rebuilt, chunk sizes recomputed) | ✅ names/choices/messages (+ UTF-16 voice refs kept verbatim) | crskycode/Kaguya_Tool (`MsgTool/MsgFile.cs`, `Link6_Tool/Link6.cs`): `[SCR-MESSAGE]` + `ver4.0`, i16-length XOR'd CP932 strings, message blobs (text + UTF-16LE voices), plain command tail; LINK6 variant = `LINK6` + version word 0 (Willplus carries `\x86\x31`) |
| Whale | `.dat` (v1 BE + v2 LE) | ✅ (needs `VNFORGE_WHALE_*` key material for scripts/names) | ✅ (byte-identical empty; translated scripts re-stored zlib+XOR, table re-keyed) | ✅ plain-text scripts (WhaleScript.cs grammar: `【name】「msg」`, `SELECT`, `CS`/`MS.HS` args; `[n]` newlines, full-width-space prepend rule) | vn-tools/whale-tools (`archiver`, **both generations**: v2 LE CRC-64 / v1 BE CRC-32, count ^ 0x26ACA46E, type-2 scripts = zlib XOR `hash ^ crc(title)`, type-1 name-block obfuscation) — **differentially verified**; text layer per arcusmaximus/VNTranslationTools `WhaleScript.cs` (MIT) |
| Tactics ADV | `VisualCode` scripts | ✅ (verbatim) | ✅ (byte-identical empty; pool re-emitted deduplicated, string refs patched) | ✅ opcode `69` dialogs (speaker + text) | crskycode/Tactics_Script_Tool (`Script.cs`): i32 opcode stream (< 512), 0xFFED separator, CP932 pool; ids = reference-slot offsets like the tool's export; `scene.bin` refused (typed) as in the reference |
| system-nnn | `.spt` | ✅ (whole-file XOR decode → `.tps`) | ✅ (byte-identical empty; message blocks rebuilt, string-table pointers relocated, re-XORed) | ✅ message-block dialogue (CP932) | PicosonSoft/system-nnn-translator (`decode.cpp`/`extract.cpp`/`inject.cpp`): per-dword `0xFFFFFFFF` XOR layer, 8-word header block, `0x66660001/0x55550002/0x44440002` message blocks with absolute u32-unit pointer tables and 4-byte-padded strings |
| Tanuki / Kaeru Soft | `.tac` | ✅ (Blowfish index `TLibArchiveData` + zlib; per-entry `{hash}_tlib_secure_` Blowfish, image entries partial-encrypted like GARbro; zlib-packed entries) | ⚠️ verbatim-only (GARbro CanWrite=false) | ❌ script formats undocumented | GARbro `ArcFormats/TanukiSoft/ArcTAC.cs`; names fall back to 16-hex hashes (GARbro's `tanuki.lst` ships separately); minimal image sniff (PNG/JPEG/BMP/GIF/AMAP) vs GARbro's catalog |
| Marble | `.mbl` (v1/v2/v3), `mg_gra.mbl` | ✅ (v3 variable-length + v1 0x10 + v2 0x38 index variants; ext-split names; mg_gra zlib BMPs) | ✅ (byte-identical empty; variant-preserving rebuild, scripts re-encrypted) | ❌ `.s` bytecode has no public parser | GARbro `ArcFormats/Marble/ArcMBL.cs` + HOKORISAMA/MARBLE-ENGINE-TOOL-KIT `UnpackMbl.cs`/`Keys.cs`; script XOR via **`VNFORGE_MARBLE_KEY`** (per-game passphrase), keyless fallback = GARbro's byte-negation |
| PJADV | `GAMEDAT PAC2` packs, `textdata.bin`, `scenario.dat` | ✅ (pack entries; textdata dumps as `textdata.txt`; scenario verbatim) | ✅ (byte-identical empty; translated strings appended + command operands repointed — the reference `TextManager::Import` model; loose scenario.dat writes the rebuilt sibling textdata next to the output) | ✅ dialogue/select/chapter/comment ops (`0x80000307`/`0x80000406`/`0x01010804`/`0x01010203`/`0x01000D02`/`0x03000303`, CP932) | ZQF-ReVN/RxPJADV `Core/*.cpp`; **`VNFORGE_PJADV_TEXTDATA`** overrides the textdata sibling; XORed-textdata variants (reference `TextdataDat_Cryptor`) not implemented — initial key not public |
| FVP | `.bin` | ✅ (OggS smart-rename per fvp-rs) | ✅ (byte-identical empty; reference writer layout) | ❌ audio-only engine (documented gap, not a failure) | lxl66566/fvp-rs (MIT, Rust — verified line-by-line) |
| Valkyria (MICo) | `.dat` packs, `.sdt` scripts | ✅ (268-byte-entry index; SDT verbatim) | ✅ (byte-identical empty; SDT trampoline rebuild: GOTO `0x0A42` jumps + appended blocks + check-data re-sign, ported from `TextParser::BinaryStore`; 260-byte text buffer enforced) | ✅ MsgText/MsgName/SelectText/SetStr (XOR-0xFF cp932; scan masks incl. the `【` 0x8179 name prefix) | ZQF-ReVN/RxValkyria `Core/*.cpp` (Pack, SDT_Code/TextParser/Signer); ids refer to the original scan order |
| DDSystem | `DDP2` / `DDP3` | ✅ (DDP-LZSS decompression, ext sniff, HXB seed-XOR decrypt) | ✅ (byte-identical empty; writer layout per `pack_dd2`/`pack_dd3`, stored forms preserved) | ✅ HXB script calls 0x32/0x35/0x36 (names, dialogue [voice,name,msg], choices) with cp932 strings + 3-byte BE pointer relocation; length field updated (the reference leaves it commented out — corrupting grown scripts) | Cosetto/DDSystem `ddp.py` + `hxb.py` (compressor embedded in the fixture generator for differential checks) |
| FamilyAdvSystem | CSAF | ✅ (plain + AES-256-CBC chunked: DefaultKey rotate+MD5 halves, IV `FamilyAdvSystem `, zero-padded) | ⚠️ verbatim-only (no public writer) | ❌ script payload undocumented | akiWagashi/CSAF_Tool `Csaf.cs`/`CsafEntry.cs` |
| Debonosu Works | `.pak` | ✅ (raw-DEFLATE index + entries, recursive dirs) | ✅ (byte-identical empty; tree rebuild per `compress.py`; translated `.scb` re-emitted + re-deflated, others verbatim) | ✅ `.scb` = Lua 5.1 chunks — type-4 constants (CP932), proto-tree re-emission with translated strings (import.py model) | Karaik/DebonosuWorks_Tools `depress.py`/`compress.py`/`script/extract.py`/`script/import.py` |
| NeXAS | `datu8` tables | ✅ (record dump, the reference decompile format) | ✅ (byte-identical empty; UTF-8 string re-framing; **lstring translations = typed Unsupported** — the reference compiler has no lstring writer) | ✅ string/lstring fields (UTF-8) | minirop/nexas-datu8 (MIT, Rust — verified line-by-line) |
| Ikura GDL | SM2MPX10 containers | ✅ (GGP/SCR/WAV entries verbatim; GGP internal XOR stays inside the entry) | ⚠️ verbatim-only (extract-only reference) | ❌ script format undocumented | mnakamura1337/engine_ikura `sm2mpx10.ksy` (Kaitai spec = executable reference) + `ikura_ggp.ksy` |
| Famous Writer | `arc.fwd`, `src.fwd` | ✅ (arc: 16-byte XOR de-obfuscation, `#NNNN` entries, folder markers skipped; src verbatim) | ✅ arc (byte-identical empty; buildarc layout) / ⚠️ src same-size splices only (offset-table regenerator ships as a prebuilt exe in the reference) | ✅ src.fwd strings (parse.cpp opcode walk: setting groups + dialogue sub-string arrays, UTF-8, XOR keyed per INFO block) | lennylxx/gakuen_handsome `code/breakarc.cpp`/`buildarc.cpp`/`parse.cpp` + `src_fwd_file_analysis.txt`; **`VNFORGE_FAMOUSWRITER_KEY`** overrides the default 16-byte XOR key |
| Abogado | `.DSK`+`.PFT`, `.PAK` | ✅ (pair via sibling PFT or **`VNFORGE_ABOGADO_INDEX`**, GARbro extension map; PAK substitution-decrypt with GARbro's keytable embedded) | ⚠️ verbatim-only (GARbro CanWrite=false) | ❌ SCF scripts undocumented | GARbro `ArcFormats/Abogado/ArcDSK.cs`/`ArcPAK.cs` + `keytable.dat` (embedded, MIT) |

Detection: magic-number probe first (confidence 1.0); structural validation as a stronger heuristic (≤ 0.5), plain extension fallback below that. Ties between adapters raise an ambiguity error listing candidates so you can force one with `--engine kirikiri` — the same mechanism the GUI uses for engine packs that legitimately overlap (e.g. a tiny `.dat` validating as both AIL and Tactics VisualCode).

## Encrypted archives & external keys

Some games ship encrypted archives. vnforge implements every cipher whose
algorithm is fully documented in public reference implementations
(GARbro / akaibu / krkr2 / ONScripter); the per-game *key material* is not
in the file, so it comes from environment variables. A missing or wrong
key produces a typed engine error naming the variable — never a silent
wrong decode.

Environment variables are just one transport: keys can equally be passed
programmatically through the API — build `vnforge_core::EngineOptions`
(the option names are the same `VNFORGE_*` names) and hand it to the
`*_with` trait methods via `OpContext`. Adapters read key material from
`OpContext` only; the environment route works because the CLI assembles
its context with `OpContext::ambient()`, which snapshots every
`VNFORGE_*` variable once per operation. A missing key surfaces as the
typed `VnforgeError::MissingKey` (engine + variable + hint). On the CLI,
`--key NAME=VALUE` (repeatable) overrides/adds to the environment.

For embedded UIs, `EngineAdapter::open()` returns an `OpenArchive`
handle: the index is parsed once and per-entry reads cost O(entry)
instead of O(archive) — on a 300 MiB / 50-entry XP3, entry previews drop
from ~62 ms to ~0.5 ms each (see `vnforge-engines/tests/perf_probe.rs`).
Decoders are lazy, so protected archives can be *listed* without a key;
reading a protected entry is what prompts for it.

| Variable | Engine | What it unlocks |
| --- | --- | --- |
| `VNFORGE_NSCRYPTER_KEY` | NScripter | the NSA password (ASCII). Encrypted NSAs fail plain-index parse; the adapter retries through the GARbro `EncryptedViewStream` port (per-1 KiB-block RC4-style keystream, MD5‖SHA1-of-block-number HMAC-SHA512 key). Repack re-encrypts so the output stays valid for the same game. |
| `VNFORGE_KIRIKIRI_CRYPT` | Kirikiri | the per-title scheme for `protect`-flagged entries. Three spellings: plain name (`hash`, `fate`, `mizukake`, `flyingshine`, `okiba`, `dieselmine`, `damegane`, `nephrite`, `alteredpink`, `natsupochi`, `poringsoft`, `applique`, `sourire`, `hibiki`, `haikuo`, `exa`, `yuzu`, `highrunning`, `kiss`, `festival`, `pinpoint`, `hybrid`, `mado`, `akabei`); `name@Title` for the parameterized schemes whose per-game values are **embedded** in vnforge (extracted from GARbro's `Formats.dat` scheme database): `smx@Bura Bura`, `akabei@Inochi no Spare`, `mado@Yakimochi Stream`, `smile@Imouto no Seiiki`, `stripe@Specialite!`, `xor@Deatte 5-fun wa Ore no Mono!`, `puca` (PURELY x CATION tables + hash-derived fallback); or `name:params` for explicit values: `smx:3:3,5,4,3,8`, `akabei:771534797`, `smile:552518022:134:60`, `stripe:175`, `xor:53`, `gensou:0102FF80:305419896,591751049`. The Cx-family cZ container filter (AES-128-CBC with GARbro's fixed default key + LCG IV + optional zlib) is applied automatically after the byte cipher. |
| `VNFORGE_CATSYSTEM_KEY` | CatSystem2 | the per-game hex u32 main key for the encrypted Frontwing INT variant (name cipher seed). |
| `VNFORGE_EUSHULLY_INDEX` | Eushully | path to the ALF-side index file (`sys4ini.bin` / `sys3ini.bin` / a `.AAI`). Without it the adapter first probes the sibling files automatically; if absent, a typed engine error names the variable. |
| `VNFORGE_REALLIVE_REGNAME` | RealLive | the game's `#REGNAME` string (e.g. `KEY\CLANNAD_FV`) to select the embedded second-level XOR key table (CLANNAD FV, Little Busters!, SNOW+StudioMebius, Kud Wafter). |
| `VNFORGE_REALLIVE_XOR2_KEY` | RealLive | explicit 32-hex-char second-level XOR key (16 bytes) for titles outside the embedded table; without any key the adapter attempts statistical derivation from the archive and errors out typed. |
| `VNFORGE_SIGLUS_EXE_KEY` | Siglus | 32-hex-char per-title exe angou key (16 bytes) for compressed `Scene.pck` packs with `scn_data_exe_angou_mod != 0`. |
| `VNFORGE_SIGLUS_SCENE_KEY` | Siglus | 512-hex-char replacement for the embedded 256-byte easy-angou table (per-title tables differ; the recovered reference table is the default). |
| `VNFORGE_SIGLUS_STRING_CODEC` | Siglus | `xor` (default) or `plain` — how the `.ss` UTF-16 string pool is obfuscated. |
| `VNFORGE_MINORI_GAME` | Minori | the per-game key table selector: MinoriEngine-Arch index (`0`..`25`, e.g. `1` = ef - the first tale (en)) or a name fragment. The `.paz` prefix (`scr`, `bg`, …) is taken from the file name like fuckpaz does. |
| `VNFORGE_WHALE_TITLE` | Whale | the game title (CRC-64'd as CP932 in v2 archives, CRC-32 in v1) for the script-dword XOR key. Without either key, script (type 2) entries raise a typed `MissingKey` error naming the variables. |
| `VNFORGE_WHALE_SCRIPT_HASH` | Whale | the explicit hex script-key hash (u64) — the alternative to `VNFORGE_WHALE_TITLE` for titles you only know by hash. |
| `VNFORGE_WHALE_NAMES` | Whale | path to a `.lst` file with one entry name per line (CRC-64'd on load) — the archives store hashes, not names, so non-script extraction needs the list (the reference's `--filenames`). |
| `VNFORGE_MARBLE_KEY` | Marble | the per-game passphrase (ASCII/CP932) XORing the `.s` script entries of `*_data.mbl` archives (MARBLE-ENGINE-TOOL-KIT `Keys.cs` list). Without it the adapter falls back to GARbro's keyless byte-negation decode with a warning. |
| `VNFORGE_PJADV_TEXTDATA` | PJADV | path to the `textdata.bin` companion when translating a loose `scenario.dat` (defaults to the same-directory sibling, eushully-style). |
| `VNFORGE_FAMOUSWRITER_KEY` | Famous Writer | 32-hex-char override for the 16-byte arc.fwd entry XOR key (default: the gakuen_handsome key; the reference's rebuilt archives show the engine ignores those bytes). |
| `VNFORGE_ABOGADO_INDEX` | Abogado | path to the `.pft` index for a `.dsk` data file (defaults to the same-directory sibling). |

Still not implemented (deliberately — the algorithm is not public or the
key material lives outside the archive): the Cx/Senren/Nana/Riddle VM
bytecode ciphers (per-title YuzKey/ControlBlock programs — porting the
obfuscation VM is out of scope), Rhapsody's external filelist name
resolution, ChainReaction's per-game plugin binaries, Willplus cg-BMP pixel XOR (needs the sibling `params.dat`, a second
file, out of the single-file adapter contract), Wolf RPG Editor `.wolf`
(no public reference implementation — GARbro itself has no reader and
every public tool ships per-game key tables as prebuilt binaries; see
docs/roadmap-formats.md for the full decision), RealLive `.gdb` files
(zero occurrences in rldev, RLVM and siglus_rs — no public reference
to port; same documented-decision rationale), old-generation
pre-ss Siglus scene files (no public reference), and the YU-RIS `.ybn`
script string pool (undocumented opcodes). Each surfaces as a typed
error or documented gap instead of being guessed at.

Former gaps closed with the `LMScramble`/`TpScramble` port in
`livemaker_scramble.rs` (differentially verified against pylivemaker's
own PRNG with `tests/fixtures/scramble_vectors.json`): the vff
chunk-shuffled payloads (flags 2/3) and the LiveMaker Pro encrypted
archive entries (compress types 2/3).

## GUI (`vnforge-gui`)

The egui frontend (eframe 0.38, rendered with the [modern-egui](https://github.com/marc0x71/modern-egui)
theme) consumes exactly the embedded API of `vnforge-core` — no subprocesses, no
environment mutation: `OpContext` (keys + progress + cancellation),
`EngineAdapter::open()` handles for O(entry) browsing, `capabilities()` for the
per-engine chips and the key forms, and the typed `MissingKey` error as the
prompt trigger.

Welcome screen — drag & drop or the file picker (rfd; on Linux it talks to the
xdg-desktop-portal, so no GTK):

![Welcome screen](docs/screenshots/welcome.png)

Archive explorer — capabilities chips (✓ Full / ◐ Partial / ✕ Unsupported, with
the limitation on hover), the entry table backed by the `OpenArchive` handle
(filterable, sort cycle: name ↑/↓, size ↓), and the preview pane: UTF-8 /
UTF-16 / Shift-JIS auto-detected with an encoding label (hex fallback for
binaries; entries over 16 MiB get a hint instead of stalling the frame):

![Archive explorer](docs/screenshots/explorer.png)

Image preview — VN CGs are mostly PNG/BMP/TGA/JPEG/WebP; those decode
straight into the preview pane (under explicit decoder limits: 16384 px per
side, 512 MiB max allocation, so a hostile archive can't exhaust memory).
Right-click any row (or use the button in the preview pane) to **Guardar
entrada…** — decode a single entry to disk without unpacking the whole
archive; protected entries go through the same key dialog as everything else:

![Image preview + save single entry](docs/screenshots/image-preview.png)

Key prompt — raised by the typed `MissingKey` error while previewing a
protected entry, built from that engine's `capabilities().required_keys`
(`KeyFormat` picks the widget: text, hex, file path, or a choice combo). Saving
folds the values into `EngineOptions` and retries the operation:

![Key dialog](docs/screenshots/key-dialog.png)

Translation editor — after **Extraer texto** the app gains a
`Traducciones` tab: the extracted entries in a filterable original→traducción
table (translated rows marked ●), a multiline editor for the selected entry
with its id/context, an import/export JSON that round-trips through the same
`translations_from_json` as the CLI, and a **Reempaquetar** that applies the
edits straight into a new archive — no external editor needed. Entries left
blank keep their original text (blank = not yet translated, never an erasure);
`vnforge-gui archive.xp3 --translate` boots straight into the editor:

![Translation editor](docs/screenshots/translate-editor.png)

Unpack / extract-text / repack run on worker threads with a progress bar
(current/total + entry name) and a working **Cancelar** button (cancellation is
best-effort between entries — the status bar says when an output may be
partial). The screenshots above were captured with
`scripts/capture_gui.sh` under Xvfb from the release build.

## Workspace layout

```
crates/
  vnforge-core/     # traits (EngineAdapter + OpContext: keys/progress/cancel),
                    # Capabilities, Detection, Registry, TextEntry JSON
                    # model, offset-typed errors, path-traversal guards
  vnforge-engines/  # one module per engine, feature-gated
    src/kirikiri.rs src/renpy.rs src/yuris.rs
  vnforge-cli/      # `vnforge` binary (clap derive)
  vnforge-gui/      # `vnforge-gui` binary (eframe/egui + modern-egui):
                    # drag&drop detect → OpenArchive browsing, per-entry
                    # preview (UTF-8/UTF-16/Shift-JIS/hex), unpack /
                    # extract-text / repack with progress + cancel,
                    # MissingKey-driven key dialog. Rust 1.95 MSRV
                    # (eframe 0.38); the rest of the workspace keeps 1.75.
tests/fixtures/     # free-license fixtures + gen_fixtures.py generator
```

## Stack (and why)

| Crate | Choice & justification |
| --- | --- |
| `binrw`-style parsing | Hand-rolled `Cursor` + typed errors. We read *and* write each format; a tiny offset-tracking cursor beats a derive macro when formats are this conditional (XP3's continuation flags, pickle's memo stack). binrw remains a drop-in upgrade if the codebase grows. |
| `encoding_rs` | WHATWG-encoding Shift-JIS/EUC-JP/UTF-16 decode+encode — non-negotiable for Japanese scripts (the spec's "Shift-JIS is a trap"). |
| `flate2` | zlib streams in all three MVP formats. |
| `rayon` | Parallel extraction per entry (akaibu's approach). |
| `clap` (derive) | Subcommands `detect/unpack/extract-text/repack/list` + global `--engine` and repeatable `--key NAME=VALUE`. |
| `serde`/`serde_json` | The normalized text JSON (`id`/`source`/`context`/`encoding`). |
| `thiserror` | `VnforgeError::Parse { expected, found, offset }` — every parse failure names the byte offset, field and value; no panics on corrupt data. |
| `tracing` | Structured warnings (checksum mismatches, unimplemented ops). |
| `eframe`/`egui` + `modern-egui` | The GUI: glow renderer (the most forgiving on old GPUs/VMs), modern theme via one `theme::apply`, semantic buttons/cards/inputs. rfd (xdg-portal on Linux — no GTK) for native file dialogs. |

**GUI MSRV note**: `vnforge-gui` targets Rust 1.95 (eframe 0.38); the rest of the
workspace — core, engines, cli — still builds on 1.75.

**Golden rule honored**: no engine-specific cipher/compression dependency in `vnforge-core`. The YPF name-scramble table lives inside the `yuris` module as data; future Blowfish/RC4 would be optional features of `vnforge-engines`, never of the core.

Plugins: static compilation with feature flags (`--features kirikiri,renpy`) for the MVP, exactly as the spec prescribes. Dynamic loading via `abi_stable` is documented future work (see CONTRIBUTING.md).

## Non-functional status

- **Byte-faithful round-trip**: tested for XP3 and RPA — `unpack → repack` with an empty translation map is byte-identical to the original (tests `roundtrip_empty_is_byte_identical`). With translations, the archive is fully rewritten and reloadable by our parser (tests `rebuild_path_is_loadable_and_translated` / `rebuild_loadable_and_translated`).
- **`unsafe`**: forbidden workspace-wide (`[workspace.lints.rust] unsafe_code = "forbid"`).
- **Path traversal**: `safe_entry_path` rejects `..`, absolute paths, Windows drive prefixes (`C:/…`) and control characters before any filesystem write (tested).
- **Memory**: whole-file `Vec<u8>` for the MVP — documented trade-off; mmap/streaming is future work. The 200 MB/3 s performance target is untested (no such fixture ships here); rayon is in place where parallelizable.
- **Errors**: every parse failure carries `{expected, found, offset}`; corrupt inputs produce typed errors, never panics (tested `corrupt_magic_errors_with_offset`).
- **Embedded-API readiness** (the upcoming GUI consumes exactly this): `OpContext` (keys/progress/cancellation, `Send + Sync`), `capabilities()` introspection without a file, `OpenArchive` handles for O(entry) browsing, and a GUI end-to-end contract test (`vnforge-engines/tests/gui_workflow.rs`)

## Build & test

```bash
cargo build --release
cargo test          # 427 tests across core/engines/cli/gui
./target/release/vnforge --help
cargo run -p vnforge-gui --release   # the GUI (needs a desktop; Rust >= 1.95)
```

Regenerate the fixtures (free content, Python):

```bash
python3 tests/fixtures/gen_fixtures.py
```

## Status

MVP complete per the roadmap, then three large growth passes: the embedded API (OpContext — keys/progress/cancellation, `OpenArchive` handles, per-engine `capabilities()`, typed `MissingKey`), the first GUI milestone (`vnforge-gui`, egui + modern-egui — see the "GUI" section), and the explorer completion + translation editor (single-entry save, image previews, in-GUI translate → repack). **54 registered engines** across 27 legacy + 27 tier-2/3 adapters, 449 tests. Still future work: resource conversion (TLG/G00 → PNG), dynamic plugins (`abi_stable`), and giving `ail` a structural probe (see the detection note under the engine table).
