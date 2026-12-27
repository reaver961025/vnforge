# Format coverage roadmap

Prioritized gap analysis against [awesome-game-file-format-reversing](https://github.com/VelocityRa/awesome-game-file-format-reversing) (`list/engines.md`), December 2026.

Priority rule: **VN-exclusive engines first**; general-purpose engines (RPG Maker, Unity, Godot, AGS, IF VMs) are deprioritized.

## Covered (10 engines)

| Engine | Container | Encrypted? | Reference tool used for differential verification |
| --- | --- | --- | --- |
| Kirikiri | `.xp3` | ✅ 24 plain + 6 GARbro `ICrypt` schemes + cZ filter | krkr2 / GARbro `Formats.dat` |
| Ren'Py | `.rpa` | ✅ XOR key in header | renpy `loader.py`, unrpa |
| YU-RIS | `.ypf` | ❌ (v481 plain) | akaibu |
| NScripter / ONScripter | `.nsa` | ✅ whole-file password stream | GARbro `EncryptedStream.cs` |
| Artemis | `.pfs` | ✅ SHA1(index) XOR | GARbro, pfs-rs |
| Majiro | `.arc` | ❌ | MajiroTools wiki |
| AdvHD / BURIKO | `.arc` (ARC20) | ❌ | GarEx, akaibu |
| Willplus (pre-AdvHD) | `.arc` (LINK6) | ❌ | WillPlusManager |
| CatSystem2 | `.int` | ✅ Blowfish + MT seed + name key | GARbro, GarEx |
| QLIE | `.pack` | ✅ V1/V2 XOR + V3.x embedded trailer keys | GARbro, akaibu |

Note: `AdvHD .ws2` script text extraction is still ⚠️ plain-only in our adapter — a in-engine gap, tracked separately from new engines.

## Tier 1 — missing VN-exclusive engines, highest impact

Well-documented tools exist for differential verification; GARbro/Galgame-Engine-Collect give ground truth. These are the recommended next implementations, in order.

1. **Wolf RPG Editor** — `.wolf` archives (per-game encrypted), `.dat`/`.mps` scripts. Huge doujin usage (Ao Oni, Mad Father, Ib). Refs: UberWolf, wolf-rpg-formats (Kaitai v2.2x/3.0x/3.3x), wolftrans. Encryption = per-game key table → fits the external-key/adapter-options pattern.
2. **BGI / Ethornell (Buriko General Interpreter)** — `.arc` v2 with DSC-compressed entries; bytecode `.bgi` scripts. Distinct engine from our BURIKO ARC20 adapter. Refs: BGI (txt231), GARbro `ArcBGI`.
3. **RealLive** — `SEEN.TXT` bytecode, `.gdb`/`.pdt` archives; Key games (CLANNAD, Kanon, Little Busters). Refs: rldev (authoritative), rlvm.
4. **Siglus Engine** — `Scene.pck` archives, `.dt` files; modern Key titles. Refs: SiglusSceneScriptUtility, GARbro.
5. **AliceSoft System 4** — `.ain` archives + ALS data; Rance / Daibanchou. Refs: alice-tools (nunuhara) — the most authoritative open implementation.
6. **Eushully** — `.ALF` v4/v5, keyed by `SYS4INI.BIN` / `SYS5INI.BIN` / `.AAI` headers. Refs: BinExtractALF, GARbro.
7. **Malie** — `.dat` archives; minori titles (ef,Suika). Refs: MalieDatPacker, GARbro.
8. **LiveMaker** — resources embedded in `.exe`/`.dat`, LSB/LNS scripts. Refs: pylivemaker (very mature).
9. **Liar-soft / raiL-soft** — `.xfl` archives, `.gsc` scenario scripts. Refs: RaiLTools.
10. **Silky's / AI6WIN** — `.arc` archives. Refs: SilkyArcTool-rs (already a Rust port — closest to our idiom).

## Tier 2 — missing VN-exclusive engines, smaller catalogs but documented

Each has at least one open-source tool to differentially verify against.

| Engine | Format | Reference tool |
| --- | --- | --- |
| LucaSystem (ProtoDB) | `.dat` PAK + scripts | LuckSystem |
| C,system (Cyberworks) | `Arc00`–`Arc09.dat` | CSystemTools, VNTranslationTools |
| EAGLS | `.pak` (optional decryption), `.dat` | Eagls_engine_tool |
| Edoire | `.arc` (`@ARCH000`) | EdoireTools |
| AILSystem | `.DAT` / `.SNL` | AIL_Tools |
| WildBug | `.WBP` (`ARCFORM4`) | WildBugTools |
| Whale | `.dat` script/asset archives | whale-tools |
| Minato Soft | `.pac` + `.bin` scripts | Minato-Arch |
| Minori | `.arc` (per-game key list published) | MinoriEngine-Arch |
| NeXAS | `datu8` archives | nexas-datu8 |
| Circus (Mes) | script containers | MesTextTool |
| InnocentGrey | script format | FlowerScript |
| Escude | `.BIN` archives | Bincude |
| Debonosu Works | `.pak` | DebonosuWorks_Tools |
| DDSystem | `DDP2` / `DDP3` | DDSystem |
| Ikura GDL | GGP images, SM2MPX10 containers | engine_ikura (Kaitai) |
| Tactics ADV | `VisualCode` scripts | Tactics_Script_Tool |
| Tmr-Hiro ADV | `.PAC` v1/v2 | PACkager |
| Unison Shift | `PAC` / `DAT` | UnisonShiftManager |
| Tanuki/Kaeru Soft | `.tac` (BCS) | GARbro |
| Propeller | MPK archives, MSC scripts, MGR images | propeller-tools |
| PJADV | `textdata.bin`, `scenario.dat` | RxPJADV |
| GXC | `.sce` scripts | GXC_engine_tools |
| GSIWin | UTF-8 script versions | FGSIWinTool |
| Famous Writer | FWD binary archives | gakuen_handsome write-up |
| Kaguya | `message.dat` + own LINK6 variant | Kaguya_Tool |
| SLG System | `szs`, `SFP` (SPD+SPL) | SLGSystemDataTool |
| FamilyAdvSystem | CSAF archives | CSAF_Tool |
| Marble | `.mbl` (per-game key via GARbro) | MARBLE-ENGINE-TOOL-KIT |
| Light.vn | `.vndat` / `.mcdat` | Light.vnTools |
| Mware | engine files | MwareStuff |
| Valkyria (MICo) | `.sdt` / `.dat` / `.mg2` | RxValkyria, MICo_Guide |
| system-nnn | `.spt` (XOR) | system-nnn-translator |
| RioShiina | engine archives | RioShiinaTools |
| Xuse / Eternal | engine archives | (see list entry) |
| FVP | `.bin` archives (audio) | fvp-rs (Rust) |
| NekoGameSDK | `.pak` (`NEKOPACK4A`) | NekoGameSDK_PackTool |
| Abogado | `.DSK` + `.PFT` index | Abogado-Arch-KG |
| AVG32 | bytecode | adieu (disassembler) |
| YU-RIS YBN text | `.ybn` string pool | currently documented limitation |

## Deprioritized (not VN-exclusive)

RPG Maker (RGSSAD/RGSS3A), RPG Developer Bakin (`.rbpack`), SRPG Studio (`.dts`), Wolf already in Tier 1; Unity/UTAGE, Godot, NVList (`.nvl`), Twine and the interactive-fiction VMs (Z-machine, TADS, Glulx, Magnetic Scrolls, Level 9, AGT, Alan, ADRIFT, Comprehend), Adventure Game Studio, PyMO, ERA/Emuera, plus non-VN legacy engines (SCUMM, SCI, LithTech, CryEngine, Source, Unreal, Unity…). Revisit only on explicit demand.

## Method

For each engine: build a fixture from a freely available game sample or the reference tool's test data, implement the unpacker in `vnforge-engines`, differentially verify byte-level against the reference tool, keep engine-specific crypto out of `vnforge-core` (external keys via CLI/adapter options), and extend the README engine table only after the round-trip test is green.
