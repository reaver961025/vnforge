# Contributing to vnforge

Two main ways to extend vnforge: add an engine adapter, or describe a format declaratively with Kaitai. Both start the same way — **never implement a format you cannot verify**: get a real (legally shareable) sample or a trustworthy reference implementation first. This is the project's #1 rule; see "Do not invent formats" below.

## Adding an engine adapter (static, feature-gated)

1. **Create the module**: `crates/vnforge-engines/src/<engine>.rs`, gated behind a cargo feature:

   ```toml
   # crates/vnforge-engines/Cargo.toml
   [features]
   <engine> = []
   ```

   ```rust
   // crates/vnforge-engines/src/lib.rs
   #[cfg(feature = "<engine>")]
   pub mod <engine>;
   ```

2. **Implement the trait** (`vnforge_core::EngineAdapter`):

   ```rust
   pub struct MyEngineAdapter;

   impl EngineAdapter for MyEngineAdapter {
       fn id(&self) -> EngineId { "my-engine" }
       fn probe(&self, path: &Path) -> Option<Detection> {
           // Magic bytes → Detection::certain; extension → Detection::heuristic (≤ 0.5).
       }
       fn unpack_with(&self, input: &Path, output_dir: &Path, ctx: &OpContext)
           -> Result<UnpackReport> {
           // Parse index, extract entries via vnforge_core::write_entry (path-safe),
           // ideally with rayon par_iter (see kirikiri.rs). Long loops:
           // ctx.check_cancel()? per entry + ctx.emit(ProgressEvent) per entry
           // (in par_iter: map -> Result + collect::<Result<Vec<_>>>()).
       }
       fn extract_text_with(&self, input: &Path, ctx: &OpContext)
           -> Result<Vec<TextEntry>> {
           // Decode with TextEncoding (Shift-JIS unless proven otherwise!).
       }
       fn repack_with(&self, input: &Path, t: &TranslationMap, output: &Path,
           ctx: &OpContext) -> Result<()> {
           // Empty-map fast path: byte-identical copy (see acceptance tests).
       }
       fn capabilities(&self) -> Capabilities {
           // Honest machine-readable README row: Support::Full / Partial("…")
           // / Unsupported + the conditional KeySpecs you read from ctx.options.
       }
       // open(): the browsing path for embedded UIs — parse the index once
       // into an OpenArchive (OpenArchiveBuilder; decoders are closures
       // capturing the parsed state via Arc). Implement it as the single
       // real path and delegate list()/read_entry() to it when the index
       // parse factors out cleanly; defaults are honest Unsupported.
   }
   ```

   The plain `unpack` / `extract_text` / `repack` spellings are provided
   methods that delegate with `OpContext::ambient()` — never implement or
   call those from adapter code.

3. **Register it** — one line in `default_registry()` (`crates/vnforge-engines/src/lib.rs`):

   ```rust
   #[cfg(feature = "<engine>")]
   { builder = builder.register(Arc::new(my_engine::MyEngineAdapter)); }
   ```

   That is the *entire* core change: zero. The registry probes every registered adapter automatically.

4. **Fixtures & tests**: add a free-content sample to `tests/fixtures/` (generate it with a Python script like `gen_fixtures.py` — never commit copyrighted game data), then add tests mirroring the kirikiri ones: `parse_and_unpack`, `roundtrip_empty_is_byte_identical` (if you support repack), `rebuild_path_is_loadable_and_translated`, `extract_text_finds_dialogue`, `corrupt_magic_errors_with_offset`, plus a detection test in `vnforge-cli`.

5. **Document the format**: cite your references (engine source, GARbro/arc_unpacker, akaibu, awesome-game-file-format-reversing entries) in the module header comment and in the README's engine table.

**Hard rules**:
- No `unsafe` (forbidden workspace-wide).
- Engine-specific crypto/compression stays inside your module — optional feature deps belong to `vnforge-engines`, never `vnforge-core`.
- Every parse error must carry offset + expected + found; no `unwrap()`/`expect()` on archive data.
- Entry names go through `vnforge_core::write_entry` so path traversal is rejected.

## Writing a .ksy for a new format (declarative route)

For formats with repetitive tabular structure (index tables, chunk arrays), a [Kaitai Struct](https://kaitai.io/) spec beats hand-rolled cursors. vnforge plans to consume them through [kaitai-rs](https://github.com/Rog3rSm1th/kaitai-rs), which compiles `.ksy` → zero-copy Rust parsers in `build.rs` with no generated files to commit.

1. **Write the spec** (e.g. `crates/vnforge-engines/formats/myengine.ksy`):

   ```yaml
   meta:
     id: myengine
     file-extension: dat
     endian: le
   seq:
     - id: magic
       contents: [0x4d, 0x59, 0x45, 0x4e]   # MYEN
     - id: entry_count
       type: u32
     - id: entries
       type: entry
       repeat: expr
       repeat-expr: entry_count
   types:
     entry:
       seq:
         - id: name_len
           type: u8
         - id: name
           size: name_len
           type: str
           encoding: SHIFT-JIS
         - id: offset
           type: u32
         - id: size
           type: u32
   ```

2. **Generate the parser in build.rs** (once a format is adopted — this is the planned integration point; not yet wired for the MVP engines, which predate the decision):

   ```rust
   // crates/vnforge-engines/build.rs
   fn main() {
       #[cfg(feature = "myengine-kaitai")]
       kaitai_codegen::build::compile("formats/myengine.ksy");
   }
   ```

   ```rust
   mod myengine { kaitai_rt::include_ksy!("myengine"); }
   let archive = myengine::Myengine::parse(&data)?; // borrows `data`, zero-copy
   ```

3. **Use it from the adapter**: implement `EngineAdapter` as above, but parse via the generated types; keep encryption/XOR steps in adapter code (Kaitai specs don't encode game-specific obfuscation well — that logic stays in Rust).

4. **When NOT to use .ksy**: heavily conditional formats (XP3's continuation-flagged index blocks, Ren'Py's pickle memoization) are clearer with a hand cursor + typed errors. Rule of thumb from kaitai-rs's own README: repetitive tables → .ksy; state machines → Rust.

## Do not invent formats

If you have no real sample and no reference implementation, open an issue marked `engine-request` describing what you know (magic bytes, where you saw it) and mark the engine `planned` in the README table. A wrong adapter corrupts user data; an honest "planned" does not. YU-RIS `.ybn` script text is the in-repo example: unpack works, text/repack are documented as unimplemented rather than guessed.

## Dynamic loading (future)

The MVP is static (feature flags). If dynamic plugins become necessary, the plan is `abi_stable` (Rust ABI with layout verification at load time) — never raw `libloading` of Rust dylibs (Rust's ABI is unstable by design). Open an issue before starting that work; it touches the registry and should be designed with the core traits frozen first.
