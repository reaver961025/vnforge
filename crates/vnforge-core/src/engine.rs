//! The `EngineAdapter` trait: the single extension point of vnforge.
//!
//! Adapted from akaibu's `Scheme`/`Archive` split (https://github.com/Forlos/akaibu):
//! adapters probe inputs and expose extraction; vnforge additionally demands
//! `extract_text` and `repack` so translation is a first-class workflow
//! (the gap the spec calls out in akaibu).
//!
//! Every operation exists in two spellings sharing one real code path:
//! * `unpack_with` / `extract_text_with` / `repack_with` take an explicit
//!   [`OpContext`] (key material, progress, cancellation) — the embedded /
//!   GUI path;
//! * `unpack` / `extract_text` / `repack` are provided methods delegating
//!   with [`OpContext::ambient`] — the CLI path, behaviorally identical to
//!   the pre-context trait: options are one `VNFORGE_*` snapshot, no
//!   progress, no cancellation.
//!
//! Adapters read per-game key material **only** from
//! `ctx.options` — never from the environment directly.

use std::path::Path;

use crate::{
    Capabilities, FileEntry, OpContext, OpenArchive, Result, TextEntry, TranslationMap,
    UnpackReport, VnforgeError,
};

/// Unique engine identifier (e.g. `kirikiri`, `renpy`, `yu-ris`).
pub type EngineId = &'static str;

/// Result of the detection: engine + confidence + evidence.
#[derive(Debug, Clone)]
pub struct Detection {
    pub engine: EngineId,
    /// 0.0..=1.0; magic-number hit = 1.0, extension heuristic <= 0.5.
    pub confidence: f32,
    /// Human-readable reasons, also shown on ambiguous detection.
    pub evidence: Vec<String>,
}

impl Detection {
    pub fn certain(engine: EngineId, evidence: Vec<String>) -> Self {
        Self {
            engine,
            confidence: 1.0,
            evidence,
        }
    }

    pub fn heuristic(engine: EngineId, confidence: f32, evidence: Vec<String>) -> Self {
        Self {
            engine,
            confidence: confidence.clamp(0.0, 0.5),
            evidence,
        }
    }
}

/// An engine adapter. Contract:
/// * `probe` is cheap (a few bytes) and pure w.r.t. file content.
/// * `unpack_with` extracts everything under `output_dir` (path-safe),
///   emitting one [`ProgressEvent`](crate::ProgressEvent) per entry and
///   honoring cancellation between entries where implemented.
/// * `extract_text_with` parses the *original archive* and returns
///   normalized [`crate::TextEntry`]s.
/// * `repack_with` rebuilds the archive at `output` with translations
///   applied, preserving structure and encoding; with an empty translation
///   map the output must be byte-identical to the input (acceptance
///   criterion — adapters implement this with a copy fast-path plus a full
///   rewrite path exercised by the translated tests).
/// * `list` / `read_entry` expose the parsed index and single-entry bytes
///   without touching disk; adapters without an index reader keep the
///   honest `Unsupported` default.
/// * `capabilities` reports what the adapter supports and which
///   conditional keys it reads from `ctx.options`.
pub trait EngineAdapter: Send + Sync {
    fn id(&self) -> EngineId;
    fn probe(&self, path: &Path) -> Option<Detection>;

    /// Unpack with an explicit [`OpContext`] (the real implementation).
    fn unpack_with(&self, input: &Path, output_dir: &Path, ctx: &OpContext)
        -> Result<UnpackReport>;

    /// Text extraction with an explicit [`OpContext`].
    fn extract_text_with(&self, input: &Path, ctx: &OpContext) -> Result<Vec<TextEntry>>;

    /// Repack with an explicit [`OpContext`].
    fn repack_with(
        &self,
        input: &Path,
        translations: &TranslationMap,
        output: &Path,
        ctx: &OpContext,
    ) -> Result<()>;

    // Provided (retro-compatible, the CLI path): same operation with a
    // per-call ambient context — `VNFORGE_*` snapshot, no progress, no
    // cancellation.

    fn unpack(&self, input: &Path, output_dir: &Path) -> Result<UnpackReport> {
        self.unpack_with(input, output_dir, &OpContext::ambient())
    }

    fn extract_text(&self, input: &Path) -> Result<Vec<TextEntry>> {
        self.extract_text_with(input, &OpContext::ambient())
    }

    fn repack(&self, input: &Path, translations: &TranslationMap, output: &Path) -> Result<()> {
        self.repack_with(input, translations, output, &OpContext::ambient())
    }

    /// What this adapter supports (machine-readable README row).
    fn capabilities(&self) -> Capabilities;

    /// Parsed index entries, without extracting anything.
    ///
    /// Honest default: `Unsupported` (an adapter without an index reader
    /// must not fake one).
    fn list(&self, _input: &Path, _ctx: &OpContext) -> Result<Vec<FileEntry>> {
        Err(VnforgeError::Unsupported {
            engine: self.id(),
            op: "list",
        })
    }

    /// One entry's bytes, already decompressed and decrypted, without
    /// touching the disk. The bytes must equal what `unpack_with` writes
    /// for that entry.
    ///
    /// Honest default: `Unsupported`.
    fn read_entry(&self, _input: &Path, _entry: &FileEntry, _ctx: &OpContext) -> Result<Vec<u8>> {
        Err(VnforgeError::Unsupported {
            engine: self.id(),
            op: "read_entry",
        })
    }

    /// Open the archive once: parse the index and return a reusable
    /// [`OpenArchive`] handle whose `read_entry` costs O(entry) instead
    /// of O(archive) per call — the browsing path for embedded UIs.
    /// Adapters implementing `list`/`read_entry` should implement this
    /// as the single real path and delegate those to it.
    ///
    /// Honest default: `Unsupported` (same gap policy as `list`/
    /// `read_entry`).
    fn open(&self, _input: &Path, _ctx: &OpContext) -> Result<OpenArchive> {
        Err(VnforgeError::Unsupported {
            engine: self.id(),
            op: "open",
        })
    }
}
