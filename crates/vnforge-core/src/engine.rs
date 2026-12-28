//! The `EngineAdapter` trait: the single extension point of vnforge.
//!
//! Adapted from akaibu's `Scheme`/`Archive` split (https://github.com/Forlos/akaibu):
//! adapters probe inputs and expose extraction; vnforge additionally demands
//! `extract_text` and `repack` so translation is a first-class workflow
//! (the gap the spec calls out in akaibu).

use std::path::Path;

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
/// * `unpack` extracts everything under `output_dir` (path-safe).
/// * `extract_text` parses the *original archive* and returns normalized
///   [`crate::TextEntry`]s.
/// * `repack` rebuilds the archive at `output` with translations applied,
///   preserving structure and encoding; with an empty translation map the
///   output must be byte-identical to the input (acceptance criterion —
///   adapters implement this with a copy fast-path plus a full rewrite
///   path exercised by the translated tests).
pub trait EngineAdapter: Send + Sync {
    fn id(&self) -> EngineId;
    fn probe(&self, path: &Path) -> Option<Detection>;
    fn unpack(&self, input: &Path, output_dir: &Path) -> crate::Result<crate::UnpackReport>;
    fn extract_text(&self, input: &Path) -> crate::Result<Vec<crate::TextEntry>>;
    fn repack(
        &self,
        input: &Path,
        translations: &crate::TranslationMap,
        output: &Path,
    ) -> crate::Result<()>;
}
