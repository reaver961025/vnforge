//! Adapter registry and detection driver.
//!
//! Detection pattern from akaibu (magic-number dispatch in
//! `akaibu/src/magic/mod.rs`), generalized: the core probes every
//! registered adapter, picks the highest confidence, and reports an
//! ambiguity error listing tied candidates so the user can force one
//! with `--engine` (spec requirement).

use std::path::Path;
use std::sync::Arc;

use crate::{Detection, EngineAdapter, Result, VnforgeError};

/// Registry of compiled-in adapters (feature-gated by the engines crate).
pub struct Registry {
    engines: Vec<Arc<dyn EngineAdapter>>,
}

impl Registry {
    /// Empty registry; the engines crate builds the real one.
    pub fn empty() -> Self {
        Self {
            engines: Vec::new(),
        }
    }

    /// Probe every engine, return the best detection. Ties error out with
    /// the candidate list; no match is `UnknownFormat`.
    pub fn detect(&self, path: &Path) -> Result<Detection> {
        let hits: Vec<Detection> = self.engines.iter().filter_map(|a| a.probe(path)).collect();
        let Some(best) = hits.iter().max_by(|a, b| {
            a.confidence
                .partial_cmp(&b.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        }) else {
            return Err(VnforgeError::UnknownFormat {
                path: path.to_path_buf(),
            });
        };
        let tied: Vec<&Detection> = hits
            .iter()
            .filter(|d| (d.confidence - best.confidence).abs() < f32::EPSILON)
            .collect();
        if tied.len() > 1 {
            let candidates = tied.iter().map(|d| d.engine).collect::<Vec<_>>().join(", ");
            return Err(VnforgeError::AmbiguousDetection { candidates });
        }
        Ok(best.clone())
    }

    /// Adapter by exact engine id (for `--engine`).
    pub fn adapter(&self, engine: &str) -> Option<&dyn EngineAdapter> {
        self.engines
            .iter()
            .find(|a| a.id() == engine)
            .map(|a| a.as_ref())
    }

    pub fn engine_ids(&self) -> Vec<&'static str> {
        self.engines.iter().map(|a| a.id()).collect()
    }

    /// Resolve the adapter: forced id if given, else best detection.
    pub fn resolve(&self, path: &Path, forced: Option<&str>) -> Result<&dyn EngineAdapter> {
        if let Some(id) = forced {
            return self.adapter(id).ok_or_else(|| VnforgeError::UnknownFormat {
                path: format!("engine `{id}` not registered").into(),
            });
        }
        let det = self.detect(path)?;
        self.adapter(det.engine)
            .ok_or_else(|| VnforgeError::UnknownFormat {
                path: path.to_path_buf(),
            })
    }
}

/// Incremental builder used by the engines crate.
#[derive(Default)]
pub struct RegistryBuilder {
    engines: Vec<Arc<dyn EngineAdapter>>,
}

impl RegistryBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(mut self, adapter: Arc<dyn EngineAdapter>) -> Self {
        self.engines.push(adapter);
        self
    }

    pub fn build(self) -> Registry {
        Registry {
            engines: self.engines,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Capabilities, EngineId, OpContext, TextEntry, TranslationMap, UnpackReport};

    struct StubEngine(&'static str, f32);
    impl EngineAdapter for StubEngine {
        fn id(&self) -> EngineId {
            self.0
        }
        fn probe(&self, _: &Path) -> Option<Detection> {
            Some(Detection {
                engine: self.0,
                confidence: self.1,
                evidence: vec!["stub".into()],
            })
        }
        fn unpack_with(&self, _: &Path, _: &Path, _: &OpContext) -> Result<UnpackReport> {
            unreachable!()
        }
        fn extract_text_with(&self, _: &Path, _: &OpContext) -> Result<Vec<TextEntry>> {
            unreachable!()
        }
        fn repack_with(&self, _: &Path, _: &TranslationMap, _: &Path, _: &OpContext) -> Result<()> {
            unreachable!()
        }
        fn capabilities(&self) -> Capabilities {
            unreachable!()
        }
    }

    #[test]
    fn highest_confidence_wins() {
        let reg = RegistryBuilder::new()
            .register(Arc::new(StubEngine("weak", 0.3)))
            .register(Arc::new(StubEngine("strong", 1.0)))
            .build();
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("x.bin");
        std::fs::write(&f, b"x").unwrap();
        assert_eq!(reg.detect(&f).unwrap().engine, "strong");
    }

    #[test]
    fn ties_are_ambiguous() {
        let reg = RegistryBuilder::new()
            .register(Arc::new(StubEngine("a", 1.0)))
            .register(Arc::new(StubEngine("b", 1.0)))
            .build();
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("x.bin");
        std::fs::write(&f, b"x").unwrap();
        assert!(matches!(
            reg.detect(&f),
            Err(VnforgeError::AmbiguousDetection { .. })
        ));
    }
}
