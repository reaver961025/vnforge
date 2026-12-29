//! Per-operation context: engine key material, progress and cancellation.
//!
//! This is the GUI-ready execution path. Instead of process-global
//! environment variables and all-or-nothing operations, every `*_with`
//! engine method takes an [`OpContext`] carrying
//! * the per-game key material ([`EngineOptions`]),
//! * an optional progress sink ([`ProgressSink`]),
//! * a best-effort [`CancelToken`].
//!
//! Option names are *exactly* the historical `VNFORGE_*` environment
//! variable names, so [`OpContext::ambient`] reproduces the CLI behavior
//! with zero mapping and zero engine knowledge in core: it snapshots every
//! `VNFORGE_*` variable once per operation, and the rest of the process
//! never reads the environment. Embedded callers (the future GUI) build
//! the options explicitly and never touch the environment at all.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::{Result, VnforgeError};

/// Prefix every historical vnforge key variable carries.
const ENV_PREFIX: &str = "VNFORGE_";

/// Per-game key material for one operation.
///
/// Option names are the historical `VNFORGE_*` environment variable names
/// (see each adapter's `capabilities().required_keys` for the list, the
/// expected format and when a key is actually needed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineOptions(BTreeMap<String, String>);

impl EngineOptions {
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style insert (chains: `with(k1, v1).with(k2, v2)`).
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.0.insert(name.to_owned(), value.to_owned());
        self
    }

    /// The value configured for `name`, if any.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

/// Coarse phase of an operation, reported by [`ProgressEvent::phase`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressPhase {
    /// Parsing the archive index (before any entry is processed).
    ParseIndex,
    /// Unpacking entries.
    Unpack,
    /// Extracting translatable text.
    ExtractText,
    /// Rebuilding the archive.
    Repack,
}

/// One progress tick. `current`/`total` are entry counts for the phase
/// (parallel adapters may emit them out of order — a UI should render a
/// count, not assume monotonicity).
#[derive(Debug, Clone)]
pub struct ProgressEvent {
    pub phase: ProgressPhase,
    pub current: usize,
    pub total: usize,
    pub entry: Option<String>,
}

/// Called from worker threads too (adapters unpack with rayon), hence the
/// `Send + Sync` bound on the callable.
pub type ProgressSink = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

/// Best-effort, shareable cancellation flag.
///
/// Clones share the same underlying flag; [`OpContext::check_cancel`]
/// turns a set flag into a typed error (see [`VnforgeError::Cancelled`]
/// for the best-effort semantics).
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Request cancellation. In-flight work finishes per the adapters'
    /// between-entries checkpoints.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Everything an engine method needs beyond its file arguments.
///
/// Construct with [`OpContext::ambient`] for CLI-compatible behavior, or
/// with explicit fields (Default + struct update syntax) from an embedded
/// caller:
///
/// ```
/// # use vnforge_core::{EngineOptions, OpContext};
/// let ctx = OpContext {
///     options: EngineOptions::new().with("VNFORGE_KIRIKIRI_CRYPT", "hash"),
///     ..OpContext::default()
/// };
/// assert_eq!(ctx.options.get("VNFORGE_KIRIKIRI_CRYPT"), Some("hash"));
/// assert!(ctx.progress.is_none());
/// ```
/// (`Debug` is intentionally not derived: the progress sink is a bare
/// `dyn Fn` and the struct is meant to be moved around, not printed.)
#[derive(Clone, Default)]
pub struct OpContext {
    /// Key material; names are the historical `VNFORGE_*` variable names.
    pub options: EngineOptions,
    /// Optional progress sink; `emit` is a no-op while `None`.
    pub progress: Option<ProgressSink>,
    /// Best-effort cancellation.
    pub cancel: CancelToken,
}

impl OpContext {
    /// The CLI path: no progress, no cancellation, and one snapshot of
    /// every `VNFORGE_*` environment variable as the options. Adapters
    /// read key material from [`Self::options`] only — nothing else in
    /// the process consults the environment.
    pub fn ambient() -> Self {
        let mut options = BTreeMap::new();
        for (name, value) in std::env::vars() {
            if name.starts_with(ENV_PREFIX) {
                options.insert(name, value);
            }
        }
        Self {
            options: EngineOptions(options),
            progress: None,
            cancel: CancelToken::new(),
        }
    }

    /// Emit a progress event; no-op while no sink is configured.
    pub fn emit(&self, ev: ProgressEvent) {
        if let Some(sink) = &self.progress {
            sink(ev);
        }
    }

    /// Checkpoint between entries: `Err(VnforgeError::Cancelled)` once the
    /// token has been cancelled.
    pub fn check_cancel(&self) -> Result<()> {
        if self.cancel.is_cancelled() {
            Err(VnforgeError::Cancelled)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unique variable name: `std::env` is process-global and tests run in
    /// parallel, so the name must not collide with any other test's vars.
    const TEST_VAR: &str = "VNFORGE_OPCTX_AMBIENT_TEST_D47A1";

    #[test]
    fn ambient_snapshots_vnforge_prefixed_vars() {
        std::env::set_var(TEST_VAR, "scheme-value");
        let ctx = OpContext::ambient();
        assert_eq!(ctx.options.get(TEST_VAR), Some("scheme-value"));
        assert!(ctx.progress.is_none());
        assert!(!ctx.cancel.is_cancelled());
        std::env::remove_var(TEST_VAR);
        // A snapshot: removing the variable does not change past contexts.
        assert_eq!(ctx.options.get(TEST_VAR), Some("scheme-value"));
    }

    #[test]
    fn ambient_ignores_unprefixed_vars() {
        std::env::set_var("SOME_UNRELATED_VAR_D47A1", "nope");
        let ctx = OpContext::ambient();
        assert_eq!(ctx.options.get("SOME_UNRELATED_VAR_D47A1"), None);
        std::env::remove_var("SOME_UNRELATED_VAR_D47A1");
    }

    #[test]
    fn engine_options_builder_roundtrip() {
        let opts = EngineOptions::new()
            .with("VNFORGE_A", "1")
            .with("VNFORGE_B", "2");
        assert_eq!(opts.get("VNFORGE_A"), Some("1"));
        assert_eq!(opts.get("VNFORGE_B"), Some("2"));
        assert_eq!(opts.get("VNFORGE_C"), None);
        let ctx = OpContext {
            options: opts,
            ..OpContext::default()
        };
        assert_eq!(ctx.options.get("VNFORGE_A"), Some("1"));
    }

    #[test]
    fn cancel_token_is_shared_and_idempotent() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert!(!clone.is_cancelled());
        token.cancel();
        assert!(clone.is_cancelled());
        token.cancel(); // idempotent
        assert!(clone.is_cancelled());
    }

    #[test]
    fn check_cancel_maps_to_typed_error() {
        let ctx = OpContext {
            cancel: CancelToken::new(),
            ..OpContext::default()
        };
        assert!(ctx.check_cancel().is_ok());
        ctx.cancel.cancel();
        let err = ctx.check_cancel().unwrap_err();
        assert!(matches!(err, VnforgeError::Cancelled), "got {err:?}");
        assert_eq!(err.to_string(), "operation cancelled by user");
    }

    #[test]
    fn emit_without_sink_is_noop_and_with_sink_fires() {
        let ctx = OpContext::default();
        // Must not panic:
        ctx.emit(ProgressEvent {
            phase: ProgressPhase::Unpack,
            current: 1,
            total: 2,
            entry: None,
        });
        let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c2 = count.clone();
        let ctx = OpContext {
            progress: Some(std::sync::Arc::new(move |ev: ProgressEvent| {
                assert_eq!(ev.phase, ProgressPhase::Unpack);
                assert_eq!(ev.total, 2);
                c2.fetch_add(1, Ordering::Relaxed);
            })),
            ..OpContext::default()
        };
        ctx.emit(ProgressEvent {
            phase: ProgressPhase::Unpack,
            current: 1,
            total: 2,
            entry: Some("a.ks".into()),
        });
        assert_eq!(count.load(Ordering::Relaxed), 1);
    }
}
