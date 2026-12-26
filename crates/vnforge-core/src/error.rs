//! Typed errors for vnforge.
//!
//! Design goals from the spec: every parse failure carries the offset where
//! it happened, the field that was expected and the value that was found;
//! adapters report engine-specific failures through [`VnforgeError::Engine`]
//! with their own message; panicking on corrupt data is forbidden, so no
//! code path in core or adapters uses `unwrap`/`expect` on untrusted input.

use std::path::PathBuf;

/// Result alias used across the workspace.
pub type Result<T> = std::result::Result<T, VnforgeError>;

/// Error type for the whole crate family. Engine adapters are encouraged to
/// wrap their own `thiserror` enums into [`VnforgeError::Engine`].
#[derive(Debug, thiserror::Error)]
pub enum VnforgeError {
    /// Structured binary-parse failure: offset + expected + found.
    #[error("{source} (at file offset {offset:#x})")]
    Parse {
        source: ParseError,
        offset: u64,
    },

    /// Engine-adapter specific failure (unpack/repack/text).
    #[error("engine `{engine}`: {message}")]
    Engine {
        engine: &'static str,
        message: String,
    },

    /// The detected engine does not implement the requested operation.
    #[error("engine `{engine}` does not support `{op}` yet")]
    Unsupported {
        engine: &'static str,
        op: &'static str,
    },

    /// Two or more adapters claimed the same input with equal confidence.
    #[error("ambiguous detection: {candidates}")]
    AmbiguousDetection { candidates: String },

    /// No adapter recognized the input.
    #[error("no engine recognized input `{path}`")]
    UnknownFormat { path: PathBuf },

    /// I/O error with context about which file failed.
    #[error("io error on `{path}`: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    /// The requested translation JSON is malformed or inconsistent.
    #[error("translation file error: {0}")]
    Translation(String),

    /// An entry name is unsafe to extract (traversal / absolute path).
    #[error("unsafe entry path: {0}")]
    UnsafePath(#[from] SafePathError),
}

impl VnforgeError {
    /// Build a structured parse error at `offset` for a field `expected`
    /// whose actual `found` value did not match.
    pub fn parse(offset: u64, expected: impl Into<String>, found: impl Into<String>) -> Self {
        Self::Parse {
            source: ParseError {
                expected: expected.into(),
                found: found.into(),
            },
            offset,
        }
    }

    /// Error for an engine adapter, tagging it with the adapter name.
    pub fn engine(engine: &'static str, message: impl Into<String>) -> Self {
        Self::Engine {
            engine,
            message: message.into(),
        }
    }

    /// Attach the failing path to any `std::io::Error`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

/// The structured half of [`VnforgeError::Parse`].
#[derive(Debug, thiserror::Error)]
#[error("expected {expected}, found {found}")]
pub struct ParseError {
    pub expected: String,
    pub found: String,
}

/// Path-safety failures (see `path_safety.rs`).
#[derive(Debug, thiserror::Error)]
pub enum SafePathError {
    #[error("entry name is empty")]
    Empty,
    #[error("entry name `{0}` is an absolute path")]
    Absolute(String),
    #[error("entry name `{0}` contains `..` traversal")]
    Traversal(String),
    #[error("entry name `{0}` contains NUL or control characters")]
    ControlChars(String),
    #[error("entry name `{0}` is not valid UTF-8 after decoding")]
    InvalidUtf8(String),
}

impl From<VnforgeError> for std::io::Error {
    /// Flatten into an I/O error so callers that only speak `io::Error`
    /// (e.g. fs writes) still get a useful message.
    fn from(e: VnforgeError) -> Self {
        std::io::Error::other(e.to_string())
    }
}
