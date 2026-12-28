//! # vnforge-core
//!
//! The engine-agnostic heart of vnforge. It knows nothing about any concrete
//! archive format, any cipher or any compression scheme: those live entirely
//! inside the engine adapters in `vnforge-engines`.
//!
//! What the core provides:
//! * the [`EngineAdapter`] trait every engine adapter implements, with
//!   context-aware `*_with` methods plus retro-compatible provided
//!   spellings for the CLI,
//! * the [`OpContext`] those methods take: per-game key material
//!   ([`EngineOptions`], named after the historical `VNFORGE_*` variables),
//!   progress events and best-effort cancellation — no adapter reads the
//!   environment itself,
//! * per-engine [`Capabilities`] reporting for UIs,
//! * the [`Detection`] result and the [`Registry`] that picks the best
//!   matching adapter (detection pattern taken from akaibu's
//!   `Archive::parse` magic-number dispatch, extended with confidence
//!   scores and an ambiguity error instead of a silent first match),
//! * the normalized [`TextEntry`] / `TranslationMap`] text model
//!   (intermediate JSON format, in the spirit of VNTools-rs exporting text
//!   to gettext catalogs),
//! * typed errors carrying parse offsets, expected field and found values,
//!   as the spec demands ("never a panic on corrupt data"),
//! * path safety helpers that reject `..` traversal and absolute paths in
//!   entry names.

#![forbid(unsafe_code)]

mod archive;
mod capabilities;
mod detect;
mod engine;
mod error;
mod opcontext;
mod path_safety;
mod registry;
mod text;

pub use archive::{
    write_entry, Archive, FileContents, FileEntry, OpenArchive, OpenArchiveBuilder, UnpackReport,
};
pub use capabilities::{Capabilities, KeyFormat, KeySpec, Support};
pub use detect::{probe_prefix, starts_with};
pub use engine::{Detection, EngineAdapter, EngineId};
pub use error::SafePathError;
pub use error::{ParseError, Result, VnforgeError};
pub use opcontext::{
    CancelToken, EngineOptions, OpContext, ProgressEvent, ProgressPhase, ProgressSink,
};
pub use path_safety::safe_entry_path;
pub use registry::{Registry, RegistryBuilder};
pub use text::{entries_to_json, translations_from_json, TextEncoding, TextEntry, TranslationMap};
