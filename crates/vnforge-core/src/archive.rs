//! Archive model shared by all engine adapters.
//!
//! The shape (entries with offset/size + extracted contents) follows
//! akaibu's `FileEntry`/`FileContents`, but adds what the spec requires and
//! akaibu lacks: repacking and normalized text extraction as first-class
//! operations on the same in-memory archive representation.

use std::path::{Path, PathBuf};

use crate::{safe_entry_path, Result};

/// One file inside an opened archive.
#[derive(Debug, Clone)]
pub struct FileEntry {
    /// Entry name / path *inside* the archive (forward slashes, no leading `/`).
    pub name: String,
    /// Absolute offset of the stored (possibly compressed) data.
    pub offset: u64,
    /// Size of the stored (compressed) data.
    pub stored_size: u64,
    /// Size of the data after decompression (equal to `stored_size` when raw).
    pub uncompressed_size: u64,
}

/// An archive opened by an adapter: entries plus the bytes each entry points
/// at. Adapters construct this after parsing their index; the core never
/// assumes how the bytes are compressed or encrypted.
#[derive(Debug, Clone)]
pub struct Archive {
    /// Engine that produced this archive (e.g. `kirikiri`, `renpy`).
    pub engine: &'static str,
    /// Source path the archive was opened from.
    pub source: PathBuf,
    /// Parsed entries in index order.
    pub entries: Vec<FileEntry>,
    /// Full file bytes (owned). Large-file streaming is future work; see
    /// README "Memory" section. The MVP documents this trade-off.
    pub data: Vec<u8>,
}

impl Archive {
    /// Bytes stored for `entry` (compressed/encrypted form, as on disk).
    pub fn stored_bytes(&self, entry: &FileEntry) -> Result<&[u8]> {
        let start = entry.offset as usize;
        let end = start.checked_add(entry.stored_size as usize).ok_or_else(|| {
            crate::VnforgeError::engine(self.engine, "entry size overflow")
        })?;
        self.data
            .get(start..end)
            .ok_or_else(|| {
                crate::VnforgeError::parse(
                    entry.offset,
                    "entry within file bounds",
                    format!("end {end} beyond file length {}", self.data.len()),
                )
            })
            .map(|s| s as &[u8])
    }
}

/// What `unpack` produced: where files went and how many.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct UnpackReport {
    /// Directory the files were written to.
    pub output_dir: PathBuf,
    /// Number of files extracted.
    pub files: usize,
    /// Total uncompressed bytes extracted.
    pub total_bytes: u64,
    /// Entry names, in archive order (useful for audits / repack order).
    pub entry_names: Vec<String>,
}

/// Result of writing one entry to disk, used by adapters and the CLI.
pub struct FileContents {
    /// Decompressed, decrypted file bytes.
    pub contents: Vec<u8>,
    /// The safe relative path to write to (validated by `safe_entry_path`).
    pub rel_path: PathBuf,
}

/// Write extracted contents under `output_dir`, creating parents as needed.
/// Entry names are validated through [`crate::safe_entry_path`] first: a
/// name containing `..`, an absolute path or control characters is rejected
/// before any filesystem touch (path traversal requirement of the spec).
pub fn write_entry(output_dir: &Path, entry_name: &str, contents: &[u8]) -> Result<PathBuf> {
    let rel = safe_entry_path(entry_name)?;
    let dest = output_dir.join(&rel);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| crate::VnforgeError::io(&dest, e))?;
    }
    std::fs::write(&dest, contents).map_err(|e| crate::VnforgeError::io(&dest, e))?;
    Ok(dest)
}
