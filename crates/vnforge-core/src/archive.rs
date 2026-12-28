//! Archive model shared by all engine adapters.
//!
//! The shape (entries with offset/size + extracted contents) follows
//! akaibu's `FileEntry`/`FileContents`, but adds what the spec requires and
//! akaibu lacks: repacking and normalized text extraction as first-class
//! operations on the same in-memory archive representation.

use std::path::{Path, PathBuf};

use crate::{safe_entry_path, Result, VnforgeError};

/// One file inside an opened archive.
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let end = start
            .checked_add(entry.stored_size as usize)
            .ok_or_else(|| crate::VnforgeError::engine(self.engine, "entry size overflow"))?;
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
        std::fs::create_dir_all(parent).map_err(|e| crate::VnforgeError::io(&dest, e))?;
    }
    std::fs::write(&dest, contents).map_err(|e| crate::VnforgeError::io(&dest, e))?;
    Ok(dest)
}

/// Decoder for one entry of an [`OpenArchive`]: produces the entry's
/// final (decompressed, decrypted) bytes. Built by the adapter at
/// `open` time; core treats it as an opaque callable, so no engine
/// knowledge lives here.
type EntryDecoder = Box<dyn Fn() -> Result<Vec<u8>> + Send + Sync>;

/// A reusable archive handle: the index parsed **once**, entries
/// readable repeatedly without re-reading or re-parsing the source.
///
/// This is the browsing path for embedded UIs: the per-call
/// `EngineAdapter::list` / `read_entry` cost O(archive) per call, while
/// here one O(archive) `open` is followed by O(entry) reads (a 300 MiB /
/// 50-entry XP3 goes from ~72 ms per entry read to ~1 ms — measured in
/// `vnforge-engines/tests/perf_probe.rs`).
///
/// Like the rest of the adapters this is whole-file-in-memory (see the
/// README "Memory" section); streaming stays future work. `Send + Sync`
/// (the decoders carry the bound), so a GUI can open on one thread and
/// read from workers.
pub struct OpenArchive {
    engine: &'static str,
    source: PathBuf,
    entries: Vec<FileEntry>,
    decoders: Vec<EntryDecoder>,
}

impl OpenArchive {
    /// The adapter that opened this handle.
    pub fn engine(&self) -> &'static str {
        self.engine
    }

    /// The path the archive was opened from.
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// Parsed entries in index order.
    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn bounds_error(&self, index: usize) -> VnforgeError {
        VnforgeError::engine(
            self.engine,
            format!(
                "entry index {index} out of range (archive has {} entries)",
                self.entries.len()
            ),
        )
    }

    /// Entry by position (index order); out-of-range is a typed error.
    pub fn entry(&self, index: usize) -> Result<&FileEntry> {
        self.entries
            .get(index)
            .ok_or_else(|| self.bounds_error(index))
    }

    /// Position of the entry named `name`, if present.
    pub fn find(&self, name: &str) -> Option<usize> {
        self.entries.iter().position(|e| e.name == name)
    }

    /// Final bytes of one entry by position — decompressed and
    /// decrypted, equal to what `unpack_with` writes for that entry.
    pub fn read_entry(&self, index: usize) -> Result<Vec<u8>> {
        let decoder = self
            .decoders
            .get(index)
            .ok_or_else(|| self.bounds_error(index))?;
        decoder()
    }

    /// Final bytes of the entry named `name`; unknown names are typed
    /// errors.
    pub fn read_by_name(&self, name: &str) -> Result<Vec<u8>> {
        let index = self.find(name).ok_or_else(|| {
            VnforgeError::engine(
                self.engine,
                format!("entry `{name}` not found in the archive index"),
            )
        })?;
        self.read_entry(index)
    }
}

/// Incremental builder adapters use inside `EngineAdapter::open`.
pub struct OpenArchiveBuilder {
    engine: &'static str,
    source: PathBuf,
    entries: Vec<FileEntry>,
    decoders: Vec<EntryDecoder>,
}

impl OpenArchiveBuilder {
    pub fn new(engine: &'static str, source: &Path) -> Self {
        Self {
            engine,
            source: source.to_path_buf(),
            entries: Vec::new(),
            decoders: Vec::new(),
        }
    }

    /// Append one entry plus the closure producing its final bytes. The
    /// closure owns whatever parsed state it needs (share big state with
    /// `Arc`); it must be `Send + Sync` because reads may run on worker
    /// threads.
    pub fn entry(
        mut self,
        entry: FileEntry,
        decode: impl Fn() -> Result<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        self.entries.push(entry);
        self.decoders.push(Box::new(decode));
        self
    }

    /// Finish. Typed error (never a panic) if entries and decoders got
    /// out of sync — only possible through an adapter bug.
    pub fn build(self) -> Result<OpenArchive> {
        if self.entries.len() != self.decoders.len() {
            return Err(VnforgeError::engine(
                self.engine,
                "entry/decoder count mismatch (adapter bug)",
            ));
        }
        Ok(OpenArchive {
            engine: self.engine,
            source: self.source,
            entries: self.entries,
            decoders: self.decoders,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> OpenArchive {
        let mut b = OpenArchiveBuilder::new("stub", Path::new("/tmp/a.bin"));
        b = b.entry(
            FileEntry {
                name: "one.txt".into(),
                offset: 0,
                stored_size: 3,
                uncompressed_size: 3,
            },
            || Ok(b"one".to_vec()),
        );
        b = b.entry(
            FileEntry {
                name: "dir/two.bin".into(),
                offset: 3,
                stored_size: 3,
                uncompressed_size: 3,
            },
            || Ok(b"two".to_vec()),
        );
        b.build().unwrap()
    }

    #[test]
    fn handle_lists_reads_and_finds() {
        let h = sample();
        assert_eq!(h.engine(), "stub");
        assert_eq!(h.source(), Path::new("/tmp/a.bin"));
        assert_eq!(h.len(), 2);
        assert!(!h.is_empty());
        let names: Vec<&str> = h.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["one.txt", "dir/two.bin"]);
        assert_eq!(h.entry(0).unwrap().offset, 0);
        assert_eq!(h.read_entry(0).unwrap(), b"one");
        assert_eq!(h.find("dir/two.bin"), Some(1));
        assert_eq!(h.read_by_name("dir/two.bin").unwrap(), b"two");
    }

    #[test]
    fn out_of_range_and_unknown_names_are_typed_errors() {
        let h = sample();
        let err = h.entry(2).unwrap_err();
        assert!(matches!(err, VnforgeError::Engine { .. }), "got {err:?}");
        assert!(h.read_entry(2).is_err());
        let err = h.read_by_name("missing").unwrap_err();
        assert!(
            err.to_string().contains("missing"),
            "error should name the entry: {err}"
        );
        assert_eq!(h.find("missing"), None);
    }

    #[test]
    fn handle_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<OpenArchive>();
        assert_send_sync::<OpenArchiveBuilder>();
    }

    #[test]
    fn empty_handle_is_valid() {
        let h = OpenArchiveBuilder::new("stub", Path::new("/tmp/empty.bin"))
            .build()
            .unwrap();
        assert!(h.is_empty());
        assert_eq!(h.len(), 0);
        assert!(h.entries().is_empty());
    }
}
