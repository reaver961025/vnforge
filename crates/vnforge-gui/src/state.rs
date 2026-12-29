//! GUI state machine and worker protocol — pure, headless-testable.

use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::sync::Arc;

use vnforge_core::{
    CancelToken, Capabilities, Detection, FileEntry, OpenArchive, ProgressEvent, TextEntry,
    TranslationMap, UnpackReport, VnforgeError,
};

/// One background operation. `Clone` so a failed operation (typically
/// `MissingKey`) can be re-run after the key dialog.
#[derive(Clone)]
pub enum Job {
    /// detect + capabilities + `EngineAdapter::open` (the browse handle).
    Open { input: PathBuf },
    Unpack {
        input: PathBuf,
        output: PathBuf,
        engine: &'static str,
    },
    ExtractText {
        input: PathBuf,
        engine: &'static str,
    },
    Repack {
        input: PathBuf,
        translations: Arc<TranslationMap>,
        output: PathBuf,
        engine: &'static str,
    },
    /// Decode one entry and write it to disk (the "Guardar entrada…"
    /// action). Re-opens the archive on the worker thread so the job
    /// stays self-contained — and inherits the key-retry flow.
    SaveEntry {
        input: PathBuf,
        index: usize,
        output: PathBuf,
        engine: &'static str,
    },
}

impl Job {
    pub fn label(&self) -> &'static str {
        match self {
            Job::Open { .. } => "Abriendo archivo",
            Job::Unpack { .. } => "Desempaquetando",
            Job::ExtractText { .. } => "Extrayendo texto",
            Job::Repack { .. } => "Reempaquetando",
            Job::SaveEntry { .. } => "Guardando entrada",
        }
    }
}

/// What a finished job produced.
pub enum Outcome {
    Opened {
        detection: Detection,
        capabilities: Capabilities,
        handle: OpenArchive,
    },
    Unpacked(UnpackReport),
    TextExtracted(Vec<TextEntry>),
    Repacked,
    /// One entry decoded to disk ("Guardar entrada…").
    Saved {
        name: String,
        path: PathBuf,
        bytes: u64,
    },
}

/// Manual `Debug`: `OpenArchive` holds decoder closures and cannot
/// derive it, but test failures want to name what they got.
impl std::fmt::Debug for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Outcome::Opened {
                detection, handle, ..
            } => write!(
                f,
                "Opened {{ engine: {}, entries: {} }}",
                detection.engine,
                handle.len()
            ),
            Outcome::Unpacked(report) => write!(f, "Unpacked({} files)", report.files),
            Outcome::TextExtracted(entries) => {
                write!(f, "TextExtracted({} entries)", entries.len())
            }
            Outcome::Repacked => write!(f, "Repacked"),
            Outcome::Saved { name, path, bytes } => {
                write!(f, "Saved({name}, {bytes} bytes -> {})", path.display())
            }
        }
    }
}

/// Messages a worker thread sends back to the UI thread.
pub enum WorkerMsg {
    Progress(ProgressEvent),
    Finished(Result<Outcome, VnforgeError>),
}

/// What to do after the key dialog submits.
pub enum Retry {
    /// Re-run the job that failed with `MissingKey`.
    Job(Job),
    /// Re-read the preview entry that failed with `MissingKey`.
    Preview { index: usize },
}

/// A running worker: its cancel token, message stream and last progress.
pub struct RunningOp {
    pub job_label: &'static str,
    pub token: CancelToken,
    pub rx: Receiver<WorkerMsg>,
    pub last: Option<ProgressEvent>,
}

/// The table never lays out more than this many rows per frame
/// (egui_extras has no virtualization; filter or unpack huge archives).
pub const MAX_VISIBLE_ROWS: usize = 2000;

/// One visible row in the entry table. Pre-rendered strings so the
/// table builder never borrows the app while drawing; the raw size is
/// kept because [`Sort::SizeDesc`] needs a numeric comparison.
pub struct RowDisplay {
    pub index: usize,
    pub name: String,
    pub size: u64,
    pub size_text: String,
}

/// Column order of the entry table. `Natural` = archive order.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Sort {
    #[default]
    Natural,
    NameAsc,
    NameDesc,
    SizeDesc,
}

impl Sort {
    /// Button order: Natural → Name↑ → Name↓ → Size↓ → Natural.
    pub fn next(self) -> Self {
        match self {
            Sort::Natural => Sort::NameAsc,
            Sort::NameAsc => Sort::NameDesc,
            Sort::NameDesc => Sort::SizeDesc,
            Sort::SizeDesc => Sort::Natural,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Sort::Natural => "Orden: archivo",
            Sort::NameAsc => "Nombre ↑",
            Sort::NameDesc => "Nombre ↓",
            Sort::SizeDesc => "Tamaño ↓",
        }
    }
}

/// Sort the (already filtered) rows in place.
pub fn sort_rows(rows: &mut [RowDisplay], sort: Sort) {
    match sort {
        Sort::Natural => rows.sort_by_key(|r| r.index),
        Sort::NameAsc => rows.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.index.cmp(&b.index))
        }),
        Sort::NameDesc => rows.sort_by(|a, b| {
            b.name
                .to_lowercase()
                .cmp(&a.name.to_lowercase())
                .then(a.index.cmp(&b.index))
        }),
        Sort::SizeDesc => rows.sort_by(|a, b| b.size.cmp(&a.size).then(a.index.cmp(&b.index))),
    }
}

/// Case-insensitive substring filter over entry names, capped at
/// [`MAX_VISIBLE_ROWS`] matches.
pub fn visible_indices(entries: &[FileEntry], filter: &str) -> Vec<usize> {
    let needle = filter.trim().to_lowercase();
    let mut out = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if out.len() >= MAX_VISIBLE_ROWS {
            break;
        }
        if needle.is_empty() || e.name.to_lowercase().contains(&needle) {
            out.push(i);
        }
    }
    out
}

/// `512 B` / `2.0 KiB` / `3.0 MiB` / `1.2 GiB`.
pub fn human_bytes(n: u64) -> String {
    const KI: f64 = 1024.0;
    let v = n as f64;
    if v >= KI * KI * KI {
        format!("{:.1} GiB", v / (KI * KI * KI))
    } else if v >= KI * KI {
        format!("{:.1} MiB", v / (KI * KI))
    } else if v >= KI {
        format!("{:.1} KiB", v / KI)
    } else {
        format!("{n} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> FileEntry {
        FileEntry {
            name: name.to_owned(),
            offset: 0,
            stored_size: 0,
            uncompressed_size: 0,
        }
    }

    #[test]
    fn filter_is_case_insensitive_substring() {
        let entries = vec![
            entry("scenario/first.ybn"),
            entry("readme.txt"),
            entry("data/BG.PNG"),
        ];
        assert_eq!(visible_indices(&entries, "YBN"), vec![0]);
        assert_eq!(visible_indices(&entries, "bg"), vec![2]);
        assert_eq!(visible_indices(&entries, ""), vec![0, 1, 2]);
        assert_eq!(visible_indices(&entries, "nope"), Vec::<usize>::new());
    }

    #[test]
    fn filter_is_capped() {
        let entries: Vec<FileEntry> = (0..MAX_VISIBLE_ROWS + 500)
            .map(|i| entry(&format!("file{i:05}.dat")))
            .collect();
        assert_eq!(visible_indices(&entries, "").len(), MAX_VISIBLE_ROWS);
        assert_eq!(visible_indices(&entries, "file0").len(), MAX_VISIBLE_ROWS);
    }

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024), "3.0 MiB");
        assert_eq!(human_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }

    #[test]
    fn jobs_label_and_clone() {
        let job = Job::Open {
            input: PathBuf::from("/a.xp3"),
        };
        assert_eq!(job.label(), "Abriendo archivo");
        let clone = job.clone();
        assert!(matches!(clone, Job::Open { .. }));
        let save = Job::SaveEntry {
            input: PathBuf::from("/a.xp3"),
            index: 2,
            output: PathBuf::from("/tmp/out.png"),
            engine: "kirikiri",
        };
        assert_eq!(save.label(), "Guardando entrada");
        assert!(matches!(save.clone(), Job::SaveEntry { index: 2, .. }));
    }

    fn row(index: usize, name: &str, size: u64) -> RowDisplay {
        RowDisplay {
            index,
            name: name.to_owned(),
            size,
            size_text: human_bytes(size),
        }
    }

    fn names(rows: &[RowDisplay]) -> Vec<&str> {
        rows.iter().map(|r| r.name.as_str()).collect()
    }

    #[test]
    fn sort_cycle_labels_and_order() {
        assert_eq!(Sort::Natural.label(), "Orden: archivo");
        assert_eq!(Sort::Natural.next(), Sort::NameAsc);
        assert_eq!(Sort::NameAsc.next(), Sort::NameDesc);
        assert_eq!(Sort::NameDesc.next(), Sort::SizeDesc);
        assert_eq!(Sort::SizeDesc.next(), Sort::Natural);
    }

    #[test]
    fn sort_by_name_is_case_insensitive_and_stable() {
        let mut rows = vec![row(0, "b.png", 10), row(1, "A.PNG", 20), row(2, "a.txt", 5)];
        sort_rows(&mut rows, Sort::NameAsc);
        // "a.png" < "a.txt" < "b.png", case-insensitively
        assert_eq!(names(&rows), ["A.PNG", "a.txt", "b.png"]);
        sort_rows(&mut rows, Sort::NameDesc);
        assert_eq!(names(&rows), ["b.png", "a.txt", "A.PNG"]);
    }

    #[test]
    fn case_tied_names_fall_back_to_index() {
        // "A.PNG" and "a.png" tie case-insensitively → archive order wins.
        let mut rows = vec![row(0, "a.png", 1), row(1, "A.PNG", 2)];
        sort_rows(&mut rows, Sort::NameAsc);
        assert_eq!(names(&rows), ["a.png", "A.PNG"]);
        let mut rows = vec![row(0, "A.PNG", 1), row(1, "a.png", 2)];
        sort_rows(&mut rows, Sort::NameAsc);
        assert_eq!(names(&rows), ["A.PNG", "a.png"]);
    }

    #[test]
    fn sort_by_size_desc_keeps_index_tiebreak() {
        let mut rows = vec![row(0, "x", 100), row(1, "y", 900), row(2, "z", 100)];
        sort_rows(&mut rows, Sort::SizeDesc);
        assert_eq!(names(&rows), ["y", "x", "z"]);
        sort_rows(&mut rows, Sort::Natural);
        assert_eq!(names(&rows), ["x", "y", "z"]);
    }
}
