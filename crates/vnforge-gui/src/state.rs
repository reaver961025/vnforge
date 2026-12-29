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
}

impl Job {
    pub fn label(&self) -> &'static str {
        match self {
            Job::Open { .. } => "Abriendo archivo",
            Job::Unpack { .. } => "Desempaquetando",
            Job::ExtractText { .. } => "Extrayendo texto",
            Job::Repack { .. } => "Reempaquetando",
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
    }
}
