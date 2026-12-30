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

/// Which central view is active. Translate exists only while `texts`
/// holds an extraction of the *currently open* archive (opening another
/// archive drops them — ids belong to that archive).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Browse,
    Gallery,
    Translate,
}

/// Active tab inside the right-hand inspector/preview panel.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum PreviewTab {
    #[default]
    Preview,
    Metadata,
    Hex,
}

/// Coarse file category for quick filtering in Browser / Gallery views.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum EntryKind {
    #[default]
    All,
    Image,
    Script,
    Audio,
    Other,
}

impl EntryKind {
    pub const ALL: [EntryKind; 5] = [
        EntryKind::All,
        EntryKind::Image,
        EntryKind::Script,
        EntryKind::Audio,
        EntryKind::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            EntryKind::All => "Todas",
            EntryKind::Image => "Imágenes",
            EntryKind::Script => "Scripts",
            EntryKind::Audio => "Audio",
            EntryKind::Other => "Otros",
        }
    }
}

/// Classify an archive entry by its file extension.
pub fn entry_kind(name: &str) -> EntryKind {
    let ext = name
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "png" | "jpg" | "jpeg" | "webp" | "bmp" | "dds" | "gif" | "ico" | "qoi" | "tga"
        | "tif" | "tiff" => EntryKind::Image,
        "ks" | "tjs" | "txt" | "ybn" | "ysb" | "rpy" | "rpym" | "lsb" | "lsc" | "scn"
        | "scr" | "json" | "xml" | "ini" | "csv" | "seen" | "ss" | "arc" => EntryKind::Script,
        "ogg" | "wav" | "mp3" | "flac" | "opus" | "wma" | "m4a" | "aac" | "pcm" => {
            EntryKind::Audio
        }
        _ => EntryKind::Other,
    }
}

/// Return the top-level directory prefix of an entry name (or `""` for root).
pub fn top_dir(name: &str) -> &str {
    match name.find(['/', '\\']) {
        Some(pos) => &name[..pos],
        None => "",
    }
}

/// Status filter tabs in the translation editor.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TranslateFilter {
    #[default]
    All,
    Pending,
    Translated,
}

/// Pure editing state for the translation view: the extracted entries
/// plus one editable translation string per entry (parallel `Vec` — core
/// types stay immutable).
pub struct TranslateState {
    pub entries: Vec<TextEntry>,
    pub translations: Vec<String>,
    pub selected: Option<usize>,
    pub filter: String,
}

impl TranslateState {
    pub fn new(entries: Vec<TextEntry>) -> Self {
        let n = entries.len();
        Self {
            entries,
            translations: vec![String::new(); n],
            selected: if n > 0 { Some(0) } else { None },
            filter: String::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries with a non-blank translation.
    pub fn translated_count(&self) -> usize {
        self.translations
            .iter()
            .filter(|t| !t.trim().is_empty())
            .count()
    }

    /// The repack input: only entries with a real translation — exactly
    /// the map `vnforge_core::translations_from_json` builds from the
    /// exported file (which skips blank fields). Passing a blank value
    /// through would make repack erase the original line, and an
    /// all-blank editor would be a no-op map, keeping the round-trip
    /// lossless.
    pub fn build_map(&self) -> TranslationMap {
        self.entries
            .iter()
            .zip(&self.translations)
            .filter(|(_, t)| !t.trim().is_empty())
            .map(|(e, t)| (e.id.clone(), t.clone()))
            .collect()
    }

    /// Merge an imported map by id; returns how many entries matched.
    pub fn apply_map(&mut self, map: &TranslationMap) -> usize {
        let mut matched = 0;
        for (i, e) in self.entries.iter().enumerate() {
            if let Some(t) = map.get(&e.id) {
                self.translations[i] = t.clone();
                matched += 1;
            }
        }
        matched
    }

    /// Export document: the extract schema with the translation field
    /// added, so it round-trips through `translations_from_json` and
    /// stays human-readable (source kept as reference).
    pub fn export_json(&self) -> String {
        let doc: Vec<serde_json::Value> = self
            .entries
            .iter()
            .zip(&self.translations)
            .map(|(e, t)| {
                serde_json::json!({
                    "id": e.id,
                    "source": e.source,
                    "context": e.context,
                    "translation": t,
                })
            })
            .collect();
        serde_json::to_string_pretty(&doc).expect("JSON of strings is always serializable")
    }

    /// Row indices matching the filter over id, source and translation
    /// (case-insensitive substring), capped at [`MAX_VISIBLE_ROWS`].
    pub fn visible_indices(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_lowercase();
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if out.len() >= MAX_VISIBLE_ROWS {
                break;
            }
            let tr = self.translations.get(i).map(String::as_str).unwrap_or("");
            if needle.is_empty()
                || e.id.to_lowercase().contains(&needle)
                || e.source.to_lowercase().contains(&needle)
                || tr.to_lowercase().contains(&needle)
            {
                out.push(i);
            }
        }
        out
    }

    /// Row indices matching both the text filter and status tab.
    pub fn visible_indices_filtered(&self, mode: TranslateFilter) -> Vec<usize> {
        let needle = self.filter.trim().to_lowercase();
        let mut out = Vec::new();
        for (i, e) in self.entries.iter().enumerate() {
            if out.len() >= MAX_VISIBLE_ROWS {
                break;
            }
            let tr = self.translations.get(i).map(String::as_str).unwrap_or("");
            let is_translated = !tr.trim().is_empty();
            let matches_mode = match mode {
                TranslateFilter::All => true,
                TranslateFilter::Pending => !is_translated,
                TranslateFilter::Translated => is_translated,
            };
            if !matches_mode {
                continue;
            }
            if needle.is_empty()
                || e.id.to_lowercase().contains(&needle)
                || e.source.to_lowercase().contains(&needle)
                || tr.to_lowercase().contains(&needle)
            {
                out.push(i);
            }
        }
        out
    }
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

/// Single-line, char-count-truncated cell text: newlines become spaces
/// (a `\n` inside a table cell blows up the row), over-long text gets
/// an ellipsis. The full text stays in the bottom editor.
pub fn short_text(s: &str, max_chars: usize) -> String {
    let flat: String = s.replace(['\n', '\r'], " ");
    if flat.chars().count() <= max_chars {
        flat
    } else {
        let mut out: String = flat.chars().take(max_chars).collect();
        out.push('…');
        out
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

    fn text_entry(id: &str, source: &str) -> TextEntry {
        TextEntry {
            id: id.to_owned(),
            source: source.to_owned(),
            context: None,
            encoding: vnforge_core::TextEncoding::ShiftJis,
        }
    }

    fn translate_state() -> TranslateState {
        TranslateState::new(vec![
            text_entry("first.ks:1", "こんにちは"),
            text_entry("first.ks:2", "さようなら"),
            text_entry("menu.txt:0", "スタート"),
        ])
    }

    #[test]
    fn translate_state_counts_and_selection() {
        let st = translate_state();
        assert_eq!(st.len(), 3);
        assert_eq!(st.selected, Some(0), "lands on the first entry");
        assert_eq!(st.translated_count(), 0);
        let mut st = st;
        st.translations[1] = "adiós".into();
        st.translations[2] = "  ".into();
        assert_eq!(st.translated_count(), 1, "blank != translated");
    }

    #[test]
    fn build_map_matches_the_file_round_trip() {
        // The GUI repack input must equal what the CLI/file flow builds
        // from the exported JSON — blanks mean "keep the original" on
        // both sides, so an untouched editor exports an empty map.
        let mut st = translate_state();
        st.translations[0] = "hola".into();
        st.translations[2] = "  ".into(); // blank: not a translation
        let json = st.export_json();
        let parsed = vnforge_core::translations_from_json(&json).expect("core can parse");
        assert_eq!(parsed, st.build_map());
        assert_eq!(parsed.get("first.ks:1"), Some(&"hola".to_owned()));
        assert!(parsed.get("first.ks:2").is_none());
        assert!(parsed.get("menu.txt:0").is_none());
    }

    #[test]
    fn export_keeps_source_for_humans() {
        let st = translate_state();
        let json = st.export_json();
        assert!(json.contains("\"source\": \"こんにちは\""), "{json}");
        assert!(json.contains("\"translation\": \"\""), "{json}");
    }

    #[test]
    fn apply_map_merges_by_id_and_skips_unknown() {
        let mut st = translate_state();
        let mut map = TranslationMap::new();
        map.insert("first.ks:2".into(), "adiós".into());
        map.insert("other-archive:9".into(), "intruso".into());
        let matched = st.apply_map(&map);
        assert_eq!(matched, 1);
        assert_eq!(st.translations[1], "adiós");
        assert!(st.translations[0].is_empty());
        assert_eq!(st.translated_count(), 1);
    }

    #[test]
    fn translate_filter_covers_id_source_and_translation() {
        let mut st = translate_state();
        assert_eq!(st.visible_indices(), vec![0, 1, 2]);
        st.filter = "KS:2".into(); // ids are lowercase; the needle isn't
        assert_eq!(st.visible_indices(), vec![1]);
        st.filter = "こんにちは".into();
        assert_eq!(st.visible_indices(), vec![0]);
        st.translations[2] = "empezar".into();
        st.filter = "EMPEZAR".into();
        assert_eq!(st.visible_indices(), vec![2]);
        st.filter = "no-hay-nada".into();
        assert!(st.visible_indices().is_empty());
    }

    #[test]
    fn short_text_flattens_and_truncates_by_chars() {
        assert_eq!(short_text("hola", 8), "hola");
        assert_eq!(short_text("l\ní\nnea", 8), "l í nea");
        // truncate on a char boundary — never mid-UTF-8
        let long = "あ".repeat(50);
        let short = short_text(&long, 10);
        assert_eq!(short.chars().count(), 11); // 10 chars + ellipsis
        assert!(short.ends_with('…'));
        assert_eq!(short.trim_end_matches('…').chars().count(), 10);
        // truncation happens after newline flattening, not before
        assert_eq!(short_text("ab\ncd", 4), "ab c…");
    }

    #[test]
    fn entry_kind_and_top_dir_classification() {
        assert_eq!(entry_kind("bg/classroom.PNG"), EntryKind::Image);
        assert_eq!(entry_kind("script/scene_01.ks"), EntryKind::Script);
        assert_eq!(entry_kind("bgm/theme.ogg"), EntryKind::Audio);
        assert_eq!(entry_kind("system/config.dat"), EntryKind::Other);
        assert_eq!(top_dir("bg/classroom.png"), "bg");
        assert_eq!(top_dir("fg\\aoi.png"), "fg");
        assert_eq!(top_dir("readme.txt"), "");
    }

    #[test]
    fn translate_state_status_filters() {
        let mut st = translate_state();
        st.translations[1] = "adiós".into();
        assert_eq!(st.visible_indices_filtered(TranslateFilter::All), vec![0, 1, 2]);
        assert_eq!(st.visible_indices_filtered(TranslateFilter::Pending), vec![0, 2]);
        assert_eq!(st.visible_indices_filtered(TranslateFilter::Translated), vec![1]);
    }
}
