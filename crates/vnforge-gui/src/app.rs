//! The eframe application: header, entry table, preview pane, status
//! bar and the key dialog. UI stays a thin layer over the worker
//! protocol in `state`/`worker`.

use std::path::PathBuf;
use std::sync::Arc;

use modern_egui::prelude::*;
use modern_egui::theme::{self, Palette};
use vnforge_core::{
    entries_to_json, translations_from_json, Capabilities, Detection, EngineOptions, KeyFormat,
    Registry, Support, TextEntry, VnforgeError,
};

use crate::keydialog::KeyDialog;
use crate::preview::{decode_entry_preview, hex_dump, Preview, MAX_INLINE_ENTRY};
use crate::state::{
    human_bytes, short_text, sort_rows, visible_indices, Job, Mode, Outcome, Retry, RowDisplay,
    RunningOp, Sort, TranslateState, WorkerMsg, MAX_VISIBLE_ROWS,
};
use crate::worker;

pub struct Gui {
    registry: Arc<Registry>,
    /// Keys accumulated through the dialog, applied to every job.
    options: EngineOptions,

    // Current archive
    path: Option<PathBuf>,
    detection: Option<Detection>,
    capabilities: Option<Capabilities>,
    handle: Option<vnforge_core::OpenArchive>,
    selected: Option<usize>,
    preview: Option<Preview>,
    preview_hex: Option<String>,
    preview_note: Option<String>,
    /// Uploaded GPU texture for the current image preview; rebuilt on
    /// every selection change, dropped (and freed) otherwise.
    preview_tex: Option<egui::TextureHandle>,

    // Table cache
    filter: String,
    sort: Sort,
    rows: Vec<RowDisplay>,
    rows_filter_applied: String,
    rows_for_len: usize,
    /// Set false when `sort` changes so the cache rebuilds even with an
    /// unchanged filter.
    rows_sorted: bool,

    // Operations
    running: Option<RunningOp>,
    last_job: Option<Job>,
    repack_output: Option<PathBuf>,
    key_dialog: Option<KeyDialog>,

    // Translation editor: exists only for the currently open archive.
    mode: Mode,
    texts: Option<TranslateState>,

    status: String,
    error: Option<String>,
    /// `vnforge-gui [archive]`: opened on the first `logic` call.
    boot_path: Option<PathBuf>,
    /// `vnforge-gui archive --translate`: extract text right after the
    /// open and land in the editor. Consumed once.
    boot_translate: bool,
}

impl Gui {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        boot_path: Option<PathBuf>,
        boot_translate: bool,
    ) -> Self {
        theme::apply(&cc.egui_ctx);
        cc.egui_ctx.set_theme(egui::ThemePreference::Dark);
        let cjk = crate::fonts::install_cjk_fonts(&cc.egui_ctx);
        let status = match cjk {
            Some(path) => format!("Listo — fuente CJK: {path}"),
            None => "Listo — sin fuente CJK del sistema; los previews japoneses\
                     pueden mostrar caracteres vacíos"
                .to_owned(),
        };
        Self {
            registry: Arc::new(vnforge_engines::default_registry()),
            options: EngineOptions::new(),
            path: None,
            detection: None,
            capabilities: None,
            handle: None,
            selected: None,
            preview: None,
            preview_hex: None,
            preview_note: None,
            preview_tex: None,
            filter: String::new(),
            sort: Sort::default(),
            rows: Vec::new(),
            rows_filter_applied: String::new(),
            rows_for_len: 0,
            rows_sorted: true,
            running: None,
            last_job: None,
            repack_output: None,
            key_dialog: None,
            mode: Mode::default(),
            texts: None,
            status,
            error: None,
            boot_path,
            boot_translate,
        }
    }

    // ------------------------------------------------------------------
    // Worker plumbing
    // ------------------------------------------------------------------

    fn spawn_job(&mut self, ctx: &egui::Context, job: Job) {
        if self.running.is_some() {
            self.status = "Ocupado: espera a que termine la operación actual.".into();
            return;
        }
        self.last_job = Some(job.clone());
        let running = worker::spawn(&self.registry, job, self.options.clone(), ctx.clone());
        self.running = Some(running);
    }

    fn start_open(&mut self, ctx: &egui::Context, path: PathBuf) {
        self.path = Some(path.clone());
        self.handle = None;
        self.detection = None;
        self.capabilities = None;
        self.selected = None;
        self.preview = None;
        self.preview_hex = None;
        self.preview_note = None;
        self.preview_tex = None;
        self.error = None;
        self.filter.clear();
        // Text ids belong to the previous archive: repacking the new one
        // with those translations would be silent nonsense.
        self.texts = None;
        self.mode = Mode::Browse;
        self.spawn_job(ctx, Job::Open { input: path });
    }

    fn drain_worker(&mut self, ctx: &egui::Context) {
        let mut finished = None;
        if let Some(op) = &mut self.running {
            loop {
                match op.rx.try_recv() {
                    Ok(WorkerMsg::Progress(ev)) => op.last = Some(ev),
                    Ok(WorkerMsg::Finished(result)) => {
                        finished = Some(result);
                        break;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => break,
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                }
            }
        }
        if let Some(result) = finished {
            self.running = None;
            self.finish(ctx, result);
        }
    }

    fn finish(&mut self, ctx: &egui::Context, result: Result<Outcome, VnforgeError>) {
        match result {
            Ok(Outcome::Opened {
                detection,
                capabilities,
                handle,
            }) => {
                let count = handle.len();
                self.detection = Some(detection);
                self.capabilities = Some(capabilities);
                self.handle = Some(handle);
                self.error = None;
                self.status = format!("{count} entradas — selecciona una para previsualizarla");
                // Land the user (and the scriptable boot path) on the first
                // entry right away: for protected archives this surfaces the
                // key dialog immediately instead of a silent table.
                if count > 0 {
                    self.selected = Some(0);
                    self.load_preview(ctx, 0);
                }
                // `vnforge-gui archive --translate`: chain extract-text
                // once the open lands, so the app boots in the editor.
                if self.boot_translate {
                    self.boot_translate = false;
                    let input = self.path.clone();
                    let engine = self.detection.as_ref().map(|d| d.engine);
                    if let (Some(input), Some(engine)) = (input, engine) {
                        self.spawn_job(ctx, Job::ExtractText { input, engine });
                    }
                }
            }
            Ok(Outcome::Unpacked(report)) => {
                self.status = format!(
                    "{} archivos ({}) → {}",
                    report.files,
                    human_bytes(report.total_bytes),
                    report.output_dir.display()
                );
            }
            Ok(Outcome::TextExtracted(entries)) => {
                // Keep the CLI-compatible JSON artifact next to the
                // archive, then hand the entries to the editor.
                self.save_text_json(&entries);
                let n = entries.len();
                self.texts = Some(TranslateState::new(entries));
                self.mode = Mode::Translate;
                self.status = format!(
                    "{n} entradas de texto — edita las traducciones (el JSON quedó junto al archivo)"
                );
            }
            Ok(Outcome::Repacked) => {
                let out = self
                    .repack_output
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("salida"));
                self.status = format!("Reempaquetado → {}", out.display());
            }
            Ok(Outcome::Saved { name, path, bytes }) => {
                self.status = format!(
                    "Guardado {name} ({}) → {}",
                    human_bytes(bytes),
                    path.display()
                );
            }
            Err(VnforgeError::Cancelled) => {
                self.status = "Cancelado — el resultado puede haber quedado parcial.".into();
            }
            Err(err @ VnforgeError::MissingKey { .. }) => {
                let (engine, variable, hint) = match &err {
                    VnforgeError::MissingKey {
                        engine,
                        variable,
                        hint,
                        ..
                    } => (*engine, *variable, hint.clone()),
                    _ => unreachable!("matched above"),
                };
                let retry = self
                    .last_job
                    .clone()
                    .map(Retry::Job)
                    .unwrap_or(Retry::Preview { index: 0 });
                self.open_key_dialog(engine, variable, &hint, retry);
                self.status = format!("Falta la clave `{variable}`.");
            }
            Err(other) => {
                self.error = Some(other.to_string());
            }
        }
    }

    fn save_text_json(&mut self, entries: &[TextEntry]) {
        let out = self.sibling_path("_text.json");
        let json = entries_to_json(entries);
        match std::fs::write(&out, json).map_err(|e| VnforgeError::io(&out, e)) {
            Ok(()) => {
                self.status = format!("{} entradas de texto → {}", entries.len(), out.display())
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// `<stem><suffix>` next to the current input file.
    fn sibling_path(&self, suffix: &str) -> PathBuf {
        let Some(path) = &self.path else {
            return PathBuf::from(format!("out{suffix}"));
        };
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
        path.with_file_name(format!("{stem}{suffix}"))
    }

    fn sibling_dir(&self, suffix: &str) -> PathBuf {
        let Some(path) = &self.path else {
            return PathBuf::from(suffix.trim_start_matches('_'));
        };
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
        path.with_file_name(format!("{stem}{suffix}"))
    }

    fn repack_target(&self) -> PathBuf {
        let Some(path) = &self.path else {
            return PathBuf::from("out_repacked");
        };
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{e}"))
            .unwrap_or_default();
        path.with_file_name(format!("{stem}_repacked{ext}"))
    }

    // ------------------------------------------------------------------
    // Key dialog
    // ------------------------------------------------------------------

    fn open_key_dialog(
        &mut self,
        engine: &'static str,
        variable: &'static str,
        hint: &str,
        retry: Retry,
    ) {
        let known = self
            .capabilities
            .as_ref()
            .map(|c| c.required_keys.iter().any(|k| k.name == variable))
            .unwrap_or(false);
        self.key_dialog = Some(match (self.capabilities.as_ref(), known) {
            (Some(caps), true) => KeyDialog::new(engine, caps, retry),
            _ => KeyDialog::with_fallback(engine, variable, hint, retry),
        });
    }

    fn show_key_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = &mut self.key_dialog else {
            return;
        };
        let mut close = false;
        let mut submitted = false;
        egui::Window::new("Claves requeridas")
            .resizable(false)
            .collapsible(false)
            .show(ctx, |ui| {
                ui.muted_label(format!(
                    "El motor «{}» necesita material de clave para este archivo.",
                    dialog.engine
                ));
                ui.space_group();
                for prompt in &mut dialog.prompts {
                    ui.card(|ui| {
                        ui.strong_label(prompt.name.clone());
                        ui.muted_label(prompt.description.clone());
                        ui.space_inline();
                        match &prompt.format {
                            KeyFormat::Choice(options) => {
                                let current = options.get(prompt.choice).copied().unwrap_or("");
                                egui::ComboBox::from_id_salt(prompt.name.as_str())
                                    .selected_text(current)
                                    .show_ui(ui, |ui| {
                                        for (i, option) in options.iter().enumerate() {
                                            ui.selectable_value(&mut prompt.choice, i, *option);
                                        }
                                    });
                            }
                            KeyFormat::FilePath => {
                                ui.horizontal(|ui| {
                                    ui.text_input_hint_with_width(
                                        &mut prompt.value,
                                        "ruta al archivo…",
                                        InputWidth::Fill,
                                    );
                                    if ui.ghost_button("Examinar…").clicked() {
                                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                                            prompt.value = p.display().to_string();
                                        }
                                    }
                                });
                            }
                            format => {
                                let hint = match format {
                                    KeyFormat::HexBytes => "bytes en hexadecimal…",
                                    _ => "valor de la clave…",
                                };
                                ui.text_input_hint_with_width(
                                    &mut prompt.value,
                                    hint,
                                    InputWidth::Fill,
                                );
                            }
                        }
                    });
                    ui.space_inline();
                }
                ui.horizontal(|ui| {
                    if ui.ghost_button("Cancelar").clicked() {
                        close = true;
                    }
                    let ready = dialog.is_ready();
                    let submit = ui.add_enabled(
                        ready,
                        modern_egui::theme::StyledButton::primary("Guardar y reintentar"),
                    );
                    if submit.clicked() {
                        submitted = true;
                    }
                });
            });
        if submitted {
            if let Some(dialog) = self.key_dialog.take() {
                self.options = dialog.apply(self.options.clone());
                self.status = "Claves guardadas.".into();
                match dialog.retry {
                    Retry::Job(job) => self.spawn_job(ctx, job),
                    Retry::Preview { index } => self.load_preview(ctx, index),
                }
            }
        } else if close {
            self.key_dialog = None;
        }
    }

    // ------------------------------------------------------------------
    // Preview
    // ------------------------------------------------------------------

    /// "Guardar entrada…": pick a destination and decode just this entry
    /// on a worker thread.
    fn ask_save_entry(&mut self, ctx: &egui::Context, index: usize) {
        let Some(handle) = &self.handle else { return };
        let Ok(entry) = handle.entry(index) else {
            return;
        };
        let default_name = entry
            .name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("entrada")
            .to_owned();
        let engine = self
            .detection
            .as_ref()
            .map(|d| d.engine)
            .expect("browse handle implies detection");
        let Some(input) = self.path.clone() else {
            return;
        };
        let Some(output) = rfd::FileDialog::new()
            .set_file_name(&default_name)
            .save_file()
        else {
            return;
        };
        self.spawn_job(
            ctx,
            Job::SaveEntry {
                input,
                index,
                output,
                engine,
            },
        );
    }

    fn load_preview(&mut self, ctx: &egui::Context, index: usize) {
        self.preview = None;
        self.preview_hex = None;
        self.preview_note = None;
        self.preview_tex = None;
        let Some(handle) = &self.handle else { return };
        let Ok(entry) = handle.entry(index) else {
            return;
        };
        if entry.uncompressed_size > MAX_INLINE_ENTRY {
            self.preview_note = Some(format!(
                "Entrada demasiado grande para la vista previa ({}) — «Guardar entrada…» sí funciona.",
                human_bytes(entry.uncompressed_size)
            ));
            return;
        }
        match handle.read_entry(index) {
            Ok(bytes) => {
                // Extension-aware decode (pure, in `preview`): images use
                // the full bytes, text keeps the 64 KiB preview cap. Runs
                // on the UI thread like every preview — capped by
                // MAX_INLINE_ENTRY and `decode_image`'s decoder limits.
                let (decoded, note) = decode_entry_preview(&entry.name, &bytes);
                self.preview_note = note;
                match &decoded {
                    Preview::Image { image } => {
                        let name = entry.name.rsplit(['/', '\\']).next().unwrap_or("imagen");
                        self.preview_tex = Some(ctx.load_texture(
                            name,
                            image.clone(),
                            egui::TextureOptions::LINEAR,
                        ));
                    }
                    Preview::Binary => {
                        let head = &bytes[..bytes.len().min(crate::preview::MAX_HEX_BYTES)];
                        self.preview_hex = Some(hex_dump(head));
                    }
                    Preview::Text { .. } => {}
                }
                self.preview = Some(decoded);
            }
            Err(VnforgeError::MissingKey {
                engine,
                variable,
                hint,
                ..
            }) => {
                self.preview_note = Some(format!("Entrada cifrada: falta `{variable}` — {hint}"));
                self.open_key_dialog(engine, variable, &hint, Retry::Preview { index });
            }
            Err(other) => {
                self.preview_note = Some(other.to_string());
            }
        }
    }

    // ------------------------------------------------------------------
    // Panels
    // ------------------------------------------------------------------

    fn pick_dropped_file(&mut self, ctx: &egui::Context) {
        let dropped: Option<PathBuf> =
            ctx.input(|i| i.raw.dropped_files.first().map(|f| f.path().to_path_buf()));
        if let Some(path) = dropped {
            if self.running.is_none() && self.path.as_ref() != Some(&path) {
                self.start_open(ctx, path);
            }
        }
    }

    fn rebuild_rows(&mut self) {
        let Some(handle) = &self.handle else {
            self.rows.clear();
            self.rows_for_len = 0;
            self.rows_filter_applied.clear();
            return;
        };
        if self.rows_filter_applied == self.filter
            && self.rows_for_len == handle.len()
            && !self.rows_sorted
        {
            return;
        }
        let mut rows = visible_indices(handle.entries(), &self.filter)
            .into_iter()
            .map(|index| {
                // Disjoint-field borrow: `handle` is immutably borrowed,
                // `self.rows` mutably — both are direct field accesses.
                let handle = self.handle.as_ref().expect("checked above");
                let e = &handle.entries()[index];
                RowDisplay {
                    index,
                    name: e.name.clone(),
                    size: e.uncompressed_size,
                    size_text: human_bytes(e.uncompressed_size),
                }
            })
            .collect::<Vec<_>>();
        sort_rows(&mut rows, self.sort);
        self.rows = rows;
        self.rows_filter_applied = self.filter.clone();
        self.rows_for_len = handle.len();
        self.rows_sorted = true;
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if let Some(op) = &self.running {
                ui.label(op.job_label);
                let (current, total, entry) = op
                    .last
                    .as_ref()
                    .map(|e| (e.current, e.total, e.entry.clone()))
                    .unwrap_or((0, 0, None));
                let fraction = if total > 0 {
                    current as f32 / total as f32
                } else {
                    0.0
                };
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .desired_width(240.0)
                        .text(format!("{current}/{total}")),
                );
                if let Some(name) = entry {
                    ui.metadata_label(name);
                }
                if ui.danger_button("Cancelar").clicked() {
                    op.token.cancel();
                }
            } else if let Some(err) = &self.error {
                let p = Palette::of(ui.ctx());
                ui.colored_label(p.danger, err.clone());
            } else {
                ui.metadata_label(self.status.clone());
            }
        });
    }

    fn support_chip(ui: &mut egui::Ui, label: &str, support: Support) {
        let p = Palette::of(ui.ctx());
        let (mark, color) = match support {
            Support::Full => ("✓", p.success),
            Support::Partial(_) => ("◐", p.warning),
            Support::Unsupported => ("✕", p.danger),
        };
        let response = ui.colored_label(color, format!("{label} {mark}"));
        if let Support::Partial(note) = support {
            response.on_hover_text(note);
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let name = self
                .path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("archivo")
                .to_owned();
            ui.strong_label(name);
            if let Some(detection) = &self.detection {
                let p = Palette::of(ui.ctx());
                ui.colored_label(
                    p.accent,
                    format!(
                        "{} (confianza {:.2})",
                        detection.engine, detection.confidence
                    ),
                );
            }
            if let Some(handle) = &self.handle {
                ui.metadata_label(format!("{} entradas", handle.len()));
            }
        });
        if let Some(caps) = &self.capabilities {
            ui.space_inline();
            ui.horizontal(|ui| {
                Self::support_chip(ui, "unpack", caps.unpack);
                ui.space_inline();
                Self::support_chip(ui, "repack", caps.repack);
                ui.space_inline();
                Self::support_chip(ui, "texto", caps.extract_text);
                if !caps.required_keys.is_empty() {
                    ui.space_inline();
                    let names = caps
                        .required_keys
                        .iter()
                        .map(|k| k.name)
                        .collect::<Vec<_>>()
                        .join(", ");
                    ui.metadata_label(format!("claves: {names}"));
                }
            });
        }
        ui.space_inline();
        ui.horizontal(|ui| {
            let busy = self.running.is_some();
            if ui.secondary_button("Abrir otro…").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_file() {
                    self.start_open(ui.ctx(), p);
                }
            }
            let engine = self.detection.as_ref().map(|d| d.engine);
            if let Some(engine) = engine {
                let input = self.path.clone().expect("detection implies path");
                if ui
                    .add_enabled(
                        !busy,
                        modern_egui::theme::StyledButton::primary("Desempaquetar"),
                    )
                    .clicked()
                {
                    let output = self.sibling_dir("_unpacked");
                    self.spawn_job(
                        ui.ctx(),
                        Job::Unpack {
                            input: input.clone(),
                            output,
                            engine,
                        },
                    );
                }
                if ui
                    .add_enabled(
                        !busy,
                        modern_egui::theme::StyledButton::secondary("Extraer texto"),
                    )
                    .clicked()
                {
                    self.spawn_job(
                        ui.ctx(),
                        Job::ExtractText {
                            input: input.clone(),
                            engine,
                        },
                    );
                }
                if ui
                    .add_enabled(
                        !busy,
                        modern_egui::theme::StyledButton::ghost("Reempaquetar…"),
                    )
                    .clicked()
                {
                    self.begin_repack(ui.ctx(), input, engine);
                }
            }
        });
        // Mode tabs: the translation editor exists only while `texts`
        // holds an extraction of the *currently open* archive.
        if self.texts.is_some() {
            ui.space_inline();
            ui.horizontal(|ui| {
                let count = self.texts.as_ref().map_or(0, TranslateState::len);
                if self.mode == Mode::Browse {
                    let _ = ui.add(modern_egui::theme::StyledButton::primary("Explorar"));
                    if ui.ghost_button(format!("Traducciones ({count})")).clicked() {
                        self.mode = Mode::Translate;
                    }
                } else {
                    if ui.ghost_button("Explorar").clicked() {
                        self.mode = Mode::Browse;
                    }
                    let _ = ui.add(modern_egui::theme::StyledButton::primary(format!(
                        "Traducciones ({count})"
                    )));
                }
            });
        }
    }

    fn begin_repack(&mut self, ctx: &egui::Context, input: PathBuf, engine: &'static str) {
        let Some(json_path) = rfd::FileDialog::new()
            .add_filter("Traducciones JSON", &["json"])
            .pick_file()
        else {
            return;
        };
        let parsed = std::fs::read_to_string(&json_path)
            .map_err(|e| VnforgeError::io(&json_path, e))
            .and_then(|s| translations_from_json(&s));
        match parsed {
            Ok(map) => {
                let output = self.repack_target();
                self.repack_output = Some(output.clone());
                self.spawn_job(
                    ctx,
                    Job::Repack {
                        input,
                        translations: Arc::new(map),
                        output,
                        engine,
                    },
                );
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.space_page();
            ui.app_title("vnforge");
            ui.muted_label("Explorador de archivos de novelas visuales");
            ui.space_section();
            let _ = ui.interactive_card(|ui| {
                ui.set_min_width(420.0);
                ui.vertical_centered(|ui| {
                    ui.space_inline();
                    ui.strong_label("Arrastra un archivo aquí".to_owned());
                    ui.muted_label("…o simplemente pulsa el botón".to_owned());
                    if ui.secondary_button("Elegir archivo…").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.start_open(ui.ctx(), p);
                        }
                    }
                    ui.space_inline();
                });
            });
            ui.space_section();
            let engines = self.registry.engine_ids().len();
            ui.metadata_label(format!(
                "{engines} motores registrados — kirikiri, renpy, yu-ris, siglus, reallive, …"
            ));
        });
    }

    fn browser(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.text_input_hint_with_width(
                &mut self.filter,
                "Filtrar por nombre…",
                InputWidth::Fill,
            );
            if ui.ghost_button(self.sort.label()).clicked() {
                self.sort = self.sort.next();
                self.rows_sorted = false;
            }
            if let Some(handle) = &self.handle {
                if handle.len() > MAX_VISIBLE_ROWS {
                    ui.metadata_label(format!(
                        "mostrando {} de {} — usa el filtro",
                        self.rows.len(),
                        handle.len()
                    ));
                }
            }
        });
        ui.space_inline();
        let selected = self.selected;
        let mut clicked = None;
        let mut save_from_row = None;
        let rows = &self.rows;
        if rows.is_empty() {
            ui.muted_label("Sin entradas que coincidan con el filtro.".to_owned());
            return;
        }
        egui_extras::TableBuilder::new(ui)
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(egui_extras::Column::exact(96.0))
            .column(egui_extras::Column::remainder())
            .header(26.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Tamaño");
                });
                header.col(|ui| {
                    ui.strong("Entrada");
                });
            })
            .body(|mut body| {
                for row in rows {
                    body.row(24.0, |mut r| {
                        r.col(|ui| {
                            ui.metadata_label(row.size_text.clone());
                        });
                        r.col(|ui| {
                            let resp = ui.selectable_label(selected == Some(row.index), &row.name);
                            if resp.clicked() {
                                clicked = Some(row.index);
                            }
                            resp.context_menu(|ui| {
                                if ui.button("Guardar entrada…").clicked() {
                                    save_from_row = Some(row.index);
                                    ui.close();
                                }
                            });
                        });
                    });
                }
            });
        if let Some(index) = clicked {
            self.selected = Some(index);
            self.load_preview(ui.ctx(), index);
        }
        if let Some(index) = save_from_row {
            self.ask_save_entry(ui.ctx(), index);
        }
    }

    fn preview_panel(&mut self, ui: &mut egui::Ui) {
        ui.section_title("Vista previa");
        ui.space_inline();
        let Some(index) = self.selected else {
            ui.muted_label("Selecciona una entrada de la tabla.".to_owned());
            return;
        };
        let meta = self
            .handle
            .as_ref()
            .and_then(|h| h.entry(index).ok())
            .map(|e| (e.name.clone(), e.uncompressed_size, e.stored_size));
        let Some((name, uncompressed, stored)) = meta else {
            ui.muted_label("Entrada no disponible.".to_owned());
            return;
        };
        ui.card(|ui| {
            ui.strong_label(name);
            ui.metadata_label(format!(
                "{} descomprimido · {} almacenado",
                human_bytes(uncompressed),
                human_bytes(stored)
            ));
        });
        ui.space_inline();
        let busy = self.running.is_some();
        let ctx = ui.ctx().clone();
        if ui
            .add_enabled(
                !busy,
                modern_egui::theme::StyledButton::secondary("Guardar entrada…"),
            )
            .clicked()
        {
            self.ask_save_entry(&ctx, index);
        }
        ui.space_inline();
        if let Some(note) = &self.preview_note {
            ui.muted_label(note.clone());
            ui.space_inline();
        }
        match &self.preview {
            Some(Preview::Text { label, text }) => {
                ui.metadata_label(format!("Codificación: {label}"));
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(egui::RichText::new(text).monospace()));
                    });
            }
            Some(Preview::Image { image }) => {
                ui.metadata_label(format!("{} × {} px", image.width(), image.height()));
                let max_side = ui.ctx().input(|i| i.max_texture_side);
                if image.width() > max_side || image.height() > max_side {
                    ui.muted_label(format!(
                        "Imagen más grande que la textura máxima del GPU ({max_side} px) — \
                         «Guardar entrada…» para verla con un visor externo."
                    ));
                } else if let Some(tex) = &self.preview_tex {
                    let max = ui.available_size();
                    ui.add(egui::Image::from_texture(tex).max_size(max));
                }
            }
            Some(Preview::Binary) => {
                ui.metadata_label("Binario".to_owned());
                if let Some(hex) = &self.preview_hex {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(
                                egui::RichText::new(hex).monospace().size(12.0),
                            ));
                        });
                }
            }
            None => {
                if self.preview_note.is_none() {
                    ui.muted_label("(sin contenido decodificable)".to_owned());
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Translation editor
    // ------------------------------------------------------------------

    /// Toolbar + entry table of the translation view (central panel).
    fn translate_view(&mut self, ui: &mut egui::Ui) {
        let Some(texts) = &mut self.texts else {
            ui.muted_label("Extrae el texto para empezar a traducir.".to_owned());
            return;
        };
        let busy = self.running.is_some();
        // Button intents are flags: the actions need &mut self, and the
        // toolbar closure already holds the `texts` borrow.
        let mut do_import = false;
        let mut do_export = false;
        let mut do_repack = false;
        ui.horizontal(|ui| {
            ui.text_input_hint_with_width(
                &mut texts.filter,
                "Filtrar por id o texto…",
                InputWidth::Fill,
            );
            let (done, total) = (texts.translated_count(), texts.len());
            let p = Palette::of(ui.ctx());
            ui.colored_label(
                if done == total { p.success } else { p.warning },
                format!("{done}/{total} traducidas"),
            );
            if ui.ghost_button("Importar JSON…").clicked() {
                do_import = true;
            }
            let can_save = total > 0 && !busy;
            if ui
                .add_enabled(
                    can_save,
                    modern_egui::theme::StyledButton::secondary("Guardar JSON"),
                )
                .clicked()
            {
                do_export = true;
            }
            let can_repack = total > 0 && !busy;
            if ui
                .add_enabled(
                    can_repack,
                    modern_egui::theme::StyledButton::primary("Reempaquetar"),
                )
                .clicked()
            {
                do_repack = true;
            }
        });
        if do_import {
            self.import_translations();
        }
        if do_export {
            self.export_translations();
        }
        if do_repack {
            self.repack_from_editor(ui.ctx());
        }
        ui.space_inline();

        // Immutable borrow for the table; the editor below mutates only
        // after this borrow ends.
        let mut clicked = None;
        {
            let Some(texts) = &self.texts else { return };
            let selected = texts.selected;
            let vis = texts.visible_indices();
            if vis.is_empty() {
                ui.muted_label("Sin entradas que coincidan con el filtro.".to_owned());
                return;
            }
            let p = Palette::of(ui.ctx());
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::exact(26.0))
                .column(egui_extras::Column::exact(56.0))
                .column(egui_extras::Column::remainder())
                .column(egui_extras::Column::remainder())
                .header(26.0, |mut header| {
                    header.col(|ui| {
                        ui.strong("");
                    });
                    header.col(|ui| {
                        ui.strong("Id");
                    });
                    header.col(|ui| {
                        ui.strong("Original");
                    });
                    header.col(|ui| {
                        ui.strong("Traducción");
                    });
                })
                .body(|mut body| {
                    for i in vis {
                        body.row(24.0, |mut r| {
                            let entry = &texts.entries[i];
                            let tr = &texts.translations[i];
                            let translated = !tr.trim().is_empty();
                            r.col(|ui| {
                                let (mark, color) = if translated {
                                    ("●", p.success)
                                } else {
                                    ("○", p.text)
                                };
                                ui.colored_label(color, mark);
                            });
                            r.col(|ui| {
                                let label = short_text(&entry.id, 12);
                                let resp = ui.selectable_label(selected == Some(i), label);
                                if resp.clicked() {
                                    clicked = Some(i);
                                }
                            });
                            r.col(|ui| {
                                let label = short_text(&entry.source, 64);
                                let resp = ui.selectable_label(selected == Some(i), label);
                                if resp.clicked() {
                                    clicked = Some(i);
                                }
                            });
                            r.col(|ui| {
                                let label = short_text(tr, 64);
                                let resp = ui.selectable_label(selected == Some(i), label);
                                if resp.clicked() {
                                    clicked = Some(i);
                                }
                            });
                        });
                    }
                });
        }
        if let Some(i) = clicked {
            if let Some(texts) = &mut self.texts {
                texts.selected = Some(i);
            }
        }
    }

    /// Bottom editor for the selected entry: original above (read-only),
    /// multiline translation below. Shown as its own resizable panel.
    fn translate_editor(&mut self, ui: &mut egui::Ui) {
        let Some(texts) = &mut self.texts else {
            return;
        };
        let Some(i) = texts.selected else {
            ui.muted_label("Selecciona una entrada de la tabla.".to_owned());
            return;
        };
        if i >= texts.len() {
            return;
        }
        ui.card(|ui| {
            ui.strong_label(short_text(&texts.entries[i].id, 80));
            if let Some(ctx) = &texts.entries[i].context {
                ui.metadata_label(short_text(ctx, 120));
            }
            ui.muted_label(texts.entries[i].source.clone());
        });
        ui.space_inline();
        // Disjoint fields through the same &mut: `entries` stays
        // immutable, `translations` is what the TextEdit mutates.
        egui::TextEdit::multiline(&mut texts.translations[i])
            .hint_text("escribe la traducción…")
            .desired_width(f32::INFINITY)
            .desired_rows(4)
            .show(ui);
    }

    /// Import a translations JSON over the current entries (by id).
    fn import_translations(&mut self) {
        let Some(json_path) = rfd::FileDialog::new()
            .add_filter("Traducciones JSON", &["json"])
            .pick_file()
        else {
            return;
        };
        let parsed = std::fs::read_to_string(&json_path)
            .map_err(|e| VnforgeError::io(&json_path, e))
            .and_then(|s| translations_from_json(&s));
        match parsed {
            Ok(map) => {
                if let Some(texts) = &mut self.texts {
                    let matched = texts.apply_map(&map);
                    self.status = format!(
                        "Importadas {matched} traducciones de {}",
                        json_path.display()
                    );
                }
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Write the editor document next to the archive (same `_text.json`
    /// artifact the extract step produces).
    fn export_translations(&mut self) {
        let Some(texts) = &self.texts else {
            return;
        };
        let out = self.sibling_path("_text.json");
        let json = texts.export_json();
        match std::fs::write(&out, json).map_err(|e| VnforgeError::io(&out, e)) {
            Ok(()) => {
                self.status = format!(
                    "{} entradas ({} traducidas) → {}",
                    texts.len(),
                    texts.translated_count(),
                    out.display()
                )
            }
            Err(e) => self.error = Some(e.to_string()),
        }
    }

    /// Repack straight from the edits — no file round-trip.
    fn repack_from_editor(&mut self, ctx: &egui::Context) {
        let (Some(input), Some(detection)) = (self.path.clone(), self.detection.as_ref()) else {
            return;
        };
        let Some(texts) = &self.texts else {
            return;
        };
        let output = self.repack_target();
        self.repack_output = Some(output.clone());
        self.spawn_job(
            ctx,
            Job::Repack {
                input,
                translations: Arc::new(texts.build_map()),
                output,
                engine: detection.engine,
            },
        );
    }
}

impl eframe::App for Gui {
    /// eframe 0.38's no-UI hook: runs before every `ui` call and again on
    /// `request_repaint` — the right place to drain the worker channel
    /// (our sink calls `request_repaint`, so progress updates land here).
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(path) = self.boot_path.take() {
            if self.running.is_none() && self.handle.is_none() {
                self.start_open(ctx, path);
            }
        }
        self.pick_dropped_file(ctx);
        self.drain_worker(ctx);
        self.rebuild_rows();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        egui::Panel::bottom("status-bar").show(ui, |ui| self.status_bar(ui));
        // Above the status bar, only while the editor has content.
        if self.mode == Mode::Translate && self.texts.is_some() {
            egui::Panel::bottom("translate-editor")
                .default_size(190.0)
                .min_size(120.0)
                .resizable(true)
                .show(ui, |ui| self.translate_editor(ui));
        }
        if self.handle.is_some() {
            egui::Panel::top("header").show(ui, |ui| self.header(ui));
            if self.mode == Mode::Browse {
                egui::Panel::right("preview")
                    .default_size(460.0)
                    .min_size(320.0)
                    .resizable(true)
                    .show(ui, |ui| self.preview_panel(ui));
            }
        }
        egui::CentralPanel::default().show(ui, |ui| match (self.mode, self.handle.is_some()) {
            (Mode::Browse, true) => self.browser(ui),
            (Mode::Browse, false) => self.welcome(ui),
            (Mode::Translate, _) => self.translate_view(ui),
        });
        self.show_key_dialog(&ctx);
    }
}
