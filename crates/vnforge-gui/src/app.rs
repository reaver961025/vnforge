//! The eframe application redesigned with Google Stitch tokens across
//! three themes (Oscuro / Claro / Sepia) and six studio views:
//! 01 Bienvenida · 02 Explorador y vista previa · 03 Galería de recursos ·
//! 04 Editor de traducciones · 05 Claves requeridas · 06 Paleta de comandos.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use egui::{CornerRadius, Margin, RichText, Stroke};
use vnforge_core::{
    entries_to_json, translations_from_json, Capabilities, Detection, EngineOptions, KeyFormat,
    Registry, Support, TextEntry, VnforgeError,
};

use crate::design::{
    self, badge, card_frame, central_frame, danger_button, ghost_button, mono_muted, panel_frame,
    primary_button, recessed_frame, secondary_button, tab_button, AppTheme, ThemeTokens, RADIUS,
};
use crate::keydialog::KeyDialog;
use crate::preview::{decode_entry_preview, hex_dump, Preview, MAX_INLINE_ENTRY};
use crate::state::{
    entry_kind, human_bytes, short_text, sort_rows, top_dir, EntryKind, Job, Mode, Outcome,
    PreviewTab, Retry, RowDisplay, RunningOp, Sort, TranslateFilter, TranslateState, WorkerMsg,
    MAX_VISIBLE_ROWS,
};
use crate::worker;

/// Hard cap for thumbnails rendered in a single Gallery frame so very large
/// archives remain smooth without blocking the UI thread.
const MAX_GALLERY_CARDS: usize = 240;

/// Cached folder count for the Explorer / Gallery sidebar.
struct DirCount {
    name: String,
    count: usize,
}

pub struct Gui {
    registry: Arc<Registry>,
    /// Keys accumulated through the dialog, applied to every job.
    options: EngineOptions,

    // Visual theme (Google Stitch: Obsidian Dark / Porcelain Light / Parchment Sepia)
    theme: AppTheme,

    // Current archive
    path: Option<PathBuf>,
    detection: Option<Detection>,
    capabilities: Option<Capabilities>,
    handle: Option<vnforge_core::OpenArchive>,
    selected: Option<usize>,
    preview: Option<Preview>,
    preview_hex: Option<String>,
    preview_note: Option<String>,
    preview_tab: PreviewTab,
    /// Uploaded GPU texture for the current image preview; rebuilt on
    /// every selection change, dropped (and freed) otherwise.
    preview_tex: Option<egui::TextureHandle>,

    // Table & folder filter cache
    filter: String,
    kind_filter: EntryKind,
    dir_filter: Option<String>,
    dir_counts: Vec<DirCount>,
    sort: Sort,
    rows: Vec<RowDisplay>,
    rows_filter_applied: String,
    rows_kind_applied: EntryKind,
    rows_dir_applied: Option<String>,
    rows_for_len: usize,
    rows_sorted: bool,

    // Operations
    running: Option<RunningOp>,
    last_job: Option<Job>,
    repack_output: Option<PathBuf>,
    key_dialog: Option<KeyDialog>,

    // Command palette (Screen 06)
    palette_open: bool,
    palette_query: String,

    // Translation editor (Screen 04)
    mode: Mode,
    texts: Option<TranslateState>,
    translate_filter: TranslateFilter,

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
        let theme = AppTheme::Dark;
        design::apply_theme(&cc.egui_ctx, theme);
        let cjk = crate::fonts::install_cjk_fonts(&cc.egui_ctx);
        let status = match cjk {
            Some(path) => format!("Listo — fuente CJK: {path}"),
            None => "Listo — sin fuente CJK del sistema; los previews japoneses \
                     pueden mostrar caracteres vacíos"
                .to_owned(),
        };
        Self {
            registry: Arc::new(vnforge_engines::default_registry()),
            options: EngineOptions::new(),
            theme,
            path: None,
            detection: None,
            capabilities: None,
            handle: None,
            selected: None,
            preview: None,
            preview_hex: None,
            preview_note: None,
            preview_tab: PreviewTab::Preview,
            preview_tex: None,
            filter: String::new(),
            kind_filter: EntryKind::All,
            dir_filter: None,
            dir_counts: Vec::new(),
            sort: Sort::default(),
            rows: Vec::new(),
            rows_filter_applied: String::new(),
            rows_kind_applied: EntryKind::All,
            rows_dir_applied: None,
            rows_for_len: 0,
            rows_sorted: true,
            running: None,
            last_job: None,
            repack_output: None,
            key_dialog: None,
            palette_open: false,
            palette_query: String::new(),
            mode: Mode::default(),
            texts: None,
            translate_filter: TranslateFilter::All,
            status,
            error: None,
            boot_path,
            boot_translate,
        }
    }

    fn set_theme(&mut self, ctx: &egui::Context, next: AppTheme) {
        if self.theme != next {
            self.theme = next;
            design::apply_theme(ctx, next);
            self.status = format!("Tema aplicado: {}", next.label());
        }
    }

    fn cycle_theme(&mut self, ctx: &egui::Context) {
        self.set_theme(ctx, self.theme.next());
    }

    // ------------------------------------------------------------------
    // Keyboard shortcuts
    // ------------------------------------------------------------------

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        let (toggle_palette, open_file, save_tr, escape, next_tr) = ctx.input(|i| {
            let cmd = i.modifiers.command || i.modifiers.ctrl;
            (
                cmd && i.key_pressed(egui::Key::K),
                cmd && i.key_pressed(egui::Key::O),
                cmd && i.key_pressed(egui::Key::S),
                i.key_pressed(egui::Key::Escape),
                cmd && i.key_pressed(egui::Key::Enter),
            )
        });

        if toggle_palette {
            self.palette_open = !self.palette_open;
            if self.palette_open {
                self.palette_query.clear();
            }
        }
        if escape && self.palette_open {
            self.palette_open = false;
        }
        if open_file && self.running.is_none() {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                self.start_open(ctx, p);
            }
        }
        if save_tr && self.mode == Mode::Translate && self.texts.is_some() {
            self.export_translations();
        }
        if next_tr && self.mode == Mode::Translate {
            self.select_next_translation(1);
        }
    }

    fn select_next_translation(&mut self, delta: isize) {
        let Some(texts) = &mut self.texts else { return };
        let vis = texts.visible_indices_filtered(self.translate_filter);
        if vis.is_empty() {
            return;
        }
        let cur_pos = texts
            .selected
            .and_then(|s| vis.iter().position(|&idx| idx == s))
            .unwrap_or(0) as isize;
        let next_pos = (cur_pos + delta).rem_euclid(vis.len() as isize) as usize;
        texts.selected = Some(vis[next_pos]);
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
        self.preview_tab = PreviewTab::Preview;
        self.preview_tex = None;
        self.error = None;
        self.filter.clear();
        self.kind_filter = EntryKind::All;
        self.dir_filter = None;
        self.dir_counts.clear();
        self.texts = None;
        self.translate_filter = TranslateFilter::All;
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
                let mut counts: BTreeMap<String, usize> = BTreeMap::new();
                for e in handle.entries() {
                    let d = top_dir(&e.name);
                    if !d.is_empty() {
                        *counts.entry(d.to_owned()).or_insert(0) += 1;
                    }
                }
                self.dir_counts = counts
                    .into_iter()
                    .map(|(name, count)| DirCount { name, count })
                    .collect();

                self.detection = Some(detection);
                self.capabilities = Some(capabilities);
                self.handle = Some(handle);
                self.error = None;
                self.status = format!("{count} entradas — selecciona una para previsualizarla");
                if count > 0 {
                    self.selected = Some(0);
                    self.load_preview(ctx, 0);
                }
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
                self.save_text_json(&entries);
                let n = entries.len();
                self.texts = Some(TranslateState::new(entries));
                self.translate_filter = TranslateFilter::All;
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
    // Screen 05 — Claves requeridas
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
        let t = self.theme.tokens();
        let mut close = false;
        let mut submitted = false;
        egui::Window::new("Claves requeridas")
            .frame(card_frame(t))
            .resizable(false)
            .collapsible(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_min_width(480.0);
                ui.horizontal(|ui| {
                    badge(ui, t, &format!("Motor: {}", dialog.engine), t.accent, t.active_tint);
                    badge(ui, t, "Cifrado", t.text_muted, t.recessed);
                });
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "Este archivo requiere material de clave para el motor «{}».",
                        dialog.engine
                    ))
                    .color(t.text_muted),
                );
                ui.add_space(10.0);

                for prompt in &mut dialog.prompts {
                    recessed_frame(t).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(prompt.name.clone())
                                    .monospace()
                                    .strong()
                                    .color(t.text),
                            );
                            badge(ui, t, "Obligatorio", t.accent, t.active_tint);
                        });
                        ui.label(
                            RichText::new(prompt.description.clone())
                                .size(12.0)
                                .color(t.text_muted),
                        );
                        ui.add_space(6.0);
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
                                    ui.add(
                                        egui::TextEdit::singleline(&mut prompt.value)
                                            .hint_text("ruta al archivo…")
                                            .desired_width(ui.available_width() - 96.0),
                                    );
                                    if ui.add(secondary_button(t, "Examinar…")).clicked() {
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
                                ui.add(
                                    egui::TextEdit::singleline(&mut prompt.value)
                                        .hint_text(hint)
                                        .font(egui::TextStyle::Monospace)
                                        .desired_width(f32::INFINITY),
                                );
                            }
                        }
                    });
                    ui.add_space(8.0);
                }

                ui.label(
                    RichText::new(
                        "Las claves se usan solo en memoria durante esta sesión y no se envían a ningún servidor.",
                    )
                    .size(11.5)
                    .color(t.text_muted),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(ghost_button(t, "Cancelar")).clicked() {
                        close = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let ready = dialog.is_ready();
                        if ui
                            .add_enabled(ready, primary_button(t, "Guardar y reintentar"))
                            .clicked()
                        {
                            submitted = true;
                        }
                    });
                });
            });

        if submitted {
            if let Some(dialog) = self.key_dialog.take() {
                self.options = dialog.apply(self.options.clone());
                self.status = "Claves guardadas en memoria.".into();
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
    // Screen 06 — Paleta de comandos (Ctrl+K)
    // ------------------------------------------------------------------

    fn show_command_palette(&mut self, ctx: &egui::Context) {
        if !self.palette_open {
            return;
        }
        let t = self.theme.tokens();
        let mut close = false;
        let has_archive = self.handle.is_some();
        let has_texts = self.texts.is_some();
        let busy = self.running.is_some();
        let mut action_open = false;
        let mut action_unpack = false;
        let mut action_extract = false;
        let mut action_repack = false;
        let mut action_mode: Option<Mode> = None;
        let mut action_theme: Option<AppTheme> = None;

        egui::Window::new("Paleta de comandos")
            .title_bar(false)
            .frame(card_frame(t))
            .resizable(false)
            .collapsible(false)
            .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 90.0))
            .show(ctx, |ui| {
                ui.set_min_width(500.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Ctrl+K").monospace().size(11.0).color(t.accent));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.palette_query)
                            .hint_text("Buscar acción, vista o tema…")
                            .desired_width(ui.available_width() - 56.0),
                    );
                    if ui.add(ghost_button(t, "Esc")).clicked() {
                        close = true;
                    }
                });
                ui.add_space(8.0);
                let q = self.palette_query.trim().to_lowercase();
                let matches = |text: &str| q.is_empty() || text.to_lowercase().contains(&q);

                // ACCIONES
                ui.label(RichText::new("ACCIONES").size(10.5).strong().color(t.text_muted));
                ui.add_space(2.0);
                if matches("abrir archivo open ctrl+o") {
                    if ui
                        .add_enabled(!busy, secondary_button(t, "Abrir archivo…   (Ctrl+O)"))
                        .clicked()
                    {
                        action_open = true;
                        close = true;
                    }
                }
                if has_archive {
                    if matches("desempaquetar unpack") {
                        if ui
                            .add_enabled(!busy, secondary_button(t, "Desempaquetar todo en carpeta…"))
                            .clicked()
                        {
                            action_unpack = true;
                            close = true;
                        }
                    }
                    if matches("extraer texto json extract") {
                        if ui
                            .add_enabled(!busy, secondary_button(t, "Extraer texto a JSON normalizado…"))
                            .clicked()
                        {
                            action_extract = true;
                            close = true;
                        }
                    }
                    if matches("reempaquetar repack traducciones") {
                        if ui
                            .add_enabled(!busy, secondary_button(t, "Reempaquetar archivo con traducciones…"))
                            .clicked()
                        {
                            action_repack = true;
                            close = true;
                        }
                    }
                }

                ui.add_space(8.0);
                ui.label(RichText::new("APARIENCIA").size(10.5).strong().color(t.text_muted));
                ui.add_space(2.0);
                for candidate in AppTheme::ALL {
                    let label = if self.theme == candidate {
                        format!("{}  ✓", candidate.label())
                    } else {
                        candidate.label().to_owned()
                    };
                    if matches(&label) {
                        if ui
                            .add(tab_button(t, label, self.theme == candidate))
                            .clicked()
                        {
                            action_theme = Some(candidate);
                            close = true;
                        }
                    }
                }

                if has_archive {
                    ui.add_space(8.0);
                    ui.label(RichText::new("NAVEGACIÓN").size(10.5).strong().color(t.text_muted));
                    ui.add_space(2.0);
                    if matches("explorar browser") {
                        if ui
                            .add(tab_button(t, "Ir a Explorador", self.mode == Mode::Browse))
                            .clicked()
                        {
                            action_mode = Some(Mode::Browse);
                            close = true;
                        }
                    }
                    if matches("galería galería imagenes gallery") {
                        if ui
                            .add(tab_button(t, "Ir a Galería de recursos", self.mode == Mode::Gallery))
                            .clicked()
                        {
                            action_mode = Some(Mode::Gallery);
                            close = true;
                        }
                    }
                    if has_texts && matches("traducciones editor translate") {
                        if ui
                            .add(tab_button(t, "Ir a Editor de traducciones", self.mode == Mode::Translate))
                            .clicked()
                        {
                            action_mode = Some(Mode::Translate);
                            close = true;
                        }
                    }
                }
            });

        if close {
            self.palette_open = false;
        }
        if let Some(theme) = action_theme {
            self.set_theme(ctx, theme);
        }
        if let Some(mode) = action_mode {
            self.mode = mode;
        }
        if action_open {
            if let Some(p) = rfd::FileDialog::new().pick_file() {
                self.start_open(ctx, p);
            }
        }
        if let Some(engine) = self.detection.as_ref().map(|d| d.engine) {
            if let Some(input) = self.path.clone() {
                if action_unpack {
                    let output = self.sibling_dir("_unpacked");
                    self.spawn_job(
                        ctx,
                        Job::Unpack {
                            input,
                            output,
                            engine,
                        },
                    );
                } else if action_extract {
                    self.spawn_job(ctx, Job::ExtractText { input, engine });
                } else if action_repack {
                    self.begin_repack(ctx, input, engine);
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // Preview loading & entry saving
    // ------------------------------------------------------------------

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
                // Always prepare a bounded hex head so the HEX inspector tab works
                // for images, scripts, and binaries alike.
                let head = &bytes[..bytes.len().min(crate::preview::MAX_HEX_BYTES)];
                self.preview_hex = Some(hex_dump(head));

                let (decoded, note) = decode_entry_preview(&entry.name, &bytes);
                self.preview_note = note;
                if let Preview::Image { image } = &decoded {
                    let name = entry.name.rsplit(['/', '\\']).next().unwrap_or("imagen");
                    self.preview_tex = Some(ctx.load_texture(
                        name,
                        image.clone(),
                        egui::TextureOptions::LINEAR,
                    ));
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
    // File drop & table cache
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
            self.rows_kind_applied = EntryKind::All;
            self.rows_dir_applied = None;
            return;
        };
        if self.rows_filter_applied == self.filter
            && self.rows_kind_applied == self.kind_filter
            && self.rows_dir_applied == self.dir_filter
            && self.rows_for_len == handle.len()
            && self.rows_sorted
        {
            return;
        }
        let entries = handle.entries();
        let mut rows = visible_indices_extended(
            entries,
            &self.filter,
            self.kind_filter,
            self.dir_filter.as_deref(),
        )
        .into_iter()
        .map(|index| {
            let e = &entries[index];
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
        self.rows_kind_applied = self.kind_filter;
        self.rows_dir_applied = self.dir_filter.clone();
        self.rows_for_len = handle.len();
        self.rows_sorted = true;
    }

    // ------------------------------------------------------------------
    // Chrome: Top header & bottom status bar
    // ------------------------------------------------------------------

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        ui.horizontal(|ui| {
            if let Some(op) = &self.running {
                ui.label(RichText::new(op.job_label).strong().color(t.accent));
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
                let pct = (fraction * 100.0).round() as u32;
                ui.add(
                    egui::ProgressBar::new(fraction)
                        .desired_width(240.0)
                        .fill(t.accent)
                        .corner_radius(CornerRadius::same(RADIUS))
                        .text(format!("{pct}% · {current}/{total}")),
                );
                if let Some(name) = entry {
                    mono_muted(ui, t, short_text(&name, 48));
                }
                if ui.add(danger_button(t, "Cancelar")).clicked() {
                    op.token.cancel();
                }
            } else if let Some(err) = &self.error {
                ui.label(RichText::new(err.clone()).color(t.danger));
            } else {
                mono_muted(ui, t, self.status.clone());
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                mono_muted(ui, t, format!("{} · Ctrl+K", self.theme.short_label()));
                mono_muted(ui, t, "Shift-JIS · UTF-8 · UTF-16");
            });
        });
    }

    fn welcome_top_bar(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        let ctx = ui.ctx().clone();
        ui.horizontal(|ui| {
            badge(ui, t, "vnforge", t.text_on_accent, t.accent);
            ui.label(RichText::new("/").color(t.text_muted));
            ui.label(RichText::new("Visual Novel Archive Studio").color(t.text));
            badge(ui, t, "v0.1.0", t.text_muted, t.recessed);

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(secondary_button(t, self.theme.short_label())).clicked() {
                    self.cycle_theme(&ctx);
                }
                if ui.add(ghost_button(t, "Ctrl+K")).clicked() {
                    self.palette_open = true;
                    self.palette_query.clear();
                }
            });
        });
    }

    fn support_chip(ui: &mut egui::Ui, t: ThemeTokens, label: &str, support: Support) {
        let (mark, color) = match support {
            Support::Full => ("✓", t.success),
            Support::Partial(_) => ("◐", t.warning),
            Support::Unsupported => ("✕", t.danger),
        };
        let response = badge(ui, t, &format!("{label} {mark}"), color, t.recessed);
        if let Support::Partial(note) = support {
            response.on_hover_text(note);
        }
    }

    fn header(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        let ctx = ui.ctx().clone();

        // Row 1: Identity + archive chips + theme/palette controls
        ui.horizontal(|ui| {
            badge(ui, t, "vnforge", t.text_on_accent, t.accent);
            let name = self
                .path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or("archivo")
                .to_owned();
            ui.label(RichText::new(name).strong().color(t.text));
            if let Some(detection) = &self.detection {
                badge(
                    ui,
                    t,
                    &format!("{} · {:.2}", detection.engine, detection.confidence),
                    t.accent,
                    t.active_tint,
                );
            }
            if let Some(handle) = &self.handle {
                mono_muted(ui, t, format!("{} entradas", handle.len()));
            }
            if let Some(caps) = &self.capabilities {
                Self::support_chip(ui, t, "unpack", caps.unpack);
                Self::support_chip(ui, t, "repack", caps.repack);
                Self::support_chip(ui, t, "texto", caps.extract_text);
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(secondary_button(t, self.theme.short_label())).clicked() {
                    self.cycle_theme(&ctx);
                }
                if ui.add(ghost_button(t, "Ctrl+K")).clicked() {
                    self.palette_open = true;
                    self.palette_query.clear();
                }
            });
        });

        ui.add_space(4.0);

        // Row 2: Segmented mode tabs + primary actions
        ui.horizontal(|ui| {
            if ui
                .add(tab_button(t, "Explorar", self.mode == Mode::Browse))
                .clicked()
            {
                self.mode = Mode::Browse;
            }
            if ui
                .add(tab_button(t, "Galería", self.mode == Mode::Gallery))
                .clicked()
            {
                self.mode = Mode::Gallery;
            }
            if let Some(texts) = &self.texts {
                let label = format!("Traducciones ({})", texts.len());
                if ui
                    .add(tab_button(t, label, self.mode == Mode::Translate))
                    .clicked()
                {
                    self.mode = Mode::Translate;
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let busy = self.running.is_some();
                if let Some(engine) = self.detection.as_ref().map(|d| d.engine) {
                    let input = self.path.clone().expect("detection implies path");
                    if ui
                        .add_enabled(!busy, primary_button(t, "Desempaquetar"))
                        .clicked()
                    {
                        let output = self.sibling_dir("_unpacked");
                        self.spawn_job(
                            &ctx,
                            Job::Unpack {
                                input: input.clone(),
                                output,
                                engine,
                            },
                        );
                    }
                    if ui
                        .add_enabled(!busy, secondary_button(t, "Extraer texto"))
                        .clicked()
                    {
                        self.spawn_job(
                            &ctx,
                            Job::ExtractText {
                                input: input.clone(),
                                engine,
                            },
                        );
                    }
                    if ui
                        .add_enabled(!busy, ghost_button(t, "Reempaquetar…"))
                        .clicked()
                    {
                        self.begin_repack(&ctx, input, engine);
                    }
                }
                if ui.add(secondary_button(t, "Abrir otro…")).clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.start_open(&ctx, p);
                    }
                }
            });
        });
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

    // ------------------------------------------------------------------
    // Screen 01 — Bienvenida
    // ------------------------------------------------------------------

    fn welcome(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        let ctx = ui.ctx().clone();
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.14).max(24.0));
            ui.label(
                RichText::new("vnforge")
                    .size(30.0)
                    .strong()
                    .color(t.text),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Inspecciona, extrae texto, traduce y reempaqueta archivos de novelas visuales preservando estructura y codificación original",
                )
                .size(13.5)
                .color(t.text_muted),
            );
            ui.add_space(22.0);

            card_frame(t).inner_margin(Margin::same(28)).show(ui, |ui| {
                ui.set_min_width(480.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Arrastra un archivo de novela visual aquí")
                            .size(16.0)
                            .strong()
                            .color(t.text),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("…o selecciona un archivo desde el explorador del sistema")
                            .color(t.text_muted),
                    );
                    ui.add_space(16.0);
                    ui.horizontal(|ui| {
                        ui.add_space(80.0);
                        if ui.add(primary_button(t, "Elegir archivo…")).clicked() {
                            if let Some(p) = rfd::FileDialog::new().pick_file() {
                                self.start_open(&ctx, p);
                            }
                        }
                        if ui.add(secondary_button(t, "Paleta (Ctrl+K)")).clicked() {
                            self.palette_open = true;
                            self.palette_query.clear();
                        }
                    });
                    ui.add_space(10.0);
                    mono_muted(ui, t, "Atajo rápido: Ctrl+O");
                });
            });

            ui.add_space(20.0);
            ui.horizontal(|ui| {
                let engine_pills = [
                    ".xp3 KiriKiri",
                    ".rpa Ren'Py",
                    ".ypf YU-RIS",
                    ".ain System 4",
                    ".pck/.lsb LiveMaker",
                    "SEEN.TXT RealLive",
                ];
                let total_width = (engine_pills.len() as f32) * 112.0;
                let pad = ((ui.available_width() - total_width) * 0.5).max(0.0);
                ui.add_space(pad);
                for pill in engine_pills {
                    badge(ui, t, pill, t.text_muted, t.recessed);
                }
            });
            ui.add_space(8.0);
            let engines = self.registry.engine_ids().len();
            mono_muted(ui, t, format!("{engines} motores registrados en vnforge-engines"));
        });
    }

    // ------------------------------------------------------------------
    // Screen 02 — Sidebar + Explorador y vista previa
    // ------------------------------------------------------------------

    fn folder_sidebar(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        ui.label(
            RichText::new("DIRECTORIOS")
                .size(10.5)
                .strong()
                .color(t.text_muted),
        );
        ui.add_space(4.0);
        egui::ScrollArea::vertical()
            .id_salt("dir-sidebar-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let total = self.handle.as_ref().map_or(0, |h| h.len());
                if ui
                    .add(tab_button(
                        t,
                        format!("Todos  ({total})"),
                        self.dir_filter.is_none(),
                    ))
                    .clicked()
                {
                    self.dir_filter = None;
                }
                for d in &self.dir_counts {
                    let active = self.dir_filter.as_deref() == Some(d.name.as_str());
                    if ui
                        .add(tab_button(t, format!("{}/  ({})", d.name, d.count), active))
                        .clicked()
                    {
                        self.dir_filter = Some(d.name.clone());
                    }
                }
            });
    }

    fn browser(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Filtrar por nombre…")
                    .desired_width(260.0),
            );
            for kind in EntryKind::ALL {
                if ui
                    .add(tab_button(t, kind.label(), self.kind_filter == kind))
                    .clicked()
                {
                    self.kind_filter = kind;
                }
            }
            if ui.add(ghost_button(t, self.sort.label())).clicked() {
                self.sort = self.sort.next();
                self.rows_sorted = false;
            }
            if let Some(handle) = &self.handle {
                if handle.len() > MAX_VISIBLE_ROWS {
                    mono_muted(
                        ui,
                        t,
                        format!("mostrando {} de {}", self.rows.len(), handle.len()),
                    );
                }
            }
        });
        ui.add_space(6.0);

        let selected = self.selected;
        let mut clicked = None;
        let mut save_from_row = None;
        let rows = &self.rows;
        if rows.is_empty() {
            ui.label(
                RichText::new("Sin entradas que coincidan con el filtro.").color(t.text_muted),
            );
            return;
        }
        let entries = self.handle.as_ref().map(|h| h.entries());
        egui_extras::TableBuilder::new(ui)
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(egui_extras::Column::exact(68.0))
            .column(egui_extras::Column::remainder())
            .column(egui_extras::Column::exact(92.0))
            .column(egui_extras::Column::exact(96.0))
            .header(26.0, |mut header| {
                header.col(|ui| {
                    ui.label(RichText::new("Tipo").strong().size(11.5).color(t.text_muted));
                });
                header.col(|ui| {
                    ui.label(RichText::new("Entrada").strong().size(11.5).color(t.text_muted));
                });
                header.col(|ui| {
                    ui.label(RichText::new("Tamaño").strong().size(11.5).color(t.text_muted));
                });
                header.col(|ui| {
                    ui.label(RichText::new("Offset").strong().size(11.5).color(t.text_muted));
                });
            })
            .body(|mut body| {
                for row in rows {
                    body.row(24.0, |mut r| {
                        let ext = row
                            .name
                            .rsplit('.')
                            .next()
                            .unwrap_or("BIN")
                            .to_ascii_uppercase();
                        let ext_short = if ext.len() > 5 { &ext[..5] } else { &ext };
                        r.col(|ui| {
                            let color = match entry_kind(&row.name) {
                                EntryKind::Image => t.secondary,
                                EntryKind::Script => t.accent,
                                EntryKind::Audio => t.success,
                                EntryKind::All | EntryKind::Other => t.text_muted,
                            };
                            ui.label(RichText::new(ext_short).monospace().size(10.5).color(color));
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
                        r.col(|ui| {
                            mono_muted(ui, t, row.size_text.clone());
                        });
                        r.col(|ui| {
                            let off = entries
                                .and_then(|es| es.get(row.index))
                                .map(|e| format!("0x{:08X}", e.offset))
                                .unwrap_or_default();
                            mono_muted(ui, t, off);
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
        let t = self.theme.tokens();
        ui.horizontal(|ui| {
            if ui
                .add(tab_button(
                    t,
                    "Vista previa",
                    self.preview_tab == PreviewTab::Preview,
                ))
                .clicked()
            {
                self.preview_tab = PreviewTab::Preview;
            }
            if ui
                .add(tab_button(
                    t,
                    "Metadatos",
                    self.preview_tab == PreviewTab::Metadata,
                ))
                .clicked()
            {
                self.preview_tab = PreviewTab::Metadata;
            }
            if ui
                .add(tab_button(t, "HEX", self.preview_tab == PreviewTab::Hex))
                .clicked()
            {
                self.preview_tab = PreviewTab::Hex;
            }
        });
        ui.add_space(6.0);

        let Some(index) = self.selected else {
            ui.label(RichText::new("Selecciona una entrada de la tabla.").color(t.text_muted));
            return;
        };
        let meta = self
            .handle
            .as_ref()
            .and_then(|h| h.entry(index).ok())
            .map(|e| (e.name.clone(), e.uncompressed_size, e.stored_size, e.offset));
        let Some((name, uncompressed, stored, offset)) = meta else {
            ui.label(RichText::new("Entrada no disponible.").color(t.text_muted));
            return;
        };

        card_frame(t).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(&name).strong().color(t.text));
            ui.add_space(2.0);
            mono_muted(
                ui,
                t,
                format!(
                    "{} descomprimido · {} almacenado · 0x{:08X}",
                    human_bytes(uncompressed),
                    human_bytes(stored),
                    offset
                ),
            );
            ui.add_space(6.0);
            let busy = self.running.is_some();
            let ctx = ui.ctx().clone();
            if ui
                .add_enabled(!busy, secondary_button(t, "Guardar entrada…"))
                .clicked()
            {
                self.ask_save_entry(&ctx, index);
            }
        });
        ui.add_space(6.0);

        if let Some(note) = &self.preview_note {
            ui.label(RichText::new(note.clone()).size(12.0).color(t.warning));
            ui.add_space(4.0);
        }

        match self.preview_tab {
            PreviewTab::Metadata => {
                recessed_frame(t).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::Grid::new("meta-grid")
                        .num_columns(2)
                        .spacing([14.0, 6.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("Nombre").color(t.text_muted));
                            ui.label(RichText::new(&name).monospace().color(t.text));
                            ui.end_row();
                            ui.label(RichText::new("Tipo").color(t.text_muted));
                            ui.label(RichText::new(entry_kind(&name).label()).color(t.text));
                            ui.end_row();
                            ui.label(RichText::new("Offset").color(t.text_muted));
                            ui.label(RichText::new(format!("0x{offset:08X}")).monospace().color(t.text));
                            ui.end_row();
                            ui.label(RichText::new("Tamaño").color(t.text_muted));
                            ui.label(
                                RichText::new(format!(
                                    "{} ({uncompressed} B)",
                                    human_bytes(uncompressed)
                                ))
                                .monospace()
                                .color(t.text),
                            );
                            ui.end_row();
                            ui.label(RichText::new("Almacenado").color(t.text_muted));
                            ui.label(
                                RichText::new(format!("{} ({stored} B)", human_bytes(stored)))
                                    .monospace()
                                    .color(t.text),
                            );
                            ui.end_row();
                            if let Some(Preview::Image { image }) = &self.preview {
                                ui.label(RichText::new("Dimensiones").color(t.text_muted));
                                ui.label(
                                    RichText::new(format!("{} × {} px", image.width(), image.height()))
                                        .monospace()
                                        .color(t.text),
                                );
                                ui.end_row();
                            }
                        });
                });
            }
            PreviewTab::Hex => {
                if let Some(hex) = &self.preview_hex {
                    recessed_frame(t).show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("hex-scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(
                                    RichText::new(hex).monospace().size(11.5).color(t.text),
                                ));
                            });
                    });
                } else {
                    ui.label(RichText::new("(sin bytes para mostrar)").color(t.text_muted));
                }
            }
            PreviewTab::Preview => match &self.preview {
                Some(Preview::Text { label, text }) => {
                    mono_muted(ui, t, format!("Codificación: {label}"));
                    ui.add_space(4.0);
                    recessed_frame(t).show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("text-preview-scroll")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(
                                    RichText::new(text).monospace().size(12.0).color(t.text),
                                ));
                            });
                    });
                }
                Some(Preview::Image { image }) => {
                    mono_muted(ui, t, format!("{} × {} px", image.width(), image.height()));
                    ui.add_space(4.0);
                    let max_side = ui.ctx().input(|i| i.max_texture_side);
                    if image.width() > max_side || image.height() > max_side {
                        ui.label(
                            RichText::new(format!(
                                "Imagen más grande que la textura máxima del GPU ({max_side} px) — \
                                 «Guardar entrada…» para verla con un visor externo."
                            ))
                            .color(t.text_muted),
                        );
                    } else if let Some(tex) = &self.preview_tex {
                        let max = ui.available_size();
                        recessed_frame(t).show(ui, |ui| {
                            ui.add(egui::Image::from_texture(tex).max_size(max));
                        });
                    }
                }
                Some(Preview::Binary) => {
                    mono_muted(ui, t, "Binario (vista hexadecimal)");
                    ui.add_space(4.0);
                    if let Some(hex) = &self.preview_hex {
                        recessed_frame(t).show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("bin-preview-scroll")
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    ui.add(egui::Label::new(
                                        RichText::new(hex).monospace().size(11.5).color(t.text),
                                    ));
                                });
                        });
                    }
                }
                None => {
                    if self.preview_note.is_none() {
                        ui.label(
                            RichText::new("(sin contenido decodificable)").color(t.text_muted),
                        );
                    }
                }
            },
        }
    }

    // ------------------------------------------------------------------
    // Screen 03 — Galería de recursos
    // ------------------------------------------------------------------

    fn gallery_view(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        let Some(handle) = &self.handle else { return };
        let entries = handle.entries();
        let needle = self.filter.trim().to_lowercase();
        let images: Vec<(usize, String, u64)> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| entry_kind(&e.name) == EntryKind::Image)
            .filter(|(_, e)| {
                if let Some(dir) = &self.dir_filter {
                    if top_dir(&e.name) != dir.as_str() {
                        return false;
                    }
                }
                needle.is_empty() || e.name.to_lowercase().contains(&needle)
            })
            .take(MAX_GALLERY_CARDS)
            .map(|(i, e)| (i, e.name.clone(), e.uncompressed_size))
            .collect();

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.filter)
                    .hint_text("Filtrar imágenes…")
                    .desired_width(260.0),
            );
            mono_muted(
                ui,
                t,
                format!("{} imágenes mostradas (máx. {MAX_GALLERY_CARDS})", images.len()),
            );
        });
        ui.add_space(8.0);

        if images.is_empty() {
            ui.label(
                RichText::new("No hay entradas de imagen que coincidan con el filtro.")
                    .color(t.text_muted),
            );
            return;
        }

        let mut open_idx = None;
        let mut save_idx = None;
        let card_w = 210.0;
        let cols = ((ui.available_width() / (card_w + 10.0)).floor() as usize).max(1);

        egui::ScrollArea::vertical()
            .id_salt("gallery-grid-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for chunk in images.chunks(cols) {
                    ui.horizontal(|ui| {
                        for (idx, name, size) in chunk {
                            let is_sel = self.selected == Some(*idx);
                            let mut frame = card_frame(t);
                            if is_sel {
                                frame = frame.stroke(Stroke::new(1.0, t.accent));
                            }
                            frame.show(ui, |ui| {
                                ui.set_width(card_w - 24.0);
                                let ext = name
                                    .rsplit('.')
                                    .next()
                                    .unwrap_or("IMG")
                                    .to_ascii_uppercase();
                                ui.horizontal(|ui| {
                                    badge(ui, t, &ext, t.secondary, t.recessed);
                                    mono_muted(ui, t, human_bytes(*size));
                                });
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new(short_text(name, 26))
                                        .size(12.0)
                                        .color(t.text),
                                );
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    if ui.add(secondary_button(t, "Vista previa")).clicked() {
                                        open_idx = Some(*idx);
                                    }
                                    if ui.add(ghost_button(t, "Guardar…")).clicked() {
                                        save_idx = Some(*idx);
                                    }
                                });
                            });
                        }
                    });
                    ui.add_space(8.0);
                }
            });

        if let Some(idx) = open_idx {
            self.selected = Some(idx);
            self.mode = Mode::Browse;
            self.preview_tab = PreviewTab::Preview;
            self.load_preview(ui.ctx(), idx);
        }
        if let Some(idx) = save_idx {
            self.ask_save_entry(ui.ctx(), idx);
        }
    }

    // ------------------------------------------------------------------
    // Screen 04 — Editor de traducciones
    // ------------------------------------------------------------------

    fn translate_view(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        let Some(texts) = &mut self.texts else {
            ui.label(
                RichText::new("Extrae el texto para empezar a traducir.").color(t.text_muted),
            );
            return;
        };
        let busy = self.running.is_some();
        let mut do_import = false;
        let mut do_export = false;
        let mut do_repack = false;

        let (done, total) = (texts.translated_count(), texts.len());
        let pending = total.saturating_sub(done);
        let pct = if total > 0 {
            (done as f32 / total as f32 * 100.0).round() as u32
        } else {
            0
        };

        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut texts.filter)
                    .hint_text("Filtrar por id o texto…")
                    .desired_width(220.0),
            );
            if ui
                .add(tab_button(
                    t,
                    format!("Todas {total}"),
                    self.translate_filter == TranslateFilter::All,
                ))
                .clicked()
            {
                self.translate_filter = TranslateFilter::All;
            }
            if ui
                .add(tab_button(
                    t,
                    format!("Pendientes {pending}"),
                    self.translate_filter == TranslateFilter::Pending,
                ))
                .clicked()
            {
                self.translate_filter = TranslateFilter::Pending;
            }
            if ui
                .add(tab_button(
                    t,
                    format!("Traducidas {done}"),
                    self.translate_filter == TranslateFilter::Translated,
                ))
                .clicked()
            {
                self.translate_filter = TranslateFilter::Translated;
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(total > 0 && !busy, primary_button(t, "Reempaquetar"))
                    .clicked()
                {
                    do_repack = true;
                }
                if ui
                    .add_enabled(total > 0 && !busy, secondary_button(t, "Guardar JSON"))
                    .clicked()
                {
                    do_export = true;
                }
                if ui.add(ghost_button(t, "Importar JSON…")).clicked() {
                    do_import = true;
                }
            });
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let frac = if total > 0 {
                done as f32 / total as f32
            } else {
                0.0
            };
            ui.add(
                egui::ProgressBar::new(frac)
                    .desired_width(220.0)
                    .fill(if done == total && total > 0 {
                        t.success
                    } else {
                        t.accent
                    })
                    .corner_radius(CornerRadius::same(RADIUS))
                    .text(format!("{done} / {total} · {pct}%")),
            );
            mono_muted(ui, t, "Ctrl+Enter siguiente · Ctrl+S guardar");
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
        ui.add_space(6.0);

        let mut clicked = None;
        {
            let Some(texts) = &self.texts else { return };
            let selected = texts.selected;
            let vis = texts.visible_indices_filtered(self.translate_filter);
            if vis.is_empty() {
                ui.label(
                    RichText::new("Sin entradas que coincidan con el filtro.").color(t.text_muted),
                );
                return;
            }
            egui_extras::TableBuilder::new(ui)
                .striped(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .column(egui_extras::Column::exact(28.0))
                .column(egui_extras::Column::exact(120.0))
                .column(egui_extras::Column::remainder())
                .column(egui_extras::Column::remainder())
                .header(26.0, |mut header| {
                    header.col(|ui| {
                        ui.label(RichText::new("").color(t.text_muted));
                    });
                    header.col(|ui| {
                        ui.label(RichText::new("ID").strong().size(11.5).color(t.text_muted));
                    });
                    header.col(|ui| {
                        ui.label(
                            RichText::new("Original")
                                .strong()
                                .size(11.5)
                                .color(t.text_muted),
                        );
                    });
                    header.col(|ui| {
                        ui.label(
                            RichText::new("Traducción")
                                .strong()
                                .size(11.5)
                                .color(t.text_muted),
                        );
                    });
                })
                .body(|mut body| {
                    for i in vis {
                        body.row(24.0, |mut r| {
                            let entry = &texts.entries[i];
                            let tr = &texts.translations[i];
                            let translated = !tr.trim().is_empty();
                            r.col(|ui| {
                                let (mark, color) = if selected == Some(i) {
                                    ("◉", t.accent)
                                } else if translated {
                                    ("●", t.success)
                                } else {
                                    ("○", t.text_muted)
                                };
                                ui.label(RichText::new(mark).color(color));
                            });
                            r.col(|ui| {
                                let label = short_text(&entry.id, 18);
                                let resp = ui.selectable_label(
                                    selected == Some(i),
                                    RichText::new(label).monospace().size(11.5),
                                );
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
                                let display = if tr.is_empty() {
                                    RichText::new("(sin traducir)").color(t.text_muted)
                                } else {
                                    RichText::new(short_text(tr, 64)).color(t.text)
                                };
                                let resp = ui.selectable_label(selected == Some(i), display);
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

    fn translate_editor(&mut self, ui: &mut egui::Ui) {
        let t = self.theme.tokens();
        let mut step: isize = 0;
        {
            let Some(texts) = &mut self.texts else {
                return;
            };
            let Some(i) = texts.selected else {
                ui.label(RichText::new("Selecciona una entrada de la tabla.").color(t.text_muted));
                return;
            };
            if i >= texts.len() {
                return;
            }
            ui.horizontal(|ui| {
                badge(ui, t, &short_text(&texts.entries[i].id, 60), t.accent, t.active_tint);
                if let Some(ctx) = &texts.entries[i].context {
                    mono_muted(ui, t, short_text(ctx, 80));
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(secondary_button(t, "Siguiente ↓")).clicked() {
                        step = 1;
                    }
                    if ui.add(secondary_button(t, "Anterior ↑")).clicked() {
                        step = -1;
                    }
                });
            });
            ui.add_space(6.0);

            recessed_frame(t).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Original").size(11.0).strong().color(t.text_muted));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        mono_muted(
                            ui,
                            t,
                            format!("{} car.", texts.entries[i].source.chars().count()),
                        );
                    });
                });
                ui.label(RichText::new(texts.entries[i].source.clone()).color(t.text));
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Traducción").size(11.0).strong().color(t.accent));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    mono_muted(
                        ui,
                        t,
                        format!("{} car.", texts.translations[i].chars().count()),
                    );
                });
            });
            egui::TextEdit::multiline(&mut texts.translations[i])
                .hint_text("escribe la traducción…")
                .desired_width(f32::INFINITY)
                .desired_rows(3)
                .show(ui);
        }
        if step != 0 {
            self.select_next_translation(step);
        }
    }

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

/// Filter archive entries by name substring, file category, and top-level directory.
fn visible_indices_extended(
    entries: &[vnforge_core::FileEntry],
    filter: &str,
    kind: EntryKind,
    dir: Option<&str>,
) -> Vec<usize> {
    let needle = filter.trim().to_lowercase();
    let mut out = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        if out.len() >= MAX_VISIBLE_ROWS {
            break;
        }
        if kind != EntryKind::All && entry_kind(&e.name) != kind {
            continue;
        }
        if let Some(d) = dir {
            if top_dir(&e.name) != d {
                continue;
            }
        }
        if needle.is_empty() || e.name.to_lowercase().contains(&needle) {
            out.push(i);
        }
    }
    out
}

impl eframe::App for Gui {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(path) = self.boot_path.take() {
            if self.running.is_none() && self.handle.is_none() {
                self.start_open(ctx, path);
            }
        }
        self.handle_shortcuts(ctx);
        self.pick_dropped_file(ctx);
        self.drain_worker(ctx);
        self.rebuild_rows();
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let t = self.theme.tokens();

        egui::Panel::bottom("status-bar")
            .frame(panel_frame(t))
            .show(ui, |ui| self.status_bar(ui));

        if self.mode == Mode::Translate && self.texts.is_some() {
            egui::Panel::bottom("translate-editor")
                .frame(panel_frame(t))
                .default_size(210.0)
                .min_size(140.0)
                .resizable(true)
                .show(ui, |ui| self.translate_editor(ui));
        }

        if self.handle.is_some() {
            egui::Panel::top("header")
                .frame(panel_frame(t))
                .show(ui, |ui| self.header(ui));

            if matches!(self.mode, Mode::Browse | Mode::Gallery) && !self.dir_counts.is_empty() {
                egui::Panel::left("dir-sidebar")
                    .frame(panel_frame(t))
                    .default_size(175.0)
                    .min_size(130.0)
                    .resizable(true)
                    .show(ui, |ui| self.folder_sidebar(ui));
            }

            if self.mode == Mode::Browse {
                egui::Panel::right("preview")
                    .frame(panel_frame(t))
                    .default_size(440.0)
                    .min_size(300.0)
                    .resizable(true)
                    .show(ui, |ui| self.preview_panel(ui));
            }
        } else {
            egui::Panel::top("welcome-bar")
                .frame(panel_frame(t))
                .show(ui, |ui| self.welcome_top_bar(ui));
        }

        egui::CentralPanel::default()
            .frame(central_frame(t))
            .show(ui, |ui| match (self.mode, self.handle.is_some()) {
                (Mode::Browse, true) => self.browser(ui),
                (Mode::Browse, false) => self.welcome(ui),
                (Mode::Gallery, true) => self.gallery_view(ui),
                (Mode::Gallery, false) => self.welcome(ui),
                (Mode::Translate, _) => self.translate_view(ui),
            });

        self.show_key_dialog(&ctx);
        self.show_command_palette(&ctx);
    }
}
