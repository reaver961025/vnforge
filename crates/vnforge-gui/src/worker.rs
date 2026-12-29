//! Worker threads: run one [`Job`] on a background thread, streaming
//! `ProgressEvent`s through a channel and waking the UI with
//! `Context::request_repaint`.
//!
//! The channel sender is wrapped in a `Mutex` because the progress sink
//! is invoked from rayon worker threads too (`ProgressSink` is
//! `Send + Sync` by contract).

use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};

use vnforge_core::{
    CancelToken, EngineOptions, OpContext, ProgressEvent, ProgressSink, Registry, Result,
    VnforgeError,
};

use crate::state::{Job, Outcome, RunningOp, WorkerMsg};

/// Run a job to completion on the current thread. Also the seam the
/// headless tests exercise (no window needed).
pub fn run_job(
    registry: &Registry,
    job: &Job,
    options: EngineOptions,
    progress: Option<ProgressSink>,
    cancel: CancelToken,
) -> Result<Outcome> {
    let ctx = OpContext {
        options,
        progress,
        cancel,
    };
    match job {
        Job::Open { input } => {
            let detection = registry.detect(input)?;
            let adapter =
                registry
                    .adapter(detection.engine)
                    .ok_or_else(|| VnforgeError::UnknownFormat {
                        path: input.clone(),
                    })?;
            let capabilities = adapter.capabilities();
            let handle = adapter.open(input, &ctx)?;
            Ok(Outcome::Opened {
                detection,
                capabilities,
                handle,
            })
        }
        Job::Unpack {
            input,
            output,
            engine,
        } => registry
            .adapter(engine)
            .ok_or_else(|| VnforgeError::UnknownFormat {
                path: format!("engine `{engine}` not registered").into(),
            })?
            .unpack_with(input, output, &ctx)
            .map(Outcome::Unpacked),
        Job::ExtractText { input, engine } => registry
            .adapter(engine)
            .ok_or_else(|| VnforgeError::UnknownFormat {
                path: format!("engine `{engine}` not registered").into(),
            })?
            .extract_text_with(input, &ctx)
            .map(Outcome::TextExtracted),
        Job::Repack {
            input,
            translations,
            output,
            engine,
        } => registry
            .adapter(engine)
            .ok_or_else(|| VnforgeError::UnknownFormat {
                path: format!("engine `{engine}` not registered").into(),
            })?
            .repack_with(input, translations, output, &ctx)
            .map(|()| Outcome::Repacked),
        Job::SaveEntry {
            input,
            index,
            output,
            engine,
        } => {
            let adapter = registry
                .adapter(engine)
                .ok_or_else(|| VnforgeError::UnknownFormat {
                    path: format!("engine `{engine}` not registered").into(),
                })?;
            // Re-open on the worker thread: index parsing is the cheap
            // part now, and a self-contained job inherits the key-retry
            // flow for free.
            let handle = adapter.open(input, &ctx)?;
            let name = handle
                .entry(*index)?
                .name
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("entrada")
                .to_owned();
            let bytes = handle.read_entry(*index)?;
            std::fs::write(output, &bytes).map_err(|e| VnforgeError::io(output.clone(), e))?;
            Ok(Outcome::Saved {
                name,
                path: output.clone(),
                bytes: bytes.len() as u64,
            })
        }
    }
}

/// Spawn a job with a fresh cancel token (the UI path).
pub fn spawn(
    registry: &Arc<Registry>,
    job: Job,
    options: EngineOptions,
    ui: egui::Context,
) -> RunningOp {
    spawn_with(registry, job, options, ui, CancelToken::new())
}

/// Spawn with an explicit cancel token (tests pass a pre-cancelled one
/// for a deterministic cancellation result).
pub fn spawn_with(
    registry: &Arc<Registry>,
    job: Job,
    options: EngineOptions,
    ui: egui::Context,
    token: CancelToken,
) -> RunningOp {
    let (tx, rx) = channel::<WorkerMsg>();
    let job_label = job.label();
    let registry = Arc::clone(registry);
    let worker_token = token.clone();
    std::thread::spawn(move || {
        let ui_sink = ui.clone();
        let progress_tx = Mutex::new(tx.clone());
        let sink: ProgressSink = Arc::new(move |ev: ProgressEvent| {
            if let Ok(tx) = progress_tx.lock() {
                let _ = tx.send(WorkerMsg::Progress(ev));
            }
            ui_sink.request_repaint();
        });
        let result = run_job(&registry, &job, options, Some(sink), worker_token);
        let _ = tx.send(WorkerMsg::Finished(result));
        ui.request_repaint();
    });
    RunningOp {
        job_label,
        token,
        rx,
        last: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Job;
    use std::path::PathBuf;

    /// Drain a running op until it finishes (test helper; the UI drains
    /// with `try_recv` once per `logic` call instead).
    fn drain(op: &RunningOp) -> (usize, Option<Result<Outcome>>) {
        let mut progress = 0usize;
        loop {
            match op.rx.recv_timeout(std::time::Duration::from_secs(60)) {
                Ok(WorkerMsg::Progress(_)) => progress += 1,
                Ok(WorkerMsg::Finished(result)) => return (progress, Some(result)),
                Err(e) => panic!("worker channel error: {e}"),
            }
        }
    }

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    fn registry() -> Arc<Registry> {
        Arc::new(vnforge_engines::default_registry())
    }

    #[test]
    fn open_job_returns_handle_and_detection() {
        let reg = registry();
        let op = spawn_with(
            &reg,
            Job::Open {
                input: fixture("kirikiri.xp3"),
            },
            EngineOptions::new(),
            egui::Context::default(),
            CancelToken::new(),
        );
        let (progress, outcome) = drain(&op);
        assert_eq!(progress, 0, "Open emits no progress events");
        match outcome.expect("worker finished") {
            Ok(Outcome::Opened {
                detection,
                capabilities,
                handle,
            }) => {
                assert_eq!(detection.engine, "kirikiri");
                assert_eq!(handle.len(), 3);
                assert_eq!(capabilities.required_keys.len(), 1);
            }
            other => panic!("expected Opened, got {other:?}"),
        }
    }

    #[test]
    fn unpack_job_streams_progress_per_entry() {
        let reg = registry();
        let out = tempfile::tempdir().unwrap().keep();
        let op = spawn_with(
            &reg,
            Job::Unpack {
                input: fixture("kirikiri.xp3"),
                output: out.join("unpacked"),
                engine: "kirikiri",
            },
            EngineOptions::new(),
            egui::Context::default(),
            CancelToken::new(),
        );
        let (progress, outcome) = drain(&op);
        assert_eq!(progress, 3, "one event per entry");
        match outcome.expect("worker finished") {
            Ok(Outcome::Unpacked(report)) => assert_eq!(report.files, 3),
            other => panic!("expected Unpacked, got {other:?}"),
        }
        std::fs::remove_dir_all(out.join("unpacked")).ok();
    }

    #[test]
    fn pre_cancelled_token_aborts_the_job() {
        let reg = registry();
        let token = CancelToken::new();
        token.cancel();
        let op = spawn_with(
            &reg,
            Job::Unpack {
                input: fixture("kirikiri.xp3"),
                output: tempfile::tempdir().unwrap().keep().join("never"),
                engine: "kirikiri",
            },
            EngineOptions::new(),
            egui::Context::default(),
            token,
        );
        let (_, outcome) = drain(&op);
        match outcome.expect("worker finished") {
            Err(VnforgeError::Cancelled) => {}
            other => panic!("expected Cancelled, got {other:?}"),
        }
    }

    #[test]
    fn missing_key_flows_through_the_channel() {
        let reg = registry();
        let op = spawn_with(
            &reg,
            Job::Unpack {
                input: fixture("kirikiri_protected.xp3"),
                output: tempfile::tempdir().unwrap().keep().join("enc"),
                engine: "kirikiri",
            },
            EngineOptions::new(), // no VNFORGE_KIRIKIRI_CRYPT
            egui::Context::default(),
            CancelToken::new(),
        );
        let (_, outcome) = drain(&op);
        match outcome.expect("worker finished") {
            Err(VnforgeError::MissingKey { variable, .. }) => {
                assert_eq!(variable, "VNFORGE_KIRIKIRI_CRYPT");
            }
            other => panic!("expected MissingKey, got {other:?}"),
        }
    }

    #[test]
    fn keyed_retry_via_options_succeeds() {
        // The whole GUI retry flow in one test: fail keyless, add the key
        // to EngineOptions, re-run the same job shape → success.
        let reg = registry();
        let input = fixture("kirikiri_protected.xp3");
        let out = tempfile::tempdir().unwrap().keep().join("retry");
        let job = Job::Unpack {
            input: input.clone(),
            output: out.clone(),
            engine: "kirikiri",
        };
        let fail = run_job(&reg, &job, EngineOptions::new(), None, CancelToken::new());
        assert!(matches!(fail, Err(VnforgeError::MissingKey { .. })));
        let retry = run_job(
            &reg,
            &job,
            EngineOptions::new().with("VNFORGE_KIRIKIRI_CRYPT", "hash"),
            None,
            CancelToken::new(),
        );
        match retry {
            Ok(Outcome::Unpacked(report)) => assert_eq!(report.files, 2),
            other => panic!("expected keyed unpack to succeed, got {other:?}"),
        }
        std::fs::remove_dir_all(out).ok();
    }

    #[test]
    fn save_entry_writes_the_same_bytes_the_handle_reads() {
        let reg = registry();
        let out = tempfile::tempdir().unwrap().keep().join("saved");
        let job = Job::SaveEntry {
            input: fixture("kirikiri.xp3"),
            index: 0,
            output: out.clone(),
            engine: "kirikiri",
        };
        // Independent oracle: read entry 0 through a fresh handle.
        let ctx = OpContext {
            options: EngineOptions::new(),
            progress: None,
            cancel: CancelToken::new(),
        };
        let expected = reg
            .adapter("kirikiri")
            .unwrap()
            .open(&fixture("kirikiri.xp3"), &ctx)
            .unwrap()
            .read_entry(0)
            .unwrap();

        let op = spawn_with(
            &reg,
            job,
            EngineOptions::new(),
            egui::Context::default(),
            CancelToken::new(),
        );
        let (_, outcome) = drain(&op);
        match outcome.expect("worker finished") {
            Ok(Outcome::Saved { name, path, bytes }) => {
                assert!(!name.is_empty());
                assert_eq!(bytes, expected.len() as u64);
                assert_eq!(path, out);
                assert_eq!(std::fs::read(&out).unwrap(), expected);
            }
            other => panic!("expected Saved, got {other:?}"),
        }
        std::fs::remove_file(out).ok();
    }

    #[test]
    fn save_entry_on_a_protected_archive_asks_for_the_key() {
        // Same MissingKey → key-dialog → Retry::Job loop as unpack: the
        // save path must inherit it, not invent its own error handling.
        let reg = registry();
        let out = tempfile::tempdir().unwrap().keep().join("never.png");
        let op = spawn_with(
            &reg,
            Job::SaveEntry {
                input: fixture("kirikiri_protected.xp3"),
                index: 0,
                output: out.clone(),
                engine: "kirikiri",
            },
            EngineOptions::new(), // no VNFORGE_KIRIKIRI_CRYPT
            egui::Context::default(),
            CancelToken::new(),
        );
        let (_, outcome) = drain(&op);
        match outcome.expect("worker finished") {
            Err(VnforgeError::MissingKey { variable, .. }) => {
                assert_eq!(variable, "VNFORGE_KIRIKIRI_CRYPT");
            }
            other => panic!("expected MissingKey, got {other:?}"),
        }
        assert!(!out.exists());
    }

    #[test]
    fn editor_flow_translate_and_repack_lands_in_the_archive() {
        // The milestone-2 promise, headless: extract → edit in the
        // TranslateState → repack with the edited map → the packed script
        // inside the new archive carries the translation.
        let reg = registry();
        let input = fixture("kirikiri.xp3");
        let entries = match run_job(
            &reg,
            &Job::ExtractText {
                input: input.clone(),
                engine: "kirikiri",
            },
            EngineOptions::new(),
            None,
            CancelToken::new(),
        ) {
            Ok(Outcome::TextExtracted(entries)) => entries,
            other => panic!("expected extraction, got {other:?}"),
        };
        let mut editor = crate::state::TranslateState::new(entries);
        let line_two = editor
            .entries
            .iter()
            .position(|e| e.id == "first.ks:2")
            .expect("extract ids are stable (first.ks:2)");
        // Full-width Latin: representable in Shift-JIS, so the patched
        // line survives the encode → decode comparison verbatim.
        editor.translations[line_two] = "Ｈｏｌａ！".into();
        assert_eq!(editor.translated_count(), 1);

        let out = tempfile::tempdir().unwrap().keep().join("repacked.xp3");
        let repack = run_job(
            &reg,
            &Job::Repack {
                input: input.clone(),
                translations: Arc::new(editor.build_map()),
                output: out.clone(),
                engine: "kirikiri",
            },
            EngineOptions::new(),
            None,
            CancelToken::new(),
        );
        assert!(repack.is_ok(), "repack: {repack:?}");

        // Verify inside the repacked archive: the patched script must
        // carry the translation. extract-text can't verify this — it
        // filters lines by Japanese content, so a fully translated
        // (Latin) line legitimately disappears from re-extraction.
        // Read the script bytes through the browse handle instead.
        let handle = match run_job(
            &reg,
            &Job::Open { input: out.clone() },
            EngineOptions::new(),
            None,
            CancelToken::new(),
        ) {
            Ok(Outcome::Opened { handle, .. }) => handle,
            other => panic!("re-open of the repacked archive failed: {other:?}"),
        };
        let ks = handle
            .entries()
            .iter()
            .position(|e| e.name.ends_with("first.ks"))
            .expect("script survived in the repacked archive");
        let bytes = handle.read_entry(ks).expect("read the patched script");
        let decoded = vnforge_core::TextEncoding::ShiftJis.decode(&bytes);
        assert!(
            decoded.contains("Ｈｏｌａ！"),
            "the patched script must carry the translation, got: {decoded:?}"
        );
        // Regression for the erasure bug: entries left blank in the
        // editor must keep their original Japanese — an all-blank map
        // is a no-op, not a wipe.
        assert!(
            decoded.contains("コンパイル後に作成された物です"),
            "untouched lines must survive, got: {decoded:?}"
        );
        assert!(
            decoded.contains("【選択肢１】"),
            "untouched lines must survive, got: {decoded:?}"
        );
        std::fs::remove_file(out).ok();
    }
}
