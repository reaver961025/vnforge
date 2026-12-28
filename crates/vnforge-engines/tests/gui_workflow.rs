//! Throwaway GUI-workflow evaluation test (external consumer perspective).
//! Simulates exactly what a GUI does with the API — never touches the env.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use vnforge_core::{
    CancelToken, Capabilities, EngineOptions, FileEntry, KeyFormat, OpContext, OpenArchive,
    ProgressEvent, ProgressPhase, Registry, VnforgeError,
};
use vnforge_engines::default_registry;

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn gui_full_workflow_end_to_end() {
    let reg: Registry = default_registry();

    // 1. GUI: drop a file in → detect.
    let det = reg.detect(&fixture("kirikiri_protected.xp3")).unwrap();
    assert_eq!(det.engine, "kirikiri");

    // 2. GUI settings page: introspect capabilities WITHOUT any file —
    //    enumerate engines and their conditional keys.
    let ids = reg.engine_ids();
    assert!(ids.contains(&"siglus"));
    let caps: Capabilities = reg.adapter("kirikiri").unwrap().capabilities();
    let key_spec = &caps.required_keys[0];
    assert_eq!(key_spec.name, "VNFORGE_KIRIKIRI_CRYPT");
    assert_eq!(key_spec.format, KeyFormat::Text);

    // 3. GUI: first unpack attempt without the key → MissingKey → prompt.
    let ctx = OpContext::default();
    let err = reg
        .adapter("kirikiri")
        .unwrap()
        .unpack_with(
            &fixture("kirikiri_protected.xp3"),
            std::path::Path::new("/tmp/gui-eval-u1"),
            &ctx,
        )
        .unwrap_err();
    match &err {
        VnforgeError::MissingKey {
            engine,
            variable,
            hint,
        } => {
            assert_eq!(*engine, "kirikiri");
            assert_eq!(*variable, "VNFORGE_KIRIKIRI_CRYPT");
            assert!(!hint.is_empty());
            // the GUI dialog renders straight from the error:
            assert!(err.to_string().contains(variable));
        }
        other => panic!("expected MissingKey, got {other:?}"),
    }

    // 4. GUI: user typed the key → rebuild context, retry, with progress.
    let events = Arc::new(AtomicUsize::new(0));
    let ev_sink = events.clone();
    let ctx = OpContext {
        options: EngineOptions::new().with("VNFORGE_KIRIKIRI_CRYPT", "hash"),
        progress: Some(Arc::new(move |_ev: ProgressEvent| {
            ev_sink.fetch_add(1, Ordering::Relaxed);
        })),
        cancel: CancelToken::new(),
    };
    let out = std::path::Path::new("/tmp/gui-eval-unpacked");
    let adapter = reg.adapter("kirikiri").unwrap();
    let report = adapter
        .unpack_with(&fixture("kirikiri_protected.xp3"), out, &ctx)
        .unwrap();
    assert_eq!(report.files, 2);
    assert_eq!(
        events.load(Ordering::Relaxed),
        2,
        "progress events == files"
    );

    // 5. GUI browser: the ONE-SHOT list/preview path (re-parse per call).
    let entries: Vec<FileEntry> = adapter
        .list(&fixture("kirikiri_protected.xp3"), &ctx)
        .unwrap();
    assert_eq!(entries.len(), 2);
    for e in &entries {
        let bytes = adapter
            .read_entry(&fixture("kirikiri_protected.xp3"), e, &ctx)
            .unwrap();
        let on_disk = std::fs::read(out.join(&e.name)).unwrap();
        assert_eq!(bytes, on_disk, "preview bytes == unpack output");
    }

    // 5b. GUI browser: the HANDLE path — open once (index parsed once,
    //     key material captured in the decoders), then browse at O(entry).
    let handle: OpenArchive = adapter
        .open(&fixture("kirikiri_protected.xp3"), &ctx)
        .unwrap();
    assert_eq!(handle.entries(), entries.as_slice());
    assert_eq!(handle.engine(), "kirikiri");
    for e in handle.entries() {
        let bytes = handle.read_by_name(&e.name).unwrap();
        let on_disk = std::fs::read(out.join(&e.name)).unwrap();
        assert_eq!(
            bytes, on_disk,
            "handle bytes == unpack output for {}",
            e.name
        );
    }
    // Key material is captured at open time, and decoders are lazy: the
    // GUI can LIST a protected archive without the key (open succeeds) and
    // only the read of a protect-flagged entry surfaces MissingKey — the
    // prompt point a GUI actually wants.
    let keyless_handle = adapter
        .open(&fixture("kirikiri_protected.xp3"), &OpContext::default())
        .unwrap();
    assert_eq!(keyless_handle.len(), 2);
    let err = keyless_handle.read_by_name("first.ks").unwrap_err();
    assert!(
        matches!(err, VnforgeError::MissingKey { variable, .. }
            if variable == "VNFORGE_KIRIKIRI_CRYPT"),
        "got {err:?}"
    );

    // 6. GUI: user hits Cancel during a repack → Cancelled, handled.
    let cancel = CancelToken::new();
    let ctx = OpContext {
        options: EngineOptions::new().with("VNFORGE_KIRIKIRI_CRYPT", "hash"),
        progress: None,
        cancel: cancel.clone(),
    };
    cancel.cancel(); // (pressed before the op started)
    let err = adapter
        .repack_with(
            &fixture("kirikiri_protected.xp3"),
            &Default::default(),
            std::path::Path::new("/tmp/gui-eval-out.xp3"),
            &ctx,
        )
        .unwrap_err();
    assert!(matches!(err, VnforgeError::Cancelled));

    // 7. Cross-engine sanity from the same external consumer: siglus Choice key.
    let siglus_caps = reg.adapter("siglus").unwrap().capabilities();
    assert_eq!(
        siglus_caps
            .required_keys
            .iter()
            .find(|k| k.name == "VNFORGE_SIGLUS_STRING_CODEC")
            .unwrap()
            .format,
        KeyFormat::Choice(vec!["xor", "plain"])
    );
}

#[test]
fn gui_progress_events_carry_phase_and_totals() {
    // What a progress BAR needs: total known up front, phase distinguishable.
    let seen = Arc::new(Mutex::new(Vec::<ProgressPhase>::new()));
    let sink = seen.clone();
    let reg = default_registry();
    let ctx = OpContext {
        progress: Some(Arc::new(move |ev: ProgressEvent| {
            sink.lock().unwrap().push(ev.phase);
        })),
        ..OpContext::default()
    };
    reg.adapter("kirikiri")
        .unwrap()
        .unpack_with(
            &fixture("kirikiri.xp3"),
            std::path::Path::new("/tmp/gui-eval-u2"),
            &ctx,
        )
        .unwrap();
    let phases = seen.lock().unwrap();
    assert!(!phases.is_empty());
    assert!(phases.iter().all(|p| *p == ProgressPhase::Unpack));
}
