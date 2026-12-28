//! Throwaway performance probe for the GUI evaluation: measures the cost
//! of the per-call `list`/`read_entry` API against one-pass `unpack`
//! on a large synthetic archive. Run with --release -- --nocapture.

use std::path::{Path, PathBuf};
use std::time::Instant;

use vnforge_core::{OpContext, Registry};
use vnforge_engines::default_registry;

fn big_xp3() -> PathBuf {
    PathBuf::from("/tmp/vnforge-gui-eval/big.xp3")
}

#[test]
fn browse_cost_vs_unpack_cost() {
    let p: PathBuf = big_xp3();
    if !p.exists() {
        eprintln!(
            "SKIP: {} not found (run scripts/gen_big_xp3.py)",
            p.display()
        );
        return;
    }
    let reg: Registry = default_registry();
    let adapter = reg.adapter("kirikiri").unwrap();
    let ctx = OpContext::default();
    let size_mb = std::fs::metadata(&p).unwrap().len() as f64 / 1048576.0;

    // One-pass unpack (what the CLI does today).
    let out = Path::new("/tmp/vnforge-gui-eval/unpacked");
    let t = Instant::now();
    let rep = adapter.unpack_with(&p, out, &ctx).unwrap();
    let unpack_s = t.elapsed().as_secs_f64();
    eprintln!(
        "unpack (one pass, {} files): {unpack_s:.2?}s   [archive {size_mb:.0} MiB]",
        rep.files
    );

    // GUI browsing: list once, then preview every entry via read_entry.
    let t = Instant::now();
    let entries = adapter.list(&p, &ctx).unwrap();
    let list_s = t.elapsed().as_secs_f64();
    let mut read_s = 0.0f64;
    for e in &entries {
        let t = Instant::now();
        let bytes = adapter.read_entry(&p, e, &ctx).unwrap();
        read_s += t.elapsed().as_secs_f64();
        assert!(!bytes.is_empty());
    }
    eprintln!(
        "list(): {list_s:.3?}s  +  read_entry() x {}: {read_s:.2?}s  \
         (per call avg: {:.0} ms)",
        entries.len(),
        read_s / entries.len() as f64 * 1000.0
    );
    eprintln!(
        "GUI browse of {} entries = {:.1}x the cost of one full unpack",
        entries.len(),
        (list_s + read_s) / unpack_s.max(1e-9)
    );

    // The handle path: one open (parse once), O(entry) reads afterwards.
    let t = Instant::now();
    let handle = adapter.open(&p, &ctx).unwrap();
    let open_s = t.elapsed().as_secs_f64();
    assert_eq!(handle.len(), entries.len());
    let mut handle_read_s = 0.0f64;
    for i in 0..handle.len() {
        let t = Instant::now();
        let bytes = handle.read_entry(i).unwrap();
        handle_read_s += t.elapsed().as_secs_f64();
        assert!(!bytes.is_empty());
    }
    eprintln!(
        "open(): {open_s:.3?}s  +  handle.read_entry() x {}: {handle_read_s:.2?}s           (per call avg: {:.2} ms)",
        handle.len(),
        handle_read_s / handle.len() as f64 * 1000.0
    );
    eprintln!(
        "handle browse = {:.1}x one full unpack (one-shot path was {:.1}x)",
        (open_s + handle_read_s) / unpack_s.max(1e-9),
        (list_s + read_s) / unpack_s.max(1e-9)
    );
}
