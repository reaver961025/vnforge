//! `vnforge` CLI: detect / unpack / extract-text / repack / convert.
//!
//! Subcommand shape follows the spec; flag naming mirrors akaibu_cli /
//! vntools-cli conventions (`--engine` to force an adapter, output dirs
//! defaulting next to the input).

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use vnforge_core::{entries_to_json, translations_from_json, EngineOptions, OpContext, Registry};
use vnforge_engines::default_registry;

#[derive(Parser)]
#[command(
    name = "vnforge",
    version,
    about = "Universal visual-novel archive unpack / text-extract / repack tool"
)]
struct Cli {
    /// Force an engine adapter instead of auto-detection.
    #[arg(long, global = true)]
    engine: Option<String>,
    /// Per-game key, repeatable: `--key VNFORGE_KIRIKIRI_CRYPT=hash`.
    /// Overrides/adds to the `VNFORGE_*` environment variables.
    #[arg(long = "key", value_name = "NAME=VALUE", value_parser = parse_key_pair, global = true)]
    key: Vec<(String, String)>,
    #[arg(long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

/// `--key NAME=VALUE` parser (clap renders the Err as an invalid-value
/// error, so the CLI never proceeds with a half-parsed key).
fn parse_key_pair(s: &str) -> Result<(String, String), String> {
    s.split_once('=')
        .map(|(k, v)| (k.trim().to_owned(), v.to_owned()))
        .ok_or_else(|| format!("expected NAME=VALUE, got `{s}`"))
}

/// One context for the whole invocation: a snapshot of the `VNFORGE_*`
/// environment (the historical CLI behavior) plus `--key` overrides, then
/// handed to the `*_with` methods. No later stage reads the environment.
fn context(keys: &[(String, String)]) -> OpContext {
    let mut options = EngineOptions::new();
    for (name, value) in keys {
        options = options.with(name, value);
    }
    OpContext {
        options,
        ..OpContext::ambient()
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Identify the engine of an archive.
    Detect { input: PathBuf },
    /// Unpack an archive into a directory.
    Unpack {
        input: PathBuf,
        /// Output directory (default: `<input-stem>_unpacked`).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Extract translatable text as normalized JSON.
    ExtractText {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Rebuild an archive applying a translations JSON.
    Repack {
        input: PathBuf,
        /// JSON file with translations ({"id": "text"} or entries array).
        #[arg(short, long)]
        translations: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// List archive contents.
    List { input: PathBuf },
}

fn registry() -> Registry {
    default_registry()
}

fn out_path(input: &Path, suffix: &str, forced: Option<&PathBuf>) -> PathBuf {
    forced.cloned().unwrap_or_else(|| {
        let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("out");
        input.with_file_name(format!("{stem}_{suffix}"))
    })
}

fn init_tracing(verbose: bool) {
    tracing_subscriber::fmt()
        .with_max_level(if verbose {
            tracing::Level::DEBUG
        } else {
            tracing::Level::WARN
        })
        .with_target(false)
        .init();
}

fn main() {
    let cli = Cli::parse();
    init_tracing(cli.verbose);
    let reg = registry();
    let code = match run(&reg, &cli) {
        Ok(msg) => {
            println!("{msg}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            2
        }
    };
    std::process::exit(code);
}

fn run(reg: &Registry, cli: &Cli) -> vnforge_core::Result<String> {
    let ctx = context(&cli.key);
    match &cli.cmd {
        Cmd::Detect { input } => {
            let det = reg.detect(input)?;
            Ok(format!(
                "{} (confidence {:.2})\n  - {}",
                det.engine,
                det.confidence,
                det.evidence.join("\n  - ")
            ))
        }
        Cmd::List { input } => {
            let _ = reg.resolve(input, cli.engine.as_deref())?;
            // The trait-level `list` API exists (used by the future GUI),
            // but the CLI output contract for this subcommand is the
            // detect + hint line, unchanged from the MVP.
            let det = reg.detect(input)?;
            Ok(format!(
                "engine {} — use `vnforge unpack {}` to extract",
                det.engine,
                input.display()
            ))
        }
        Cmd::Unpack { input, output } => {
            let adapter = reg.resolve(input, cli.engine.as_deref())?;
            let out = out_path(input, "unpacked", output.as_ref());
            let report = adapter.unpack_with(input, &out, &ctx)?;
            Ok(format!(
                "unpacked {} files ({}) → {}",
                report.files,
                format_bytes(report.total_bytes),
                out.display()
            ))
        }
        Cmd::ExtractText { input, output } => {
            let adapter = reg.resolve(input, cli.engine.as_deref())?;
            let entries = adapter.extract_text_with(input, &ctx)?;
            let json = entries_to_json(&entries);
            let out = out_path(input, "text.json", output.as_ref());
            std::fs::write(&out, json).map_err(|e| vnforge_core::VnforgeError::io(&out, e))?;
            Ok(format!(
                "extracted {} text entries → {}",
                entries.len(),
                out.display()
            ))
        }
        Cmd::Repack {
            input,
            translations,
            output,
        } => {
            let adapter = reg.resolve(input, cli.engine.as_deref())?;
            let map = translations_from_json(
                &std::fs::read_to_string(translations)
                    .map_err(|e| vnforge_core::VnforgeError::io(translations, e))?,
            )?;
            let out = out_path(input, "repacked", output.as_ref());
            adapter.repack_with(input, &map, &out, &ctx)?;
            Ok(format!("repacked → {}", out.display()))
        }
    }
}

fn format_bytes(n: u64) -> String {
    if n > 1 << 20 {
        format!("{:.1} MiB", n as f64 / (1 << 20) as f64)
    } else if n > 1 << 10 {
        format!("{:.1} KiB", n as f64 / (1 << 10) as f64)
    } else {
        format!("{n} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name)
    }

    #[test]
    fn detect_kirikiri() {
        let reg = registry();
        let det = reg.detect(&fixture("kirikiri.xp3")).unwrap();
        assert_eq!(det.engine, "kirikiri");
        assert_eq!(det.confidence, 1.0);
    }

    #[test]
    fn detect_renpy_and_yuris() {
        let reg = registry();
        assert_eq!(reg.detect(&fixture("renpy.rpa")).unwrap().engine, "renpy");
        assert_eq!(reg.detect(&fixture("yuris.ypf")).unwrap().engine, "yu-ris");
    }

    #[test]
    fn detect_rejects_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("plain.txt");
        std::fs::write(&p, b"just text").unwrap();
        let reg = registry();
        let err = reg.detect(&p).unwrap_err().to_string();
        assert!(err.contains("no engine"), "{err}");
    }

    #[test]
    fn full_workflow_via_run() {
        let reg = registry();
        let fx = fixture("kirikiri.xp3");
        let cli = Cli {
            engine: None,
            key: Vec::new(),
            verbose: false,
            cmd: Cmd::ExtractText {
                input: fx.clone(),
                output: Some(dir_of(&fx).join("out.json")),
            },
        };
        let msg = run(&reg, &cli).unwrap();
        assert!(msg.contains("text entries"));
    }

    fn dir_of(p: &Path) -> PathBuf {
        p.parent().unwrap().to_path_buf()
    }
}
