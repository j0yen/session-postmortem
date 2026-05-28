//! session-postmortem — CLI entrypoint.
//!
//! v0.1 iter-2: argv parsing via clap + session-id alias resolution, then a
//! [`collect`] of the on-disk signals into a [`Brief`] rendered to markdown,
//! JSON, or a one-screen digest. The shell-out signals (provfs/recall/ctrace)
//! land in iter-3; until then they render `(no data)`.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use session_postmortem::collect::{collect, CollectOptions};
use session_postmortem::render;
use session_postmortem::resolve::{resolve, ResolveContext};

/// Brief output format.
#[derive(Debug, Clone, ValueEnum)]
enum Format {
    /// One-page markdown brief (default).
    Markdown,
    /// Single JSON object for downstream tools.
    Json,
    /// Up to ten lines suitable for skill scripts.
    Brief,
}

/// session-postmortem CLI.
#[derive(Debug, Parser)]
#[command(name = "session-postmortem", version, about = "Per-session forensic brief.")]
struct Cli {
    /// Canonical hex id, ≥8-char prefix, or alias (`current`, `latest`, `last-died`).
    session_id: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Markdown)]
    format: Format,
    /// Write the brief to this path instead of stdout.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Override the ctrace ndjson directory.
    #[arg(long)]
    ctrace_dir: Option<PathBuf>,
    /// Override the memlog root.
    #[arg(long)]
    memlog_dir: Option<PathBuf>,
    /// Comma-separated signals to include; default = all.
    #[arg(long, value_delimiter = ',')]
    include: Vec<String>,
    /// Comma-separated signals to exclude.
    #[arg(long, value_delimiter = ',')]
    exclude: Vec<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut ctx = ResolveContext::from_env();
    if let Some(dir) = &cli.memlog_dir {
        ctx.memlog_dir.clone_from(dir);
    }
    let canonical = match resolve(&cli.session_id, &ctx) {
        Ok(id) => id,
        Err(e) => {
            let _ = writeln!(io::stderr(), "session-postmortem: {e}");
            return ExitCode::from(2);
        }
    };

    let opts = CollectOptions {
        memlog_dir: ctx.memlog_dir,
        include: cli.include,
        exclude: cli.exclude,
    };
    let brief = collect(&canonical, &opts);

    let rendered = match cli.format {
        Format::Markdown => render::markdown(&brief),
        Format::Brief => render::brief(&brief),
        Format::Json => match serde_json::to_string_pretty(&render::json(&brief)) {
            Ok(s) => format!("{s}\n"),
            Err(e) => {
                let _ = writeln!(io::stderr(), "session-postmortem: serialize: {e}");
                return ExitCode::from(2);
            }
        },
    };

    match &cli.out {
        Some(path) => {
            if let Err(e) = write_out(path, rendered.as_bytes()) {
                let _ = writeln!(io::stderr(), "session-postmortem: write {path:?}: {e}");
                return ExitCode::from(2);
            }
        }
        None => {
            if let Err(e) = io::stdout().write_all(rendered.as_bytes()) {
                let _ = writeln!(io::stderr(), "session-postmortem: write: {e}");
                return ExitCode::from(2);
            }
        }
    }
    ExitCode::SUCCESS
}

/// Write `bytes` to `path` with mode 0644 (AC7), truncating any existing file.
fn write_out(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}
