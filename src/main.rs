//! session-postmortem — CLI entrypoint.
//!
//! v0.1 iter-1: argv parsing via clap + session-id alias resolution.
//! Source readers (memlog/provfs/recall/ctrace) and renderers
//! (markdown/json/brief) land in later iterations.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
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
    // iter-1 stub output: surface the parsed argv so downstream iterations can be
    // diffed against this baseline. Replaced once Brief assembly lands.
    let mut out: Box<dyn Write> = match &cli.out {
        Some(path) => match std::fs::File::create(path) {
            Ok(f) => Box::new(f),
            Err(e) => {
                let _ = writeln!(io::stderr(), "session-postmortem: open {path:?}: {e}");
                return ExitCode::from(2);
            }
        },
        None => Box::new(io::stdout()),
    };
    let format_label = match cli.format {
        Format::Markdown => "markdown",
        Format::Json => "json",
        Format::Brief => "brief",
    };
    if let Err(e) = writeln!(
        out,
        "(iter-1 stub) session={canonical} format={format_label} \
         ctrace_dir={ctrace:?} memlog_dir={memlog:?} \
         include={include:?} exclude={exclude:?}",
        ctrace = cli.ctrace_dir,
        memlog = ctx.memlog_dir,
        include = cli.include,
        exclude = cli.exclude,
    ) {
        let _ = writeln!(io::stderr(), "session-postmortem: write: {e}");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
