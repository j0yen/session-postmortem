//! End-to-end acceptance tests (PRD §4, AC1–AC8).
//!
//! Each test drives the built `session-postmortem` binary against the committed
//! fixtures under `tests/fixtures/`, pointing the shell-out signals at fixture
//! stub bins (`SESSION_POSTMORTEM_{PROVQ,RECALL}_BIN`) and the memlog/ctrace
//! dirs via CLI flags, so the brief is deterministic on any machine.
//!
//! AC9 (real session end-to-end) gates on upstream PRDs #1–#4 shipping and is a
//! live-only checkpoint; AC10 (README + CHANGELOG) is verified by file presence
//! in the repo, not here.
//!
//! These are read-only acceptance artifacts: the implementation under `src/`
//! must satisfy them, not the reverse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::missing_const_for_fn,
    clippy::too_many_lines
)]

use std::path::PathBuf;
use std::process::{Command, Output};

/// Canonical session id of the primary fixture.
const DEADBEEF: &str = "deadbeefdeadbeefdeadbeefdeadbeef";

/// Path to the built binary under test.
fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_session-postmortem"))
}

/// Path to `tests/fixtures/<rest>`.
fn fixture(rest: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(rest)
}

/// Run the binary against the `session-deadbeef` fixture with the stub bins and
/// fixture dirs wired in, plus any `extra` CLI args.
fn run_deadbeef(extra: &[&str]) -> Output {
    let base = fixture("session-deadbeef");
    let mut cmd = Command::new(bin());
    cmd.env("SESSION_POSTMORTEM_PROVQ_BIN", base.join("stubs/provq"))
        .env("SESSION_POSTMORTEM_RECALL_BIN", base.join("stubs/recall"))
        .arg(DEADBEEF)
        .arg("--memlog-dir")
        .arg(base.join("memlog"))
        .arg("--ctrace-dir")
        .arg(base.join("ctrace"))
        .args(extra);
    cmd.output().expect("spawn session-postmortem")
}

/// Stdout of `out` as UTF-8.
fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("utf-8 stdout")
}

// ---- AC1 --------------------------------------------------------------------

#[test]
fn ac1_version_matches_crate() {
    let out = Command::new(bin()).arg("--version").output().expect("spawn");
    assert!(out.status.success(), "--version exit: {:?}", out.status);
    let text = stdout(&out);
    assert!(
        text.contains(env!("CARGO_PKG_VERSION")),
        "version output {text:?} lacks crate version {}",
        env!("CARGO_PKG_VERSION")
    );
}

// ---- AC2 --------------------------------------------------------------------

#[test]
fn ac2_markdown_matches_golden() {
    let out = run_deadbeef(&["--format", "markdown"]);
    assert!(out.status.success(), "markdown exit: {:?}", out.status);
    let golden = std::fs::read_to_string(fixture("session-deadbeef/golden.md")).expect("golden");
    assert_eq!(stdout(&out), golden, "markdown brief drifted from golden.md");
}

// ---- AC3 --------------------------------------------------------------------

#[test]
fn ac3_json_validates_and_round_trips() {
    let out = run_deadbeef(&["--format", "json"]);
    assert!(out.status.success(), "json exit: {:?}", out.status);
    let text = stdout(&out);

    // Round-trips through a JSON parser cleanly (the `jq` of AC3).
    let value: serde_json::Value = serde_json::from_str(&text).expect("parse json");
    let reserialized = serde_json::to_string(&value).expect("reserialize");
    let back: serde_json::Value = serde_json::from_str(&reserialized).expect("reparse");
    assert_eq!(value, back, "json did not round-trip");

    // Validates against the committed schema's `required` set + top-level type.
    let obj = value.as_object().expect("json object");
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(schema_path()).expect("schema"))
            .expect("parse schema");
    for key in schema["required"].as_array().expect("required array") {
        let key = key.as_str().expect("required key string");
        assert!(obj.contains_key(key), "json missing required key {key:?}");
    }
    assert_eq!(obj["session_id"], serde_json::json!(DEADBEEF));
}

/// Path to the committed brief schema.
fn schema_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("schemas/brief.schema.json")
}

// ---- AC4 --------------------------------------------------------------------

#[test]
fn ac4_brief_is_compact() {
    let out = run_deadbeef(&["--format", "brief"]);
    assert!(out.status.success(), "brief exit: {:?}", out.status);
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert!(lines.len() <= 10, "brief has {} lines (>10)", lines.len());
    for line in &lines {
        assert!(line.chars().count() <= 120, "brief line too wide: {line:?}");
    }
    let first = lines[0];
    assert!(first.contains("deadbeef"), "missing id: {first:?}");
    assert!(first.contains("/build"), "missing intent: {first:?}");
    assert!(first.contains("40m 0s"), "missing duration: {first:?}");
    assert!(text.contains("exit: clean"), "missing exit line");
}

// ---- AC5 --------------------------------------------------------------------

#[test]
fn ac5_missing_signal_renders_no_data() {
    // Point ctrace at a directory with no ndjson logs: the section is requested
    // but empty, so it renders `(no data)` rather than panicking or vanishing.
    let empty = tempfile::tempdir().expect("tempdir");
    let base = fixture("session-deadbeef");
    let out = Command::new(bin())
        .env("SESSION_POSTMORTEM_PROVQ_BIN", base.join("stubs/provq"))
        .env("SESSION_POSTMORTEM_RECALL_BIN", base.join("stubs/recall"))
        .arg(DEADBEEF)
        .arg("--memlog-dir")
        .arg(base.join("memlog"))
        .arg("--ctrace-dir")
        .arg(empty.path())
        .output()
        .expect("spawn");
    assert!(out.status.success(), "exit: {:?}", out.status);
    let text = stdout(&out);
    assert!(
        text.contains("## Execve top (ctrace)\n(no data)"),
        "absent ctrace did not render (no data):\n{text}"
    );
}

// ---- AC6 --------------------------------------------------------------------

#[test]
fn ac6_latest_and_last_died() {
    // Copy the multi fixture into a tempdir and stamp deterministic mtimes:
    // aaaa newest, bbbb (no end marker) is the unclean one.
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path().join("memlog");
    let src = fixture("multi/memlog");
    let status = Command::new("cp").arg("-r").arg(&src).arg(&root).status().expect("cp");
    assert!(status.success(), "cp fixture");

    let stamp = |name: &str, when: &str| {
        let status = Command::new("touch")
            .arg("-d")
            .arg(when)
            .arg(root.join(name))
            .status()
            .expect("touch");
        assert!(status.success(), "touch {name}");
    };
    stamp("cccccccccccccccccccccccccccccccc", "2021-01-01 00:01:00");
    stamp("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "2021-01-01 00:02:00");
    stamp("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "2021-01-01 00:03:00");

    let resolve = |alias: &str| {
        let out = Command::new(bin())
            .arg(alias)
            .arg("--memlog-dir")
            .arg(&root)
            .arg("--format")
            .arg("brief")
            .output()
            .expect("spawn");
        assert!(out.status.success(), "{alias} exit: {:?}", out.status);
        stdout(&out)
    };

    assert!(resolve("latest").contains("aaaaaaaa"), "latest should pick newest-mtime aaaa");
    let died = resolve("last-died");
    assert!(died.contains("bbbbbbbb"), "last-died should pick marker-less bbbb: {died}");
}

// ---- AC7 --------------------------------------------------------------------

#[test]
fn ac7_out_writes_file_0644_and_empty_stdout() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("p.md");
    let out = run_deadbeef(&["--out", path.to_str().expect("utf-8 path")]);
    assert!(out.status.success(), "--out exit: {:?}", out.status);
    assert!(out.stdout.is_empty(), "stdout not empty on --out");
    let written = std::fs::read_to_string(&path).expect("read --out file");
    assert!(written.starts_with("# Session deadbeef"), "unexpected --out body");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o644, "--out file mode is {:o}", mode & 0o777);
    }
}

// ---- AC8 --------------------------------------------------------------------

#[test]
fn ac8_exclude_drops_sections() {
    let out = run_deadbeef(&["--exclude", "ctrace,memlog", "--format", "markdown"]);
    assert!(out.status.success(), "exclude exit: {:?}", out.status);
    let text = stdout(&out);
    // Kept: recall + provfs.
    assert!(text.contains("## Files written (provfs)"), "provfs section dropped");
    assert!(text.contains("## Memories written (recall)"), "recall section dropped");
    // Dropped entirely (excluded, not `(no data)`): memlog snapshots + ctrace.
    assert!(!text.contains("## Pre-compaction snapshots"), "memlog not excluded");
    assert!(!text.contains("## Execve top"), "ctrace execve not excluded");
    assert!(!text.contains("## Outbound"), "ctrace outbound not excluded");
}

// ---- AC9 --------------------------------------------------------------------

/// AC9 (real session end-to-end) gates on the upstream `continuity` fleet
/// shipping (agentns-claude, provq, memlog-witness, recall-session-stamp). It is
/// a post-boot live checkpoint, not a fixture test, so it is `#[ignore]`d here
/// until the live substrate exists. Run with `cargo test -- --ignored ac9` on a
/// booted wintermute kernel once those PRDs land.
#[test]
#[ignore = "AC9 is a live end-to-end check; gates on upstream continuity fleet (agentns/provq/memlog-witness/recall-session-stamp)"]
fn ac9_real_session_end_to_end() {
    // Intentionally empty: the live harness is the user's post-boot step.
    // Keeping the test compiled (not deleted) documents the deferred AC and
    // gives a stable name to invoke once the substrate ships.
}

// ---- AC10 -------------------------------------------------------------------

/// AC10 — README documents the subcommands with examples; CHANGELOG has a
/// v0.1.0 entry. Verified by file presence + a content spot-check rather than
/// by behavior.
#[test]
fn ac10_readme_and_changelog_present() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md present");
    assert!(readme.contains("--format"), "README missing --format docs");
    assert!(readme.contains("session-postmortem latest"), "README missing usage example");
    assert!(readme.contains("## Install"), "README missing Install section");

    let changelog =
        std::fs::read_to_string(root.join("CHANGELOG.md")).expect("CHANGELOG.md present");
    assert!(changelog.contains("v0.1.0"), "CHANGELOG missing v0.1.0 entry");
}
