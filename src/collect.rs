//! Assembling a [`Brief`] from the on-disk signals.
//!
//! iter-3 wires all four signals:
//!   * memlog — read directly from `<memlog_dir>/<id>/snap-*.json`;
//!   * provfs — shell out to `provq scan <root> --session <id> --format paths`,
//!     grouped by parent directory;
//!   * recall — shell out to `recall list --session <id> --format json`;
//!   * ctrace — read `*.ndjson` session logs under the ctrace dir, counting
//!     execve events by program and connect events by host.
//!
//! Every signal is best-effort: a missing memlog directory, an unreadable
//! file, a subprocess that fails or is absent, or a malformed line is skipped
//! rather than fatal, so a session with partial evidence still produces a
//! brief. A requested-but-empty signal renders `(no data)`; a signal dropped
//! via `--include`/`--exclude` is omitted.
//!
//! The binary paths and ctrace directory are overridable via the environment
//! (`SESSION_POSTMORTEM_PROVQ_BIN`, `SESSION_POSTMORTEM_RECALL_BIN`,
//! `SESSION_POSTMORTEM_CTRACE_DIR`) so tests can point them at fixture stubs.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::join::{Brief, ExecCount, Exit, FileGroup, HostCount, Memory, Section, Signal, Snapshot};

/// How many groups/rows each shell-out signal renders at most.
const TOP_N: usize = 10;

/// Inputs to [`collect`].
#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Root memlog directory; the session's snapshots live in `<dir>/<id>/`.
    pub memlog_dir: PathBuf,
    /// Signals to include; empty means "all".
    pub include: Vec<String>,
    /// Signals to exclude; takes precedence over `include`.
    pub exclude: Vec<String>,
    /// `provq` binary for the provfs signal; falls back to `provq` on `PATH`.
    pub provq_bin: Option<PathBuf>,
    /// `recall` binary for the recall signal; falls back to `recall` on `PATH`.
    pub recall_bin: Option<PathBuf>,
    /// Directory of ctrace `*.ndjson` logs; falls back to
    /// `~/.cache/ctrace/sessions`.
    pub ctrace_dir: Option<PathBuf>,
    /// Filesystem root passed to `provq scan <root>`; defaults to `$HOME`.
    pub scan_root: PathBuf,
}

impl CollectOptions {
    /// Build options from the process environment, layering a CLI ctrace-dir
    /// override on top of `SESSION_POSTMORTEM_CTRACE_DIR`.
    ///
    /// `memlog_dir`, `include`, and `exclude` are resolved by the caller (they
    /// already fold in their own CLI flags) and passed through unchanged.
    #[must_use]
    pub fn from_env(
        memlog_dir: PathBuf,
        include: Vec<String>,
        exclude: Vec<String>,
        ctrace_dir_cli: Option<PathBuf>,
    ) -> Self {
        let scan_root = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
        Self {
            memlog_dir,
            include,
            exclude,
            provq_bin: env_path("SESSION_POSTMORTEM_PROVQ_BIN"),
            recall_bin: env_path("SESSION_POSTMORTEM_RECALL_BIN"),
            ctrace_dir: ctrace_dir_cli.or_else(|| env_path("SESSION_POSTMORTEM_CTRACE_DIR")),
            scan_root,
        }
    }

    /// Whether `signal` should be rendered given the include/exclude filters.
    #[must_use]
    fn includes(&self, signal: Signal) -> bool {
        let name = signal.name();
        let in_include = self.include.is_empty()
            || self.include.iter().any(|s| s.eq_ignore_ascii_case(name));
        let in_exclude = self.exclude.iter().any(|s| s.eq_ignore_ascii_case(name));
        in_include && !in_exclude
    }
}

/// Read a non-empty environment value as a path.
fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from)
}

/// Build a [`Brief`] for `session_id` from the signals reachable on disk.
#[must_use]
pub fn collect(session_id: &str, opts: &CollectOptions) -> Brief {
    let session_dir = opts.memlog_dir.join(session_id);

    let snapshots = read_snapshots(&session_dir);
    let (start, end) = time_span(&snapshots);
    let exit = read_exit(&session_dir);

    let snapshots_sec = present_or_absent(opts.includes(Signal::Memlog), snapshots);
    let files = if opts.includes(Signal::Provfs) {
        collect_provfs(session_id, opts)
    } else {
        Section::Excluded
    };
    let memories = if opts.includes(Signal::Recall) {
        collect_recall(session_id, opts)
    } else {
        Section::Excluded
    };
    let (execve, connects) = if opts.includes(Signal::Ctrace) {
        collect_ctrace(session_id, opts)
    } else {
        (Section::Excluded, Section::Excluded)
    };
    // Counters are best-effort and gate on a live session pid or a persisted
    // memlog snapshot (a memlog-witness deliverable); v0.1 renders `(no data)`.
    let counters = Section::Absent;

    Brief {
        session_id: session_id.to_owned(),
        intent: read_intent(&session_dir),
        start,
        end,
        exit,
        counters,
        snapshots: snapshots_sec,
        files,
        memories,
        execve,
        connects,
        notable: Vec::new(),
    }
}

/// `Present(data)` when included and non-empty, `Absent` when included-but-empty.
fn present_or_absent(included: bool, data: Vec<Snapshot>) -> Section<Vec<Snapshot>> {
    if !included {
        Section::Excluded
    } else if data.is_empty() {
        Section::Absent
    } else {
        Section::Present(data)
    }
}

// ---- provfs (provq) ---------------------------------------------------------

/// Shell out to `provq scan <root> --session <id> --format paths` and group the
/// returned paths by parent directory.
fn collect_provfs(id: &str, opts: &CollectOptions) -> Section<Vec<FileGroup>> {
    let bin = opts.provq_bin.clone().unwrap_or_else(|| PathBuf::from("provq"));
    let Some(text) = run_capture(
        &bin,
        &[
            OsStr::new("scan"),
            opts.scan_root.as_os_str(),
            OsStr::new("--session"),
            OsStr::new(id),
            OsStr::new("--format"),
            OsStr::new("paths"),
        ],
    ) else {
        return Section::Absent;
    };
    let groups = group_paths(&text);
    if groups.is_empty() {
        Section::Absent
    } else {
        Section::Present(groups)
    }
}

/// Group newline-separated paths by parent directory, most-files-first.
fn group_paths(text: &str) -> Vec<FileGroup> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for line in text.lines() {
        let path = line.trim();
        if path.is_empty() {
            continue;
        }
        let dir = Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| path.to_owned(), |d| format!("{}/", d.display()));
        *counts.entry(dir).or_insert(0) += 1;
    }
    let mut groups: Vec<FileGroup> = counts
        .into_iter()
        .map(|(path, count)| FileGroup { count, path })
        .collect();
    groups.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.path.cmp(&b.path)));
    groups.truncate(TOP_N);
    groups
}

// ---- recall -----------------------------------------------------------------

/// Shell out to `recall list --session <id> --format json` and parse memories.
fn collect_recall(id: &str, opts: &CollectOptions) -> Section<Vec<Memory>> {
    let bin = opts.recall_bin.clone().unwrap_or_else(|| PathBuf::from("recall"));
    let Some(text) = run_capture(
        &bin,
        &[
            OsStr::new("list"),
            OsStr::new("--session"),
            OsStr::new(id),
            OsStr::new("--format"),
            OsStr::new("json"),
        ],
    ) else {
        return Section::Absent;
    };
    let memories = parse_memories(&text);
    if memories.is_empty() {
        Section::Absent
    } else {
        Section::Present(memories)
    }
}

/// Parse `recall --format json` output, accepting either a bare array or an
/// object wrapping the array under a common key.
fn parse_memories(text: &str) -> Vec<Memory> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let array = value.as_array().cloned().unwrap_or_else(|| {
        ["memories", "results", "items", "data"]
            .iter()
            .find_map(|k| value.get(*k).and_then(|v| v.as_array()).cloned())
            .unwrap_or_default()
    });
    array.iter().filter_map(memory_from_value).collect()
}

/// Extract a [`Memory`] from one recall record, defensively across field names.
fn memory_from_value(value: &serde_json::Value) -> Option<Memory> {
    let name = first_str(value, &["name", "slug", "id", "title"])?;
    let kind = first_str(value, &["kind", "type", "memory_type"])
        .unwrap_or_else(|| "memory".to_owned());
    Some(Memory { name, kind })
}

// ---- ctrace -----------------------------------------------------------------

/// Coarse classification of a ctrace event line.
enum EventKind {
    /// A process-exec event.
    Execve,
    /// An outbound-connect event.
    Connect,
    /// Anything else (ignored).
    Other,
}

/// Read `*.ndjson` logs under the ctrace dir and tally execve + connect events
/// for `id`. A file whose stem contains the session id contributes all of its
/// lines; otherwise only lines carrying a matching session id are counted.
fn collect_ctrace(
    id: &str,
    opts: &CollectOptions,
) -> (Section<Vec<ExecCount>>, Section<Vec<HostCount>>) {
    let dir = opts.ctrace_dir.clone().unwrap_or_else(default_ctrace_dir);
    let Ok(read) = fs::read_dir(&dir) else {
        return (Section::Absent, Section::Absent);
    };
    let mut execs: BTreeMap<String, u64> = BTreeMap::new();
    let mut hosts: BTreeMap<String, u64> = BTreeMap::new();
    for entry in read.flatten() {
        let path = entry.path();
        if path.extension().and_then(OsStr::to_str) != Some("ndjson") {
            continue;
        }
        let name_matches = path
            .file_stem()
            .and_then(OsStr::to_str)
            .is_some_and(|stem| stem.contains(id));
        let Ok(contents) = fs::read_to_string(&path) else {
            continue;
        };
        for line in contents.lines() {
            let Ok(event) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if !name_matches && !event_matches_session(&event, id) {
                continue;
            }
            match event_kind(&event) {
                EventKind::Execve => {
                    if let Some(program) = exec_program(&event) {
                        *execs.entry(program).or_insert(0) += 1;
                    }
                }
                EventKind::Connect => {
                    if let Some(host) = connect_host(&event) {
                        *hosts.entry(host).or_insert(0) += 1;
                    }
                }
                EventKind::Other => {}
            }
        }
    }
    (top_execs(execs), top_hosts(hosts))
}

/// Default ctrace session-log directory under `$HOME`.
fn default_ctrace_dir() -> PathBuf {
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    home.join(".cache").join("ctrace").join("sessions")
}

/// Whether an event line carries `id` in a session-id field.
fn event_matches_session(event: &serde_json::Value, id: &str) -> bool {
    first_str(event, &["session_id", "sid", "session"]).as_deref() == Some(id)
}

/// Classify an event by its `type`/`event`/`kind` field.
fn event_kind(event: &serde_json::Value) -> EventKind {
    let Some(tag) = first_str(event, &["type", "event", "kind"]) else {
        return EventKind::Other;
    };
    let tag = tag.to_ascii_lowercase();
    if tag.contains("exec") {
        EventKind::Execve
    } else if tag.contains("connect") {
        EventKind::Connect
    } else {
        EventKind::Other
    }
}

/// Program basename for an execve event.
fn exec_program(event: &serde_json::Value) -> Option<String> {
    if let Some(comm) = first_str(event, &["comm", "prog", "program"]) {
        return Some(comm);
    }
    first_str(event, &["filename", "argv0", "exe", "path"]).map(|p| basename(&p))
}

/// Destination host for a connect event.
fn connect_host(event: &serde_json::Value) -> Option<String> {
    first_str(event, &["host", "daddr", "dest", "addr", "dst"])
}

/// Last path component of `s`, or `s` itself when it has none.
fn basename(s: &str) -> String {
    Path::new(s)
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or(s)
        .to_owned()
}

/// Sort an execve tally into a top-N section (count desc, then name asc).
fn top_execs(map: BTreeMap<String, u64>) -> Section<Vec<ExecCount>> {
    if map.is_empty() {
        return Section::Absent;
    }
    let mut rows: Vec<ExecCount> = map
        .into_iter()
        .map(|(program, count)| ExecCount { program, count })
        .collect();
    rows.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.program.cmp(&b.program)));
    rows.truncate(TOP_N);
    Section::Present(rows)
}

/// Sort a connect tally into a top-N section (connects desc, then host asc).
fn top_hosts(map: BTreeMap<String, u64>) -> Section<Vec<HostCount>> {
    if map.is_empty() {
        return Section::Absent;
    }
    let mut rows: Vec<HostCount> = map
        .into_iter()
        .map(|(host, connects)| HostCount { host, connects })
        .collect();
    rows.sort_by(|a, b| b.connects.cmp(&a.connects).then_with(|| a.host.cmp(&b.host)));
    rows.truncate(TOP_N);
    Section::Present(rows)
}

// ---- subprocess + memlog helpers --------------------------------------------

/// Run `bin args...`, returning stdout as a string on a zero exit, else `None`.
fn run_capture(bin: &Path, args: &[&OsStr]) -> Option<String> {
    let output = Command::new(bin).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Read and parse `snap-*.json` from a session directory, sorted by filename.
fn read_snapshots(session_dir: &Path) -> Vec<Snapshot> {
    let Ok(read) = fs::read_dir(session_dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in read.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("snap-") && name.ends_with(".json") {
            files.push(entry.path());
        }
    }
    files.sort();
    files.iter().filter_map(|p| parse_snapshot(p)).collect()
}

/// Parse one snapshot file; `None` on read/parse failure.
fn parse_snapshot(path: &Path) -> Option<Snapshot> {
    let id = path.file_stem()?.to_string_lossy().into_owned();
    let contents = fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&contents).ok()?;

    let at = first_i64(&value, &["at", "ts", "timestamp"]).map(normalize_epoch);
    let tokens = first_u64(&value, &["tokens", "token_count"]);
    let note = first_str(&value, &["note", "label", "description"]).unwrap_or_default();
    Some(Snapshot { id, at, tokens, note })
}

/// Derive the session time span from snapshot timestamps.
fn time_span(snaps: &[Snapshot]) -> (Option<i64>, Option<i64>) {
    let times: Vec<i64> = snaps.iter().filter_map(|s| s.at).collect();
    (times.iter().min().copied(), times.iter().max().copied())
}

/// Exit disposition from clean-exit / session-end markers.
fn read_exit(session_dir: &Path) -> Exit {
    if !session_dir.exists() {
        return Exit::Unknown;
    }
    if session_dir.join("clean-exit").exists() || session_dir.join("session-end").exists() {
        Exit::Clean
    } else {
        Exit::Unclean
    }
}

/// Best-effort intent tag from an `intent` text file in the session dir.
fn read_intent(session_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(session_dir.join("intent")).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Treat values at or above the millisecond threshold as epoch-ms and divide.
const fn normalize_epoch(n: i64) -> i64 {
    const MS_THRESHOLD: i64 = 1_000_000_000_000;
    if n >= MS_THRESHOLD {
        n / 1000
    } else {
        n
    }
}

fn first_i64(value: &serde_json::Value, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|k| value.get(*k).and_then(serde_json::Value::as_i64))
}

fn first_u64(value: &serde_json::Value, keys: &[&str]) -> Option<u64> {
    keys.iter().find_map(|k| value.get(*k).and_then(serde_json::Value::as_u64))
}

fn first_str(value: &serde_json::Value, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| value.get(*k).and_then(serde_json::Value::as_str))
        .map(ToOwned::to_owned)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::{collect, group_paths, parse_memories, CollectOptions};
    use crate::join::{Exit, Section};
    use std::fs;
    use std::path::PathBuf;

    /// Options whose shell-out signals are deterministically unavailable, so a
    /// unit test exercises only the memlog path.
    fn opts(dir: PathBuf) -> CollectOptions {
        CollectOptions {
            memlog_dir: dir,
            include: Vec::new(),
            exclude: Vec::new(),
            provq_bin: Some(PathBuf::from("/nonexistent/provq")),
            recall_bin: Some(PathBuf::from("/nonexistent/recall")),
            ctrace_dir: Some(PathBuf::from("/nonexistent/ctrace")),
            scan_root: PathBuf::from("/"),
        }
    }

    #[test]
    fn reads_snapshots_and_span_and_exit() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let id = "deadbeefdeadbeefdeadbeefdeadbeef";
        let sdir = tmp.path().join(id);
        fs::create_dir_all(&sdir).expect("mkdir");
        fs::write(
            sdir.join("snap-00001.json"),
            r#"{"ts": 1609459260, "tokens": 1923, "note": "second"}"#,
        )
        .expect("w1");
        fs::write(
            sdir.join("snap-00000.json"),
            r#"{"ts": 1609459200, "tokens": 1842, "note": "first"}"#,
        )
        .expect("w0");
        fs::write(sdir.join("session-end"), "ok").expect("marker");
        fs::write(sdir.join("intent"), "/build\n").expect("intent");

        let b = collect(id, &opts(tmp.path().to_path_buf()));
        assert_eq!(b.intent.as_deref(), Some("/build"));
        assert_eq!(b.start, Some(1_609_459_200));
        assert_eq!(b.end, Some(1_609_459_260));
        assert_eq!(b.exit, Exit::Clean);
        match &b.snapshots {
            Section::Present(v) => {
                assert_eq!(v.len(), 2);
                assert_eq!(v[0].id, "snap-00000");
                assert_eq!(v[0].note, "first");
            }
            other => panic!("expected present snapshots, got {other:?}"),
        }
        // shell-out signals point at nonexistent bins/dirs → requested but absent
        assert_eq!(b.files, Section::Absent);
        assert_eq!(b.memories, Section::Absent);
        assert_eq!(b.execve, Section::Absent);
        assert_eq!(b.connects, Section::Absent);
    }

    #[test]
    fn ms_timestamps_normalized_to_seconds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sdir = tmp.path().join(id);
        fs::create_dir_all(&sdir).expect("mkdir");
        fs::write(sdir.join("snap-0.json"), r#"{"at": 1609459200000}"#).expect("w");
        let b = collect(id, &opts(tmp.path().to_path_buf()));
        assert_eq!(b.start, Some(1_609_459_200));
    }

    #[test]
    fn missing_session_is_graceful() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let b = collect("ffffffffffffffffffffffffffffffff", &opts(tmp.path().to_path_buf()));
        assert_eq!(b.exit, Exit::Unknown);
        assert_eq!(b.snapshots, Section::Absent);
        assert!(b.start.is_none());
    }

    #[test]
    fn exclude_drops_section_to_excluded() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut o = opts(tmp.path().to_path_buf());
        o.exclude = vec!["ctrace".to_owned(), "memlog".to_owned()];
        let b = collect("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", &o);
        assert_eq!(b.execve, Section::Excluded);
        assert_eq!(b.connects, Section::Excluded);
        assert_eq!(b.snapshots, Section::Excluded);
        assert_eq!(b.files, Section::Absent);
        assert_eq!(b.memories, Section::Absent);
    }

    #[test]
    fn include_whitelists() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut o = opts(tmp.path().to_path_buf());
        o.include = vec!["recall".to_owned()];
        let b = collect("cccccccccccccccccccccccccccccccc", &o);
        assert_eq!(b.memories, Section::Absent); // included
        assert_eq!(b.files, Section::Excluded); // not in include set
        assert_eq!(b.snapshots, Section::Excluded);
        assert_eq!(b.execve, Section::Excluded);
    }

    #[test]
    fn group_paths_buckets_by_parent_dir() {
        let text = "/a/b/one.rs\n/a/b/two.rs\n/a/c.toml\n\n";
        let groups = group_paths(text);
        assert_eq!(groups.len(), 2);
        // most-files-first: /a/b/ (2) before /a/ (1)
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].path, "/a/b/");
        assert_eq!(groups[1].count, 1);
        assert_eq!(groups[1].path, "/a/");
    }

    #[test]
    fn parse_memories_accepts_array_and_wrapped() {
        let arr = r#"[{"name":"m1","kind":"reflective"},{"slug":"m2"}]"#;
        let m = parse_memories(arr);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].name, "m1");
        assert_eq!(m[0].kind, "reflective");
        assert_eq!(m[1].name, "m2");
        assert_eq!(m[1].kind, "memory"); // default kind

        let wrapped = r#"{"memories":[{"name":"only","type":"semantic"}]}"#;
        let m = parse_memories(wrapped);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].kind, "semantic");
    }
}
