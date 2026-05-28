//! Assembling a [`Brief`] from the on-disk signals.
//!
//! iter-2 reads the memlog signal directly from
//! `<memlog_dir>/<session-id>/snap-*.json` and derives the session's time
//! span and exit disposition from that directory. The shell-out signals
//! (provfs via `provq`, recall via `recall`, ctrace) are not yet wired: when
//! requested they render `(no data)`; when dropped via `--include`/`--exclude`
//! they are omitted. Wiring those subprocesses (and their fixture stubs) is
//! iter-3.
//!
//! Collection is best-effort: a missing memlog directory, an unreadable file,
//! or a malformed snapshot is skipped rather than fatal, so a session with
//! partial evidence still produces a brief.

use std::fs;
use std::path::{Path, PathBuf};

use crate::join::{Brief, Exit, Section, Signal, Snapshot};

/// Inputs to [`collect`].
#[derive(Debug, Clone)]
pub struct CollectOptions {
    /// Root memlog directory; the session's snapshots live in `<dir>/<id>/`.
    pub memlog_dir: PathBuf,
    /// Signals to include; empty means "all".
    pub include: Vec<String>,
    /// Signals to exclude; takes precedence over `include`.
    pub exclude: Vec<String>,
}

impl CollectOptions {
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

/// Build a [`Brief`] for `session_id` from the signals reachable on disk.
#[must_use]
pub fn collect(session_id: &str, opts: &CollectOptions) -> Brief {
    let session_dir = opts.memlog_dir.join(session_id);

    let snapshots = read_snapshots(&session_dir);
    let (start, end) = time_span(&snapshots);
    let exit = read_exit(&session_dir);

    let snapshots_sec = present_or_absent(opts.includes(Signal::Memlog), snapshots);
    // provfs / recall / ctrace are not yet wired (iter-3); included → Absent.
    let files = empty_section(opts.includes(Signal::Provfs));
    let memories = empty_section(opts.includes(Signal::Recall));
    let execve = empty_section(opts.includes(Signal::Ctrace));
    let connects = empty_section(opts.includes(Signal::Ctrace));
    // Counters are not wired yet (iter-3 reads /proc/<pid>/agent_counters or a
    // persisted memlog snapshot); requested-but-unavailable renders `(no data)`.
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

/// `Present(data)` when included and non-empty, `Absent` when included-but-empty,
/// `Excluded` when filtered out.
fn present_or_absent(included: bool, data: Vec<Snapshot>) -> Section<Vec<Snapshot>> {
    if !included {
        Section::Excluded
    } else if data.is_empty() {
        Section::Absent
    } else {
        Section::Present(data)
    }
}

/// `Absent` when included, `Excluded` otherwise — for signals not yet wired.
const fn empty_section<T>(included: bool) -> Section<T> {
    if included {
        Section::Absent
    } else {
        Section::Excluded
    }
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
    use super::{collect, CollectOptions};
    use crate::join::{Exit, Section};
    use std::fs;

    const fn opts(dir: std::path::PathBuf) -> CollectOptions {
        CollectOptions { memlog_dir: dir, include: Vec::new(), exclude: Vec::new() }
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
                // sorted by filename: snap-00000 first
                assert_eq!(v[0].id, "snap-00000");
                assert_eq!(v[0].note, "first");
            }
            other => panic!("expected present snapshots, got {other:?}"),
        }
        // unwired signals are absent (requested by default), not excluded
        assert_eq!(b.files, Section::Absent);
        assert_eq!(b.execve, Section::Absent);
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
        // not excluded → absent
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
    }
}
