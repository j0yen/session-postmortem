//! Session-id alias resolution.
//!
//! The positional `<session-id>` argument may be:
//!   * a canonical 128-bit lowercase hex id (32 chars),
//!   * a hex prefix of length 8..32 (resolved against the memlog dir),
//!   * `current`  — uses [`ResolveContext::current_id`] populated from
//!     `SESSION_POSTMORTEM_CURRENT_ID` or `AGENTNS_SESSION_ID` at startup,
//!   * `latest`   — newest mtime subdir under the memlog dir,
//!   * `last-died`— newest mtime subdir without a `clean-exit` or `session-end` marker.

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Failures returned by [`resolve`].
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// Input is neither a known alias nor a hex id/prefix of valid length.
    #[error("not a session-id, prefix, or alias: {0:?}")]
    Unrecognized(String),
    /// A hex prefix matched zero session directories.
    #[error("no session matches prefix {0:?} under {1:?}")]
    PrefixNoMatch(String, PathBuf),
    /// A hex prefix matched more than one session directory.
    #[error("prefix {0:?} ambiguous: {1} candidates under {2:?}")]
    PrefixAmbiguous(String, usize, PathBuf),
    /// `current` was requested but no environment variable carried a value.
    #[error(
        "no current session: SESSION_POSTMORTEM_CURRENT_ID and AGENTNS_SESSION_ID are both unset"
    )]
    NoCurrent,
    /// `latest` or `last-died` was requested but no candidate dirs were found.
    #[error("no sessions found under {0:?}")]
    NoSessions(PathBuf),
    /// An I/O error occurred reading the memlog directory.
    #[error("memlog read {0:?}: {1}")]
    Io(PathBuf, #[source] io::Error),
}

/// Inputs to resolution: where to scan and which `current` id to use.
#[derive(Debug, Clone)]
pub struct ResolveContext {
    /// Root memlog directory; subdirectories are session ids.
    pub memlog_dir: PathBuf,
    /// Value to return for the `current` alias. Populated at startup; tests
    /// may set this directly to avoid mutating process env.
    pub current_id: Option<String>,
}

impl ResolveContext {
    /// Build a context from the process environment.
    ///
    /// Reads `SESSION_POSTMORTEM_MEMLOG_DIR` (falling back to
    /// `~/.claude/memlog`) and resolves `current` from the first non-empty
    /// of `SESSION_POSTMORTEM_CURRENT_ID` then `AGENTNS_SESSION_ID`.
    #[must_use]
    pub fn from_env() -> Self {
        let memlog_dir = env::var_os("SESSION_POSTMORTEM_MEMLOG_DIR")
            .map_or_else(default_memlog_dir, PathBuf::from);
        let current_id = first_nonempty_env(&[
            "SESSION_POSTMORTEM_CURRENT_ID",
            "AGENTNS_SESSION_ID",
        ]);
        Self {
            memlog_dir,
            current_id,
        }
    }
}

fn default_memlog_dir() -> PathBuf {
    let home = env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    home.join(".claude").join("memlog")
}

fn first_nonempty_env(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = env::var_os(k) {
            if let Some(s) = v.to_str() {
                if !s.is_empty() {
                    return Some(s.to_owned());
                }
            }
        }
    }
    None
}

const CANONICAL_LEN: usize = 32;
const MIN_PREFIX_LEN: usize = 8;

/// Resolve `input` against `ctx` and return a canonical lowercase hex id.
///
/// # Errors
/// See [`ResolveError`] for failure modes (unrecognized input, ambiguous
/// prefix, missing `current` id, empty memlog dir, or I/O failure).
pub fn resolve(input: &str, ctx: &ResolveContext) -> Result<String, ResolveError> {
    match input {
        "current" => ctx.current_id.clone().ok_or(ResolveError::NoCurrent),
        "latest" => resolve_latest(&ctx.memlog_dir),
        "last-died" => resolve_last_died(&ctx.memlog_dir),
        other => resolve_hex(other, &ctx.memlog_dir),
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn resolve_hex(input: &str, memlog_dir: &Path) -> Result<String, ResolveError> {
    if !is_hex(input) {
        return Err(ResolveError::Unrecognized(input.to_owned()));
    }
    if input.len() == CANONICAL_LEN {
        return Ok(input.to_ascii_lowercase());
    }
    if input.len() < MIN_PREFIX_LEN {
        return Err(ResolveError::Unrecognized(input.to_owned()));
    }
    let lower = input.to_ascii_lowercase();
    let mut matches = Vec::new();
    for (name, _) in read_sessions(memlog_dir)? {
        if name.starts_with(&lower) {
            matches.push(name);
        }
    }
    match matches.len() {
        0 => Err(ResolveError::PrefixNoMatch(
            input.to_owned(),
            memlog_dir.to_path_buf(),
        )),
        1 => Ok(matches.swap_remove(0)),
        n => Err(ResolveError::PrefixAmbiguous(
            input.to_owned(),
            n,
            memlog_dir.to_path_buf(),
        )),
    }
}

fn resolve_latest(memlog_dir: &Path) -> Result<String, ResolveError> {
    let mut entries = read_sessions(memlog_dir)?;
    entries.sort_by_key(|(_, mtime)| *mtime);
    entries
        .pop()
        .map(|(id, _)| id)
        .ok_or_else(|| ResolveError::NoSessions(memlog_dir.to_path_buf()))
}

fn resolve_last_died(memlog_dir: &Path) -> Result<String, ResolveError> {
    let entries = read_sessions(memlog_dir)?;
    let mut died: Vec<(String, SystemTime)> = entries
        .into_iter()
        .filter(|(name, _)| {
            let dir = memlog_dir.join(name);
            !dir.join("clean-exit").exists() && !dir.join("session-end").exists()
        })
        .collect();
    died.sort_by_key(|(_, mtime)| *mtime);
    died.pop()
        .map(|(id, _)| id)
        .ok_or_else(|| ResolveError::NoSessions(memlog_dir.to_path_buf()))
}

fn read_sessions(memlog_dir: &Path) -> Result<Vec<(String, SystemTime)>, ResolveError> {
    let read = match fs::read_dir(memlog_dir) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(ResolveError::Io(memlog_dir.to_path_buf(), e)),
    };
    let mut out = Vec::new();
    for entry in read {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_hex(&name) || name.len() != CANONICAL_LEN {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        out.push((name, mtime));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::missing_panics_doc
)]
mod tests {
    use super::{resolve, ResolveContext, ResolveError};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime};

    fn mkdir(root: &std::path::Path, name: &str) -> PathBuf {
        let p = root.join(name);
        fs::create_dir_all(&p).expect("test mkdir");
        p
    }

    const fn ctx(root: PathBuf) -> ResolveContext {
        ResolveContext {
            memlog_dir: root,
            current_id: None,
        }
    }

    fn id(byte: u8) -> String {
        format!("{byte:02x}").repeat(16)
    }

    fn set_dir_mtime(p: &std::path::Path, offset_secs: u64) {
        // Use a placeholder file mtime — read_sessions uses entry.metadata().modified()
        // which on most filesystems matches the dir's own mtime; we touch the dir by
        // setting its own modified time via the directory handle.
        let f = std::fs::File::open(p).expect("open dir");
        f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(offset_secs))
            .expect("set mtime");
    }

    #[test]
    fn canonical_hex_is_lowercased_and_returned() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let upper = "DEADBEEFDEADBEEFDEADBEEFDEADBEEF";
        let got = resolve(upper, &ctx(tmp.path().to_path_buf())).expect("resolves");
        assert_eq!(got, upper.to_ascii_lowercase());
    }

    #[test]
    fn unrecognized_non_hex_input() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err =
            resolve("not-a-session", &ctx(tmp.path().to_path_buf())).expect_err("unrecognized");
        assert!(matches!(err, ResolveError::Unrecognized(_)), "got {err:?}");
    }

    #[test]
    fn short_hex_under_prefix_min_is_unrecognized() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = resolve("dead", &ctx(tmp.path().to_path_buf())).expect_err("too short");
        assert!(matches!(err, ResolveError::Unrecognized(_)), "got {err:?}");
    }

    #[test]
    fn prefix_resolves_unique_match() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = id(0xab);
        mkdir(tmp.path(), &target);
        mkdir(tmp.path(), &id(0x12));
        let got = resolve("abababab", &ctx(tmp.path().to_path_buf())).expect("resolves");
        assert_eq!(got, target);
    }

    #[test]
    fn prefix_no_match_errors() {
        let tmp = tempfile::tempdir().expect("tempdir");
        mkdir(tmp.path(), &id(0xab));
        let err = resolve("cccccccc", &ctx(tmp.path().to_path_buf())).expect_err("no match");
        assert!(
            matches!(err, ResolveError::PrefixNoMatch(_, _)),
            "got {err:?}"
        );
    }

    #[test]
    fn prefix_ambiguous_errors_with_count() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir_a = "abababababababababababababababab";
        let dir_b = "abababab12345678123456781234567a";
        mkdir(tmp.path(), dir_a);
        mkdir(tmp.path(), dir_b);
        // 4-char "abab" is below MIN_PREFIX_LEN → Unrecognized.
        let err = resolve("abab", &ctx(tmp.path().to_path_buf())).expect_err("too short");
        assert!(matches!(err, ResolveError::Unrecognized(_)), "got {err:?}");
        // 8-char "abababab" matches both dirs → Ambiguous(2).
        let err = resolve("abababab", &ctx(tmp.path().to_path_buf())).expect_err("ambiguous");
        match err {
            ResolveError::PrefixAmbiguous(_, n, _) => assert_eq!(n, 2),
            other => panic!("expected ambiguous, got {other:?}"),
        }
        // 10-char "ababababab" matches only dir_a.
        let got = resolve("ababababab", &ctx(tmp.path().to_path_buf())).expect("unique a");
        assert_eq!(got, dir_a);
        // 10-char "abababab12" matches only dir_b.
        let got = resolve("abababab12", &ctx(tmp.path().to_path_buf())).expect("unique b");
        assert_eq!(got, dir_b);
    }

    #[test]
    fn current_returns_context_id() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut c = ctx(tmp.path().to_path_buf());
        c.current_id = Some("babababababababababababababababa".to_owned());
        let got = resolve("current", &c).expect("resolves");
        assert_eq!(got, "babababababababababababababababa");
    }

    #[test]
    fn current_errors_when_context_id_unset() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = resolve("current", &ctx(tmp.path().to_path_buf())).expect_err("no current");
        assert!(matches!(err, ResolveError::NoCurrent), "got {err:?}");
    }

    #[test]
    fn latest_picks_newest_mtime_session() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = mkdir(tmp.path(), &id(0xaa));
        let b = mkdir(tmp.path(), &id(0xbb));
        let c = mkdir(tmp.path(), &id(0xcc));
        set_dir_mtime(&a, 100);
        set_dir_mtime(&b, 500);
        set_dir_mtime(&c, 200);
        let got = resolve("latest", &ctx(tmp.path().to_path_buf())).expect("resolves");
        assert_eq!(got, id(0xbb));
    }

    #[test]
    fn last_died_skips_clean_exit_marker() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let a = mkdir(tmp.path(), &id(0xaa));
        let b = mkdir(tmp.path(), &id(0xbb));
        let c = mkdir(tmp.path(), &id(0xcc));
        std::fs::write(a.join("clean-exit"), "ok").expect("marker");
        std::fs::write(c.join("session-end"), "ok").expect("marker");
        // b has no marker → it's the "died" candidate.
        set_dir_mtime(&a, 500);
        set_dir_mtime(&b, 200);
        set_dir_mtime(&c, 400);
        let got = resolve("last-died", &ctx(tmp.path().to_path_buf())).expect("resolves");
        assert_eq!(got, id(0xbb));
    }

    #[test]
    fn latest_errors_on_empty_dir() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = resolve("latest", &ctx(tmp.path().to_path_buf())).expect_err("empty");
        assert!(matches!(err, ResolveError::NoSessions(_)), "got {err:?}");
    }
}
