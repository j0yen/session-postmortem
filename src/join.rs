//! The joined per-session forensic model.
//!
//! [`Brief`] is the assembled view that every renderer consumes. It is built
//! by [`crate::collect`] from up to four signals (memlog, provfs, recall,
//! ctrace) and rendered to markdown, JSON, or a one-screen brief by
//! [`crate::render`].
//!
//! Each per-signal section is a [`Section<T>`] so the three states a signal
//! can be in — excluded by the caller, requested-but-empty, or present — are
//! represented explicitly rather than collapsed into an empty `Vec`. That
//! distinction is what lets the renderers print a `(no data)` placeholder for
//! an absent-but-requested signal while omitting an excluded one entirely.

use chrono::{DateTime, Utc};

/// The four forensic signals a session can emit, named so `--include` /
/// `--exclude` can refer to them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    /// Pre-compaction snapshots under `~/.claude/memlog/<id>/`.
    Memlog,
    /// Files written, attributed by provfs and surfaced via `provq`.
    Provfs,
    /// Memories written, surfaced via `recall list`.
    Recall,
    /// Syscall/execve/connect events, surfaced via `ctrace`.
    Ctrace,
}

impl Signal {
    /// Every signal, in canonical brief order.
    pub const ALL: [Self; 4] = [Self::Memlog, Self::Provfs, Self::Recall, Self::Ctrace];

    /// The lowercase token used on the command line and in section routing.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Memlog => "memlog",
            Self::Provfs => "provfs",
            Self::Recall => "recall",
            Self::Ctrace => "ctrace",
        }
    }

    /// Parse a signal from its command-line token, case-insensitively.
    #[must_use]
    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|sig| sig.name().eq_ignore_ascii_case(s))
    }
}

/// One per-signal section of the brief.
///
/// The three variants drive renderer behavior: [`Section::Excluded`] sections
/// are dropped, [`Section::Absent`] sections render a `(no data)` placeholder,
/// and [`Section::Present`] sections render their payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Section<T> {
    /// The caller dropped this signal via `--exclude` (or omitted it from a
    /// non-empty `--include`); the section is not rendered at all.
    Excluded,
    /// The signal was requested but produced no data; render `(no data)`.
    Absent,
    /// The signal produced data.
    Present(T),
}

impl<T> Section<T> {
    /// True when the section should be rendered (present or absent, not excluded).
    #[must_use]
    pub const fn is_included(&self) -> bool {
        !matches!(self, Self::Excluded)
    }
}

/// A memlog pre-compaction snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Snapshot identifier — the `snap-*` filename stem.
    pub id: String,
    /// Snapshot time as epoch seconds, when recorded.
    pub at: Option<i64>,
    /// Approximate token count at snapshot time, when recorded.
    pub tokens: Option<u64>,
    /// Short human note recorded with the snapshot.
    pub note: String,
}

/// A group of files written, summarized by directory or exact path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileGroup {
    /// How many files this group covers.
    pub count: u64,
    /// The directory (trailing `/`) or exact path the group summarizes.
    pub path: String,
}

/// A recall memory written during the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Memory {
    /// Memory slug.
    pub name: String,
    /// Memory kind/type (e.g. `reflective`, `semantic`).
    pub kind: String,
}

/// An execve count for one program basename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCount {
    /// Program basename.
    pub program: String,
    /// Number of execve events for it.
    pub count: u64,
}

/// An outbound-connect count for one host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCount {
    /// Destination host.
    pub host: String,
    /// Number of distinct connects.
    pub connects: u64,
}

/// Coarse process counters for the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// Total syscalls.
    pub syscalls: u64,
    /// Bytes written.
    pub write_bytes: u64,
    /// Unlink calls.
    pub unlink: u64,
    /// Fork calls.
    pub fork: u64,
}

/// Session exit disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// A clean-exit / session-end marker was present.
    Clean,
    /// No clean marker — the session likely died.
    Unclean,
    /// Exit disposition could not be determined.
    Unknown,
}

impl Exit {
    /// Human label used by the renderers.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Unclean => "unclean (no exit marker)",
            Self::Unknown => "unknown",
        }
    }
}

/// The fully joined per-session view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Brief {
    /// Canonical session id.
    pub session_id: String,
    /// Intent tag (e.g. `/build`), when known.
    pub intent: Option<String>,
    /// Earliest observed event time across signals, epoch seconds.
    pub start: Option<i64>,
    /// Latest observed event time across signals, epoch seconds.
    pub end: Option<i64>,
    /// Exit disposition.
    pub exit: Exit,
    /// Process counters section.
    pub counters: Section<Counters>,
    /// Memlog snapshots section.
    pub snapshots: Section<Vec<Snapshot>>,
    /// Provfs files-written section.
    pub files: Section<Vec<FileGroup>>,
    /// Recall memories section.
    pub memories: Section<Vec<Memory>>,
    /// Ctrace execve-top section.
    pub execve: Section<Vec<ExecCount>>,
    /// Ctrace outbound-connect section.
    pub connects: Section<Vec<HostCount>>,
    /// Free-form notable observations (always rendered).
    pub notable: Vec<String>,
}

/// Format a span between two epoch-second bounds as `"<h>h <m>m <s>s"`,
/// dropping leading zero units but always keeping seconds.
///
/// Returns `None` if either bound is missing or `end` precedes `start`.
#[must_use]
pub fn format_duration(start: Option<i64>, end: Option<i64>) -> Option<String> {
    let (s, e) = (start?, end?);
    if e < s {
        return None;
    }
    let total = e - s;
    let secs = total % 60;
    let mins = (total / 60) % 60;
    let hours = total / 3600;
    let mut parts = Vec::new();
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 || hours > 0 {
        parts.push(format!("{mins}m"));
    }
    parts.push(format!("{secs}s"));
    Some(parts.join(" "))
}

/// Format an epoch-seconds instant as `YYYY-MM-DD HH:MM` in UTC.
///
/// UTC (not local time) is used so golden-file tests are reproducible across
/// machines and timezones. Returns `None` if the value is out of range.
#[must_use]
pub fn format_ts(epoch_secs: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp(epoch_secs, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{format_duration, format_ts, Section, Signal};

    #[test]
    fn signal_name_round_trips() {
        for sig in Signal::ALL {
            assert_eq!(Signal::from_name(sig.name()), Some(sig));
        }
        assert_eq!(Signal::from_name("MEMLOG"), Some(Signal::Memlog));
        assert_eq!(Signal::from_name("nope"), None);
    }

    #[test]
    fn duration_drops_leading_zero_units() {
        assert_eq!(format_duration(Some(0), Some(18)).as_deref(), Some("18s"));
        assert_eq!(
            format_duration(Some(0), Some(44 * 60 + 18)).as_deref(),
            Some("44m 18s")
        );
        assert_eq!(
            format_duration(Some(0), Some(3600 + 5 * 60 + 9)).as_deref(),
            Some("1h 5m 9s")
        );
    }

    #[test]
    fn duration_none_when_unbounded_or_reversed() {
        assert_eq!(format_duration(None, Some(5)), None);
        assert_eq!(format_duration(Some(5), None), None);
        assert_eq!(format_duration(Some(10), Some(5)), None);
    }

    #[test]
    fn ts_formats_utc_minute() {
        // 2021-01-01T00:00:00Z = 1609459200
        assert_eq!(format_ts(1_609_459_200).as_deref(), Some("2021-01-01 00:00"));
    }

    #[test]
    fn section_inclusion() {
        assert!(!Section::<u8>::Excluded.is_included());
        assert!(Section::<u8>::Absent.is_included());
        assert!(Section::Present(1u8).is_included());
    }
}
