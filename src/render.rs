//! Renderers turning a [`Brief`] into the three output formats.
//!
//! * [`markdown`] — the full one-page brief (PRD §2.2 shape).
//! * [`json`] — a single JSON object for downstream tooling (PRD §2.1).
//! * [`brief`] — a `<= 10`-line, `<= 120`-column digest for scripts/skills.
//!
//! All three share the [`Section`] semantics: excluded sections are omitted,
//! [`Section::Absent`] sections render `(no data)`, present sections render
//! their payload.

use crate::join::{Brief, Counters, ExecCount, FileGroup, HostCount, Memory, Section, Snapshot};
use crate::join::{format_duration, format_ts};

/// Placeholder body for a requested-but-empty section.
const NO_DATA: &str = "(no data)";

/// Render the full markdown brief.
#[must_use]
pub fn markdown(b: &Brief) -> String {
    let mut out = String::new();
    out.push_str(&heading(b));

    out.push_str(&format!("\n**Intent:** {}\n", b.intent.as_deref().unwrap_or("(unknown)")));
    out.push_str(&format!(
        "**Duration:** {}\n",
        format_duration(b.start, b.end).unwrap_or_else(|| "(unknown)".to_owned())
    ));
    out.push_str(&format!("**Exit:** {}\n", b.exit.label()));
    out.push_str(&format!("**Counters:** {}\n", counters_line(&b.counters)));

    section(&mut out, "Pre-compaction snapshots", &b.snapshots, |v| snapshots_body(v));
    section(&mut out, "Files written (provfs)", &b.files, |v| files_body(v));
    section(&mut out, "Memories written (recall)", &b.memories, |v| memories_body(v));
    section(&mut out, "Execve top (ctrace)", &b.execve, |v| execve_body(v));
    section(&mut out, "Outbound (ctrace)", &b.connects, |v| connects_body(v));

    out.push_str("\n## Notable\n");
    if b.notable.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for n in &b.notable {
            out.push_str(&format!("- {n}\n"));
        }
    }
    out
}

/// Render the `<= 10`-line digest.
///
/// Lines are capped at 120 columns by truncating with an ellipsis so the
/// AC4 width bound holds regardless of note lengths.
#[must_use]
pub fn brief(b: &Brief) -> String {
    let dur = format_duration(b.start, b.end).unwrap_or_else(|| "?".to_owned());
    let intent = b.intent.as_deref().unwrap_or("(unknown)");
    let lines = [
        format!("session {} — {} — {}", short_id(&b.session_id), intent, dur),
        format!("exit: {}", b.exit.label()),
        format!("counters: {}", counters_line(&b.counters)),
        format!("snapshots: {}", count_summary(&b.snapshots)),
        format!("files: {}", count_summary(&b.files)),
        format!("memories: {}", count_summary(&b.memories)),
        format!("execve: {}", count_summary(&b.execve)),
        format!("connects: {}", count_summary(&b.connects)),
        format!("notable: {}", b.notable.len()),
    ];
    let mut out = String::new();
    for line in lines {
        out.push_str(&clamp_width(&line, 120));
        out.push('\n');
    }
    out
}

/// Render the brief as a single JSON object.
#[must_use]
pub fn json(b: &Brief) -> serde_json::Value {
    serde_json::json!({
        "session_id": b.session_id,
        "intent": b.intent,
        "start": b.start,
        "end": b.end,
        "duration": format_duration(b.start, b.end),
        "exit": b.exit.label(),
        "counters": counters_json(&b.counters),
        "snapshots": section_json(&b.snapshots, |s| snapshots_json(s)),
        "files": section_json(&b.files, |f| files_json(f)),
        "memories": section_json(&b.memories, |m| memories_json(m)),
        "execve": section_json(&b.execve, |e| execve_json(e)),
        "connects": section_json(&b.connects, |c| connects_json(c)),
        "notable": b.notable,
    })
}

// ---- markdown helpers -------------------------------------------------------

fn heading(b: &Brief) -> String {
    let intent = b.intent.as_deref().unwrap_or("session");
    let when = match (b.start, b.end) {
        (Some(s), Some(e)) => match (format_ts(s), format_ts(e)) {
            (Some(sf), Some(ef)) => format!(" — {sf} → {ef}"),
            _ => String::new(),
        },
        _ => String::new(),
    };
    format!("# Session {} — {intent}{when}\n", short_id(&b.session_id))
}

/// Append a `## <title>` section unless excluded; render `(no data)` when absent.
fn section<T>(out: &mut String, title: &str, sec: &Section<T>, body: impl Fn(&T) -> String) {
    match sec {
        Section::Excluded => {}
        Section::Absent => {
            out.push_str(&format!("\n## {title}\n{NO_DATA}\n"));
        }
        Section::Present(payload) => {
            out.push_str(&format!("\n## {title}\n{}", body(payload)));
        }
    }
}

fn counters_line(sec: &Section<Counters>) -> String {
    match sec {
        Section::Excluded | Section::Absent => NO_DATA.to_owned(),
        Section::Present(c) => format!(
            "{} syscalls · {} write_bytes · {} unlink · {} fork",
            c.syscalls, c.write_bytes, c.unlink, c.fork
        ),
    }
}

fn snapshots_body(snaps: &[Snapshot]) -> String {
    let mut s = String::new();
    for snap in snaps {
        let when = snap.at.and_then(format_ts).unwrap_or_else(|| "?".to_owned());
        let tokens = snap.tokens.map_or_else(|| "?".to_owned(), |t| t.to_string());
        s.push_str(&format!("- {} ({when}) — {tokens} tokens, {:?}\n", snap.id, snap.note));
    }
    s
}

fn files_body(files: &[FileGroup]) -> String {
    let mut s = String::new();
    for f in files {
        s.push_str(&format!("- {} {}\n", f.count, f.path));
    }
    s
}

fn memories_body(mems: &[Memory]) -> String {
    let mut s = String::new();
    for m in mems {
        s.push_str(&format!("- {} ({})\n", m.name, m.kind));
    }
    s
}

fn execve_body(execs: &[ExecCount]) -> String {
    let joined = execs
        .iter()
        .map(|e| format!("{} ({})", e.program, e.count))
        .collect::<Vec<_>>()
        .join(" · ");
    format!("- {joined}\n")
}

fn connects_body(hosts: &[HostCount]) -> String {
    let mut s = String::new();
    for h in hosts {
        s.push_str(&format!("- {} ({} connects)\n", h.host, h.connects));
    }
    s
}

// ---- shared helpers ---------------------------------------------------------

/// First 8 chars of the id for headings/digests; the full id stays in JSON.
fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

/// One-word summary of a section for the digest: `excluded`, `(no data)`, or a count.
fn count_summary<T>(sec: &Section<Vec<T>>) -> String {
    match sec {
        Section::Excluded => "excluded".to_owned(),
        Section::Absent => NO_DATA.to_owned(),
        Section::Present(v) => v.len().to_string(),
    }
}

/// Truncate `line` to at most `cols` columns, appending `…` when cut.
fn clamp_width(line: &str, cols: usize) -> String {
    if line.chars().count() <= cols {
        return line.to_owned();
    }
    let keep = cols.saturating_sub(1);
    let mut s: String = line.chars().take(keep).collect();
    s.push('…');
    s
}

// ---- json helpers -----------------------------------------------------------

/// Map a section to JSON: `null` when excluded, `false`-ish marker when absent.
///
/// Excluded → JSON `null` (the key is dropped from rendering downstream if
/// desired); absent → the string `"(no data)"`; present → mapped payload.
fn section_json<T>(sec: &Section<T>, map: impl Fn(&T) -> serde_json::Value) -> serde_json::Value {
    match sec {
        Section::Excluded => serde_json::Value::Null,
        Section::Absent => serde_json::Value::String(NO_DATA.to_owned()),
        Section::Present(payload) => map(payload),
    }
}

fn counters_json(sec: &Section<Counters>) -> serde_json::Value {
    match sec {
        Section::Excluded => serde_json::Value::Null,
        Section::Absent => serde_json::Value::String(NO_DATA.to_owned()),
        Section::Present(c) => serde_json::json!({
            "syscalls": c.syscalls,
            "write_bytes": c.write_bytes,
            "unlink": c.unlink,
            "fork": c.fork,
        }),
    }
}

fn snapshots_json(snaps: &[Snapshot]) -> serde_json::Value {
    serde_json::Value::Array(
        snaps
            .iter()
            .map(|s| {
                serde_json::json!({
                    "id": s.id, "at": s.at, "tokens": s.tokens, "note": s.note,
                })
            })
            .collect(),
    )
}

fn files_json(files: &[FileGroup]) -> serde_json::Value {
    serde_json::Value::Array(
        files
            .iter()
            .map(|f| serde_json::json!({ "count": f.count, "path": f.path }))
            .collect(),
    )
}

fn memories_json(mems: &[Memory]) -> serde_json::Value {
    serde_json::Value::Array(
        mems.iter()
            .map(|m| serde_json::json!({ "name": m.name, "kind": m.kind }))
            .collect(),
    )
}

fn execve_json(execs: &[ExecCount]) -> serde_json::Value {
    serde_json::Value::Array(
        execs
            .iter()
            .map(|e| serde_json::json!({ "program": e.program, "count": e.count }))
            .collect(),
    )
}

fn connects_json(hosts: &[HostCount]) -> serde_json::Value {
    serde_json::Value::Array(
        hosts
            .iter()
            .map(|h| serde_json::json!({ "host": h.host, "connects": h.connects }))
            .collect(),
    )
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::{brief, json, markdown};
    use crate::join::{Brief, Counters, Exit, Memory, Section, Snapshot};

    fn sample() -> Brief {
        Brief {
            session_id: "6a4f9d2edeadbeef6a4f9d2edeadbeef".to_owned(),
            intent: Some("/build".to_owned()),
            start: Some(1_609_459_200),
            end: Some(1_609_459_200 + 44 * 60 + 18),
            exit: Exit::Clean,
            counters: Section::Present(Counters {
                syscalls: 4823,
                write_bytes: 6_400_000,
                unlink: 0,
                fork: 12,
            }),
            snapshots: Section::Present(vec![Snapshot {
                id: "snap-00000".to_owned(),
                at: Some(1_609_459_200),
                tokens: Some(1842),
                note: "tick recall-daemon iter-2".to_owned(),
            }]),
            files: Section::Absent,
            memories: Section::Present(vec![Memory {
                name: "self_recall_daemon_iter2".to_owned(),
                kind: "reflective".to_owned(),
            }]),
            execve: Section::Excluded,
            connects: Section::Excluded,
            notable: vec!["0 sensitive-path writes".to_owned()],
        }
    }

    #[test]
    fn markdown_has_headings_and_absent_placeholder() {
        let md = markdown(&sample());
        assert!(md.starts_with("# Session 6a4f9d2e — /build — 2021-01-01 00:00"));
        assert!(md.contains("**Exit:** clean"));
        assert!(md.contains("## Pre-compaction snapshots\n- snap-00000"));
        // Absent signal renders the placeholder.
        assert!(md.contains("## Files written (provfs)\n(no data)"));
        // Excluded signals are omitted entirely.
        assert!(!md.contains("## Execve top"));
        assert!(!md.contains("## Outbound"));
    }

    #[test]
    fn brief_within_line_and_width_bounds() {
        let out = brief(&sample());
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines.len() <= 10, "got {} lines", lines.len());
        for l in &lines {
            assert!(l.chars().count() <= 120, "too wide: {l:?}");
        }
        assert!(lines[0].contains("6a4f9d2e"));
        assert!(lines[0].contains("/build"));
        assert!(lines[0].contains("44m 18s"));
        assert!(out.contains("exit: clean"));
    }

    #[test]
    fn json_is_object_and_round_trips() {
        let v = json(&sample());
        assert!(v.is_object());
        let s = serde_json::to_string(&v).expect("serialize");
        let back: serde_json::Value = serde_json::from_str(&s).expect("parse");
        assert_eq!(v, back);
        assert_eq!(back["intent"], "/build");
        assert_eq!(back["duration"], "44m 18s");
        // Excluded → null; absent → "(no data)".
        assert!(back["execve"].is_null());
        assert_eq!(back["files"], "(no data)");
        assert_eq!(back["session_id"], "6a4f9d2edeadbeef6a4f9d2edeadbeef");
    }
}
