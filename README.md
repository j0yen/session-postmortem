# session-postmortem

One-command session forensics. A Claude session writes four streams of
evidence — pre-compaction **memlog** snapshots, **provfs**-attributed file
writes, **recall** memories, and **ctrace** syscall events — but they live in
four separate substrates keyed on the same `session_id`. The natural question,
*"what happened in that session?"*, requires joining all four by hand.

`session-postmortem <id>` does the join and emits a single brief: who the
session was, what it intended, where it spent time, what it wrote, what it
learned, and — when applicable — why it died.

This is the closing tool of the `continuity` Fleet 1: the one the rest of the
fleet exists to feed.

## Install

```sh
cargo build --release
install -Dm755 target/release/session-postmortem ~/.local/bin/session-postmortem
```

## Usage

```
session-postmortem <session-id> [--format markdown|json|brief]
                                [--out <path>]
                                [--ctrace-dir <dir>]
                                [--memlog-dir <dir>]
                                [--include <signal,...>]
                                [--exclude <signal,...>]
```

`<session-id>` accepts a full 128-bit hex id, a ≥8-char prefix, or an alias:
`current`, `latest`, or `last-died`.

| Flag | Effect |
|---|---|
| `--format markdown` | Structured one-page markdown brief (default). |
| `--format json` | Single JSON object for downstream tools; validates against [`schemas/brief.schema.json`](schemas/brief.schema.json). |
| `--format brief` | ≤10-line summary for scripts and skills. |
| `--out <path>` | Write to disk (0644); stdout stays empty on success. Default: stdout. |
| `--ctrace-dir <dir>` | Override the ctrace ndjson directory. |
| `--memlog-dir <dir>` | Override the memlog root (`~/.claude/memlog/` by default). |
| `--include <a,b>` | Restrict to the named signals. |
| `--exclude <a,b>` | Drop the named signals (e.g. `--exclude ctrace` when ctrace isn't running). |

When a signal is absent (e.g. the session predates memlog), its section is kept
with `(no data)` rather than dropped — missing signals stay visible.

### Examples

```sh
# Full markdown brief for the most recent session
session-postmortem latest

# Compact summary for a skill script
session-postmortem 6a4f9d2e --format brief

# JSON for downstream tooling, piped through jq
session-postmortem latest --format json | jq '.files_written'

# The last session that exited unclean, written to disk
session-postmortem last-died --out ~/brain/postmortems/last-died.md

# Skip ctrace + memlog; only recall + provfs
session-postmortem 6a4f9d2e --exclude ctrace,memlog
```

## Signals and sources

| Signal | Source |
|---|---|
| Identity / intent | memlog `intent` file, then recall memories for the id |
| Duration | first → last timestamp across all signals |
| Pre-compaction snapshots | `~/.claude/memlog/<id>/snap-*.json` |
| Files written | `provq scan ~ --session <id> --format paths` |
| Memories written | `recall list --session <id> --format json` |
| Execve / connects / unlinks | `ctrace summary --session-id <id>` ndjson |
| Exit | memlog `session-end` marker (clean) vs. its absence (unclean) |

`session-postmortem` composes; it does not re-implement ctrace parsing, recall
queries, or xattr reads. The sibling tools do that work — this tool orchestrates
the join (~300–500 LOC of format-and-join).

### Environment overrides (testing / sandboxing)

The shell-out sources resolve their helper binaries and directories from the
environment, so the tool is deterministic against fixtures on any machine:

| Var | Overrides |
|---|---|
| `SESSION_POSTMORTEM_PROVQ_BIN` | path to the `provq` binary |
| `SESSION_POSTMORTEM_RECALL_BIN` | path to the `recall` binary |
| `SESSION_POSTMORTEM_MEMLOG_DIR` | memlog root (same as `--memlog-dir`) |
| `SESSION_POSTMORTEM_CTRACE_DIR` | ctrace ndjson dir (same as `--ctrace-dir`) |

The committed acceptance tests under `tests/` use these to drive the binary
against `tests/fixtures/` with no live substrate.

## Status

v0.1.0. AC1–AC8 and AC10 verified against fixtures; AC9 (real end-to-end across
a live session) gates on the upstream continuity fleet (agentns, provq,
memlog-witness, recall-session-stamp) and is a post-boot live checkpoint.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your
option.
