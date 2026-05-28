# Changelog

All notable changes to `session-postmortem` are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/); this project adheres to
semantic versioning.

## v0.1.0

First release. One-command per-session forensics: joins memlog snapshots,
provfs file writes, recall memories, and ctrace syscall events for a single
`session_id` into one brief.

### Added
- `session-postmortem <session-id>` CLI with `--format markdown|json|brief`,
  `--out`, `--ctrace-dir`, `--memlog-dir`, `--include`, `--exclude`.
- Session-id resolution: full hex, ≥8-char prefix, and the `current`,
  `latest`, `last-died` aliases.
- Four signal sources joined on `session_id`: memlog (snapshots, intent, exit),
  provfs (files written, via `provq`), recall (memories, via `recall list`),
  ctrace (execve / connects / unlinks, via the ndjson summary).
- Missing signals render `(no data)` rather than being dropped.
- JSON output validated against `schemas/brief.schema.json`.
- Acceptance tests AC1–AC8 + AC10 against committed fixtures
  (`tests/fixtures/session-deadbeef`, `tests/fixtures/multi`); env-overridable
  stub binaries make the suite hermetic.

### Deferred
- AC9 (real end-to-end across a live session) gates on the upstream `continuity`
  fleet shipping (agentns, provq, memlog-witness, recall-session-stamp); it is a
  post-boot live checkpoint, marked `#[ignore]` in the suite until then.
