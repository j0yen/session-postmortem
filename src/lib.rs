//! session-postmortem — joins per-session forensic signals across memlog,
//! provfs, recall, and ctrace into one brief.

#![cfg_attr(not(test), forbid(unsafe_code))]

pub mod collect;
pub mod join;
pub mod render;
pub mod resolve;
