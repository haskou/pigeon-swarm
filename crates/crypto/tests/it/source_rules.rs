// SPDX-License-Identifier: AGPL-3.0-only
//! Source-level rules of ADR 0001 section 2.7 that a compiler does not enforce.
//!
//! The scanner is in `tests/source_scan/mod.rs`. This file runs it on the
//! product source and, as a guard must (handbook), on permanent fixtures: a
//! fixture under `tests/fixtures/<rule>/violations/` is a way past a rule that
//! was found by a reviewer or by this crate and must be reported; one under
//! `clean/` is the accepted shape and must not be. The decrypt rule and the
//! clock rule are `clippy.toml` entries since PS-757 (see `clippy_disallowed.rs`).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../source_scan/mod.rs"]
mod source_scan;

mod capability_digests;
mod cfg_test_files;
mod generators;
mod key_pair;
mod key_parse;
mod pinned_modules;
mod prk_wipe;
mod scanner;
mod support;
mod suppression_rows;
