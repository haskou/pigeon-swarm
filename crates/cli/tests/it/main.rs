// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-cli` that need no daemon, no `LD_PRELOAD` and
//! no workspace-scan anchor, as one test binary named `it`.
//!
//! Every file that was a test binary of its own is a module here, named as the
//! file was (`profile::...`), so a test is selected by `test(/^profile::/)` in
//! `.config/nextest.toml`. These stay binaries of their own, for the reason
//! given: `create_identity_key_store` and `recover_key_store` (Secret Service
//! stage, selected by `binary()`), `generator_check` (a planted generator under
//! `LD_PRELOAD`) and `notices` (named in the always-on
//! union of the card-tier recipes, `card_always_on` in the `justfile`).

// `test_files` is shared with the binaries that stay separate, so it keeps its place.
#[path = "../test_files/mod.rs"]
mod test_files;
// `kdf_slots` is a shim over the shared file (see `kdf_slots.rs`).
mod kdf_slots;
// The helper that starts the node, included here only for the rules that pick its
// binary (`node_binary`); the other binaries that use it run no test of it.
#[path = "../notice_support/node_process.rs"]
mod node_process;

mod cli_surface;
mod forget_key_store_attempts;
mod hardening_refused;
mod kdf_slots_semantics;
mod key_log_env;
mod missing_profile_before_stdin;
mod node_binary;
mod process_guards;
mod profile;
mod profile_kill;
mod seed_output;
