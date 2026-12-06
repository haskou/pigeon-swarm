// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-sdk` that need no daemon, no nested cargo and
//! no process-wide premise, as one test binary named `it`. They drive scripted
//! nodes; the tests over a real connection are in `pigeon-libp2p-client`.
//!
//! This binary is valid only under `cargo nextest`, which runs every test in its
//! own process: the product keeps the raise-once Argon2id gate
//! (`PROCESS_UPGRADE_GATE`, `profile/environment.rs`) per process, and a plain
//! `cargo test` would run the tests of every module in one process and spend the
//! gate in the first of them. `just test` and `just ci-crate` both run nextest.
//!
//! These stay binaries of their own, for the reason given: `clippy_disallowed`,
//! `key_protection_bans` and `linking_state_ui` (compile-fail or lint runs in a
//! nested build), `argon2id_raise_on_open` (the raise gate is its subject; it runs
//! itself again with `--exact`) and `no_session_bus` (the premise of the stage that
//! has no session bus).

// `pigeon-libp2p-client` includes two files of this folder by path, so they keep their place.
#[path = "../support/mod.rs"]
mod support;

mod first_run_tier;
mod messenger;
