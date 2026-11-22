// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-sdk` that need no daemon, no nested cargo and
//! no process-wide premise, as one test binary named `it`.
//!
//! Every file that was a test binary of its own is a module here, named as the
//! file was (`recovery::...`), so a test is selected by `test(/^recovery::/)` in
//! `.config/nextest.toml`.
//!
//! This binary is valid only under `cargo nextest`, which runs every test in its
//! own process: the product keeps the raise-once Argon2id gate
//! (`PROCESS_UPGRADE_GATE`, `profile/environment.rs`) per process, and a plain
//! `cargo test` would run the tests of every module in one process and spend the
//! gate in the first of them. `just test`, `just ci-crate` and
//! `tools/dev/mutants-hand.sh` all run nextest.
//!
//! These stay binaries of their own, for the reason given: `clippy_disallowed`,
//! `key_protection_bans` and `linking_state_ui` (compile-fail or lint runs in a
//! nested build), `os_keychain_profile_daemon` (Secret Service stage, selected by
//! `binary()`), `argon2id_raise_on_open` (the raise gate is its subject; it runs
//! itself again with `--exact`), `no_session_bus` (the premise of the stage that
//! has no session bus), and `node_wire` and `f06_link_device` (named in the
//! always-on union of the card-tier recipes, `card_always_on` in the `justfile`).

// The helpers are shared with the binaries that stay separate (`node_wire`,
// `f06_link_device`, `os_keychain_profile_daemon`), so they keep their place.
#[path = "../support/mod.rs"]
mod support;

mod grants;
mod intro_answer;
mod kdf_cost_contract;
mod linked_correspondents;
mod linking_existing_device;
mod linking_from_profile;
mod linking_invitation;
mod linking_new_device;
mod linking_provisioning;
mod linking_support;
mod mailbox_vault;
mod messenger;
mod recovery;
mod revocation;
mod revoked_device_at_the_node;
mod rotation_run;
mod send;
mod sibling_grant;
mod sibling_rotation;
