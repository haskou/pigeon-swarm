// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of `pigeon-crypto` as one test binary (`it`).
//!
//! Every module is named after its file (`tests/it/<name>.rs`), so a test is
//! `<name>::<test>` and a nextest filter reads `binary(it) & test(/^<name>::/)`
//! (`.config/nextest.toml`). Building one binary links the crate once instead of
//! once per file. The binary runs only under `cargo nextest` (one process per
//! test): the process counters of the hedge context and the other caches it
//! shares across modules are not meant to be read by two tests of one process.
//!
//! These stay separate binaries beside this one, each for a reason of its own:
//! `clippy_disallowed`, `forbidden_ml_dsa_seed_calls` and `secret_types_ui` start
//! a nested compiler run (clippy-in-test and the compile-fail harness);
//! `temporary_identity_registration_id` and `work_count` need the `test-support`
//! feature (`required-features`);
//! `wasm_browser` and `wasm_node` run on `wasm32-unknown-unknown`;
//! `os_keychain_daemon` is selected by name for the secret-service stage
//! (`tools/dev/secret-service/run.sh`); `trusted_revocations` is named in the
//! always-on union `card_always_on` in the `justfile`; `held_entry_count` is named
//! by a mutant command.

// `support` and the folders of the modules below stay in `tests/` because the
// separate binaries and other tools name them there. Integration tests are
// separate crates, so the `allow-*-in-tests` keys of `clippy.toml` do not reach
// the helper functions of `support`: a failed setup is a test failure,
// so panicking is the right behaviour there. Every module allows it for itself.
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "../support/mod.rs"]
mod support;

/// The frozen vector files, read at compile time. They are named here and only
/// here so that every `..` path of this binary (this one and the `support` path
/// above) is in this file, so a scan of the sources for such
/// includes finds them once; the modules use `crate::vector_files::<NAME>`.
/// The folders stay in `tests/vectors` and `tests/fixtures` because the
/// separate binaries, the oracle scripts and the unit tests of `src/` read them
/// there.
mod vector_files {
    /// `tests/vectors/directory.txt`.
    pub const DIRECTORY: &str = include_str!("../vectors/directory.txt");
    /// `tests/vectors/handle_entry.txt`.
    pub const HANDLE_ENTRY: &str = include_str!("../vectors/handle_entry.txt");
    /// `tests/vectors/identity_records.txt`.
    pub const IDENTITY_RECORDS: &str = include_str!("../vectors/identity_records.txt");
    /// `tests/vectors/linking_bundle_v1.txt`.
    pub const LINKING_BUNDLE_V1: &str = include_str!("../vectors/linking_bundle_v1.txt");
    /// `tests/vectors/ml_dsa_87/openssl_frozen.txt`.
    pub const ML_DSA_87_OPENSSL_FROZEN: &str =
        include_str!("../vectors/ml_dsa_87/openssl_frozen.txt");
    /// `tests/vectors/node_key_file.txt`.
    pub const NODE_KEY_FILE: &str = include_str!("../vectors/node_key_file.txt");
    /// `tests/vectors/pnet_key_file.txt`.
    pub const PNET_KEY_FILE: &str = include_str!("../vectors/pnet_key_file.txt");
    /// `tests/vectors/safety_number_v1.txt`.
    pub const SAFETY_NUMBER_V1: &str = include_str!("../vectors/safety_number_v1.txt");
    /// `tests/vectors/seed_check_letters.txt`.
    pub const SEED_CHECK_LETTERS: &str = include_str!("../vectors/seed_check_letters.txt");
    /// `tests/fixtures/session_floor/records.txt`.
    pub const SESSION_FLOOR_RECORDS: &str = include_str!("../fixtures/session_floor/records.txt");
    /// `tests/vectors/wrap_v1.txt`.
    pub const WRAP_V1: &str = include_str!("../vectors/wrap_v1.txt");
}

mod accept_borrows_prekeys;
mod confirm_properties;
mod contact_reload_pins;
mod contact_stale_lists;
mod device_auth;
mod device_list_compaction;
mod directory;
mod directory_vectors;
mod error_causes;
mod factor_vectors;
mod first_device_list;
mod first_message;
mod first_message_bind;
mod fuzz_identity_records;
mod fuzz_pq_verify;
mod handle_vectors;
mod history_header;
mod history_padded;
mod identity_conflict;
mod identity_records;
mod identity_records_extras;
mod identity_records_merge;
mod identity_vectors;
mod intro_queue_key_vectors;
mod kdf_test_cost;
mod linking_bundle;
mod linking_bundle_vectors;
mod linking_witness_guard;
mod listing_decision;
mod listing_grant;
mod mailbox_keys;
mod mailbox_proof_vectors;
mod mailbox_vectors;
mod network_key;
mod node_keys;
mod notify_proof_vectors;
mod prekey_removal;
mod prekey_rotation;
mod primitives_surface;
mod public_inventory;
mod public_surface;
mod public_surface_notify_proofs;
mod public_surface_observation;
mod public_surface_proofs;
mod public_surface_session_record_key_prefix;
mod r3_decision;
mod r3_version;
mod raw_observation;
mod raw_reload_state;
mod safety_number_vectors;
mod seed_typed_input;
mod session;
mod session_floor;
mod session_record;
mod source_rules;
mod stored_state;
mod wrap_versioning;
mod write_grant;
