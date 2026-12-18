// SPDX-License-Identifier: AGPL-3.0-only
//! The key-protection bans of `clippy.toml` fire for every spelling.
//!
//! The bans keep every root-key creation, unlock and re-wrap, every call of the
//! T1 store and every attempt-list, key-file write and kind-change step of the
//! store inside `pigeon-key-protection`, so no path of this crate writes a lower
//! tier than the selection gives or removes an item of the credential store. A ban
//! that names something unreachable silently forbids nothing, so this test runs
//! clippy itself:
//!
//! - negative control: `tests/clippy_controls/forbidden_key_protection_calls.rs` reaches
//!   each banned item once (a rename, a glob import, a type alias, the `<T>::`
//!   form, a function value, a call through `&dyn FactorSource`), and clippy
//!   must report exactly one error for each;
//! - coverage: the entries of the key-protection bans block of `clippy.toml` and the entries
//!   the control uses are compared in both directions.
//!
//! The two unlock functions that make the fresh unlock behind an own-list
//! grant are also banned in `pigeon-core`, which holds the account seed
//! (`ListingGrant::of_password_unlock` takes any fresh unlock) and in
//! `pigeon-store`, which holds the sealed seed: the same control runs with the
//! `clippy.toml` of each, and its listing grant bans block and the entries that
//! fire are compared in both directions.
//!
//! Every member with `pigeon-sdk` in its closure carries the same key-protection bans (ADR 0004
//! section 8): the same control runs with the `clippy.toml` of `pigeon-cli`,
//! `pigeon-libp2p-client` and `pigeon-client`, so every row of those files fires, the
//! `pigeon_store` rows included. The members below `pigeon-sdk` hold the banned items or call
//! them, so they carry what their own file states (the listing grant bans of `pigeon-core` and
//! `pigeon-store`, above).
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it) and runs in
//! the nextest group of the tests that start cargo.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/clippy_run.rs"]
mod clippy_run;
use clippy_run::{crate_directory, run_clippy, run_clippy_with};

/// The negative-control example.
const CONTROL: &str = "forbidden_key_protection_calls";

/// The first line of the key-protection bans block of `clippy.toml`.
const BLOCK_BEGIN: &str = "# ---- key-protection bans: begin";

/// The last line of the key-protection bans block of `clippy.toml`.
const BLOCK_END: &str = "# ---- key-protection bans: end";

/// The banned paths the control reaches, one spelling each.
const ENTRIES: &[&str] = &[
    "pigeon_crypto::local_protection::create_password_only",
    "pigeon_crypto::local_protection::create_password_only_with_seed",
    "pigeon_crypto::local_protection::unlock_password_only",
    "pigeon_crypto::local_protection::change_password",
    "pigeon_crypto::local_protection::factor_modes::create_with_factor",
    "pigeon_crypto::local_protection::factor_modes::unlock_with_factor",
    "pigeon_crypto::local_protection::factor_modes::change_password_with_factor",
    "pigeon_crypto::local_protection::factor_modes::os_keychain::create_with_os_keychain",
    "pigeon_crypto::local_protection::factor_modes::os_keychain::rewrap_onto_os_keychain",
    "pigeon_crypto::local_protection::factor_modes::os_keychain::ExistingRootKeyT1Wrap::into_attempt",
    "pigeon_platform::keystore::FactorSource::available",
    "pigeon_platform::keystore::FactorSource::prepare_locator",
    "pigeon_platform::keystore::FactorSource::create",
    "pigeon_platform::keystore::FactorSource::remove",
    "pigeon_platform::keystore::FactorSource::raw_output",
    "pigeon_store::key_files::KeyFiles::record_attempt",
    "pigeon_store::key_files::KeyFiles::create_t1",
    "pigeon_store::key_files::KeyFiles::create_staging_database_for_attempt",
    "pigeon_store::key_files::KeyFiles::clean_up_attempts",
    "pigeon_store::key_files::KeyFiles::remove_anyway",
    "pigeon_store::key_files::KeyFiles::remove_anyway_preview",
    "pigeon_store::key_files::RemoveAnywayConfirmation::confirmed_by_the_user",
    "pigeon_store::key_files::KeyFiles::change_kind",
    "pigeon_store::key_files::KeyFiles::change_kind_to_t1",
    "pigeon_store::key_files::KeyFiles::create",
    "pigeon_store::key_files::KeyFiles::replace_root_key",
];

/// The `path = "..."` values of the key-protection bans block of `clippy.toml`.
fn banned_in_the_block() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    let begin = text
        .find(BLOCK_BEGIN)
        .expect("the key-protection bans block is in clippy.toml");
    let end = text[begin..]
        .find(BLOCK_END)
        .expect("the key-protection bans block is closed")
        + begin;
    text[begin..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let start = line.find("path = \"")? + "path = \"".len();
            let length = line[start..].find('"')?;
            Some(line[start..start + length].to_owned())
        })
        .collect()
}

#[test]
fn every_key_protection_ban_fires_once() {
    let (success, stderr) =
        run_clippy(&["--features", "lint-negative-controls", "--example", CONTROL]);

    assert!(!success, "the negative control compiled clean:\n{stderr}");
    for entry in ENTRIES {
        let reported = format!("disallowed method `{entry}`");
        assert_eq!(
            stderr.matches(&reported).count(),
            1,
            "{CONTROL} must report `{entry}` once:\n{stderr}"
        );
    }
    assert_eq!(
        stderr.matches("use of a disallowed method").count(),
        ENTRIES.len(),
        "one error per ban, no other:\n{stderr}"
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn every_key_protection_ban_has_a_control_and_every_control_a_ban() {
    let banned = banned_in_the_block();

    let controlled: Vec<&str> = ENTRIES.to_vec();

    assert_eq!(
        banned.len(),
        controlled.len(),
        "the key-protection bans block and the controls differ: {banned:?}"
    );
    for path in &banned {
        assert!(
            controlled.contains(&path.as_str()),
            "the ban on `{path}` has no negative control"
        );
    }
    for entry in &controlled {
        assert!(
            banned.iter().any(|path| path == entry),
            "the control uses `{entry}`, which the key-protection bans block does not ban"
        );
    }
}

/// The first line of the listing grant bans block of the `clippy.toml` of
/// `pigeon-core` and of `pigeon-store`.
const CORE_BLOCK_BEGIN: &str = "# ---- listing grant bans: begin";

/// The last line of that block.
const CORE_BLOCK_END: &str = "# ---- listing grant bans: end";

/// The paths that block bans: the functions that make a fresh unlock.
const CORE_ENTRIES: &[&str] = &[
    "pigeon_crypto::local_protection::unlock_password_only",
    "pigeon_crypto::local_protection::factor_modes::unlock_with_factor",
];

/// The `path = "..."` values of the listing grant bans block of the core file.
fn banned_in_the_core_block(core_directory: &std::path::Path) -> Vec<String> {
    let text = std::fs::read_to_string(core_directory.join("clippy.toml")).unwrap();
    let begin = text
        .find(CORE_BLOCK_BEGIN)
        .expect("the listing grant bans block is in the core clippy.toml");
    let end = text[begin..]
        .find(CORE_BLOCK_END)
        .expect("the listing grant bans block is closed")
        + begin;
    text[begin..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let start = line.find("path = \"")? + "path = \"".len();
            let length = line[start..].find('"')?;
            Some(line[start..start + length].to_owned())
        })
        .collect()
}

#[test]
fn the_core_and_store_bans_on_the_unlock_functions_fire_and_match_their_block() {
    for crate_name in ["core", "store"] {
        let directory = crate_directory().join("..").join(crate_name);
        let banned = banned_in_the_core_block(&directory);
        assert_eq!(
            banned, CORE_ENTRIES,
            "the block of pigeon-{crate_name} and the paths this test runs differ"
        );

        // Only this package is judged (`--no-deps`): `pigeon-key-protection`
        // calls the unlock functions, and a member of the workspace is judged
        // by its own `clippy.toml` in the real run.
        let (success, stderr) = run_clippy_with(
            &[
                "--no-deps",
                "--features",
                "lint-negative-controls",
                "--example",
                CONTROL,
            ],
            Some(&directory),
        );

        assert!(
            !success,
            "the control compiled clean under the bans of pigeon-{crate_name}:\n{stderr}"
        );
        for entry in CORE_ENTRIES {
            let reported = format!("disallowed method `{entry}`");
            assert_eq!(
                stderr.matches(&reported).count(),
                1,
                "{CONTROL} must report `{entry}` once under the bans of pigeon-{crate_name}:\n{stderr}"
            );
        }
    }
}

/// The members other than this package with `pigeon-sdk` in their closure (ADR 0004 section 8),
/// as directories from the workspace root. `tests/clippy_disallowed.rs` holds that their blocks
/// equal the blocks of this package, so the control below only has to fire under their files.
const OTHER_MEMBERS: &[&str] = &["crates/cli", "crates/libp2p-client", "apps/client"];

#[test]
fn every_key_protection_ban_of_the_other_members_fires_once() {
    for member in OTHER_MEMBERS {
        let directory = crate_directory().join("../..").join(member);

        // Only this package is judged (`--no-deps`), as for `pigeon-core` above.
        let (success, stderr) = run_clippy_with(
            &[
                "--no-deps",
                "--features",
                "lint-negative-controls",
                "--example",
                CONTROL,
            ],
            Some(&directory),
        );

        assert!(
            !success,
            "the control compiled clean under the bans of {member}:\n{stderr}"
        );
        for entry in ENTRIES {
            let reported = format!("disallowed method `{entry}`");
            assert_eq!(
                stderr.matches(&reported).count(),
                1,
                "{CONTROL} must report `{entry}` once under the bans of {member}:\n{stderr}"
            );
        }
        assert_eq!(
            stderr.matches("use of a disallowed method").count(),
            ENTRIES.len(),
            "one error per ban under {member}, no other:\n{stderr}"
        );
        assert!(
            !stderr.contains("clippy.toml"),
            "an entry of the clippy.toml of {member} is unusable:\n{stderr}"
        );
    }
}
