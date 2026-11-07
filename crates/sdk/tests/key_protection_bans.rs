// SPDX-License-Identifier: AGPL-3.0-only
//! The key-protection bans of `clippy.toml` fire for every spelling (card
//! PS-959, holder SL-HOLD-PS959-r3 3/8 H13, guard G1).
//!
//! The bans keep every root-key creation, unlock and re-wrap, every call of the
//! T1 store and every attempt-list and kind-change step of the store inside
//! `profile::key_protection`, so no later path of the crate writes a lower tier
//! than the selection gives or removes an item of the credential store. A ban
//! that names something unreachable silently forbids nothing, so this test runs
//! clippy itself:
//!
//! - negative control: `examples/forbidden_key_protection_calls.rs` reaches
//!   each banned item once (a rename, a glob import, a type alias, the `<T>::`
//!   form, a function value, a call through `&dyn FactorSource`), and clippy
//!   must report exactly one error for each; the crate-private
//!   `draft_root_key`, which no example can name, has its control inside the
//!   crate (`src/profile/key_protection/ban_control.rs`, compiled only for the
//!   library's tests with the same feature), which must report exactly one
//!   error, for that ban;
//! - coverage: the entries of the PS-959 block of `clippy.toml` and the entries
//!   the control uses are compared in both directions;
//! - positive control: the library and its tests pass the same lints, so every
//!   product and test site carries its `#[expect]`.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it) and runs in
//! the nextest group of the tests that start cargo.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

/// The negative-control example.
const CONTROL: &str = "forbidden_key_protection_calls";

/// The first line of the PS-959 block of `clippy.toml`.
const BLOCK_BEGIN: &str = "# ---- PS-959 key-protection bans: begin";

/// The last line of the PS-959 block of `clippy.toml`.
const BLOCK_END: &str = "# ---- PS-959 key-protection bans: end";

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
    "pigeon_store::key_files::KeyFiles::change_kind",
    "pigeon_store::key_files::KeyFiles::change_kind_to_t1",
];

/// The banned crate-private paths, reached once by the control inside the
/// crate (`src/profile/key_protection/ban_control.rs`).
const INTERNAL_ENTRIES: &[&str] = &["pigeon_sdk::profile::key_protection::set_up::draft_root_key"];

fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `cargo` this file starts, without `CLIPPY_CONF_DIR`: set by a nextest
/// setup script or the caller's shell it would point clippy at another
/// configuration file (PS-789).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
}

/// Runs `cargo clippy` for this package with `extra` arguments and the
/// disallowed lints denied (every other warning allowed), returning (success,
/// stderr).
fn run_clippy(extra: &[&str]) -> (bool, String) {
    let output = cargo_command()
        .args(["clippy", "--locked", "--manifest-path"])
        .arg(crate_directory().join("Cargo.toml"))
        .args(extra)
        .args([
            "--",
            "-A",
            "warnings",
            "-D",
            "clippy::disallowed_methods",
            "-D",
            "clippy::disallowed_types",
        ])
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .expect("cargo clippy can be started");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The `path = "..."` values of the PS-959 block of `clippy.toml`.
fn banned_in_the_block() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    let begin = text
        .find(BLOCK_BEGIN)
        .expect("the PS-959 block is in clippy.toml");
    let end = text[begin..]
        .find(BLOCK_END)
        .expect("the PS-959 block is closed")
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
fn every_cargo_command_of_this_file_drops_clippy_conf_dir() {
    let dropped = cargo_command()
        .get_envs()
        .any(|(name, value)| name == "CLIPPY_CONF_DIR" && value.is_none());
    assert!(
        dropped,
        "CLIPPY_CONF_DIR must be removed from the child environment"
    );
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

    let controlled: Vec<&str> = ENTRIES.iter().chain(INTERNAL_ENTRIES).copied().collect();

    assert_eq!(
        banned.len(),
        controlled.len(),
        "the PS-959 block and the controls differ: {banned:?}"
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
            "the control uses `{entry}`, which the PS-959 block does not ban"
        );
    }
}

#[test]
fn the_crate_private_ban_fires_once_inside_the_crate() {
    let (success, stderr) =
        run_clippy(&["--features", "lint-negative-controls", "--lib", "--tests"]);

    assert!(
        !success,
        "the control inside the crate compiled clean:\n{stderr}"
    );
    for entry in INTERNAL_ENTRIES {
        let reported = format!("disallowed method `{entry}`");
        assert_eq!(
            stderr.matches(&reported).count(),
            1,
            "the control inside the crate must report `{entry}` once:\n{stderr}"
        );
    }
    assert_eq!(
        stderr.matches("use of a disallowed method").count(),
        INTERNAL_ENTRIES.len(),
        "one error per crate-private ban, no other:\n{stderr}"
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn the_library_and_its_tests_pass_the_key_protection_bans() {
    let (success, stderr) = run_clippy(&["--lib", "--tests"]);

    assert!(success, "a site of a banned item has no expect:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}
