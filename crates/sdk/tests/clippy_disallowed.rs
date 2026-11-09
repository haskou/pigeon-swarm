// SPDX-License-Identifier: AGPL-3.0-only
//! The bans on signing an own `DeviceList`, on signing the first records of an
//! account and on applying unsigned tombstones in `clippy.toml` fire for every
//! spelling (card PS-816, criterion 4; SL-PS401-r2 follow-up; PS-960).
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself, as `crates/crypto/tests/clippy_disallowed.rs`
//! does:
//!
//! - negative control: `examples/forbidden_device_list_signers.rs` signs a list
//!   by a method call, a fully qualified path, a `use ... as` rename, a function
//!   value and a glob import, and clippy must report one error for each;
//!   `examples/forbidden_device_list_signers.rs` also signs the first records
//!   by the four shapes that apply to a free function, and
//!   `tests/clippy_controls/forbidden_trusted_revocations.rs` applies unsigned
//!   tombstones by a method call, a fully qualified path, the `<T>::` form, a
//!   type alias and a method value;
//! - coverage: the signer entries of `clippy.toml` and the entries the control
//!   uses are compared in both directions, so a ban without a control (or a
//!   control without a ban) fails;
//! - positive control: the library itself passes the same lints, with no warning
//!   about an unusable `clippy.toml` entry.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;
use std::process::Command;

/// The name of the negative-control example of the signers.
const CONTROL: &str = "forbidden_device_list_signers";

/// The name of the negative-control example of the unsigned tombstones. Its
/// source is under `tests/clippy_controls/`, where the crypto scan of the
/// function admits it as a listed test caller (PS-960, SL-HOLD-PS960 H10;
/// PS-1096, SL-HOLD-PS1096-REV-r2).
const TRUSTED_CONTROL: &str = "forbidden_trusted_revocations";

/// Where the source of [`TRUSTED_CONTROL`] is, from the crate directory.
const TRUSTED_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_trusted_revocations.rs";

/// The `clippy.toml` entries the control uses, with how many errors clippy
/// must report for each: one per spelling.
const ENTRIES: &[(&str, usize)] = &[
    // A method call and the fully qualified path.
    (
        "pigeon_crypto::identity_records::RecordSigner::device_list",
        2,
    ),
    (
        "pigeon_crypto::identity_records::RecordSigner::device_list_with_intent",
        2,
    ),
    // A `use ... as` rename, a function value and a glob import.
    ("pigeon_core::own_list::sign_own_list", 3),
    // The fully qualified path, a `use ... as` rename, a function value and a
    // glob import (PS-960).
    ("pigeon_core::registration::first_records", 4),
];

/// The `clippy.toml` entries the trusted-revocation control uses, with how
/// many errors clippy must report for each: a method call, the fully
/// qualified path, the `<T>::` form, a type alias and a method value.
const TRUSTED_ENTRIES: &[(&str, usize)] = &[
    (
        "pigeon_crypto::identity_records::device_list::VerifiedDeviceList::with_trusted_revocations",
        5,
    ),
    (
        "pigeon_crypto::identity_records::device_list::VerifiedDeviceList::restricted_to_allowed_pairs",
        5,
    ),
];

fn crate_directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every `cargo` this file starts. `CLIPPY_CONF_DIR` is removed: set by a
/// nextest setup script or the caller's shell it would point clippy at another
/// configuration file, and the controls would judge that file instead of the
/// crate's own `clippy.toml` (PS-789).
fn cargo_command() -> Command {
    let mut command = Command::new(env!("CARGO"));
    command.env_remove("CLIPPY_CONF_DIR");
    command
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

/// Runs clippy on the example `control` and checks that it fails with exactly
/// `entries` reported once per spelling and no other disallowed call.
fn assert_control_is_refused(control: &str, entries: &[(&str, usize)]) {
    let (success, stderr) =
        run_clippy(&["--features", "lint-negative-controls", "--example", control]);

    assert!(!success, "the negative control compiled clean:\n{stderr}");
    for (entry, spellings) in entries {
        let reported = format!("disallowed method `{entry}`");
        assert_eq!(
            stderr.matches(&reported).count(),
            *spellings,
            "{control} must report `{entry}` once per spelling:\n{stderr}"
        );
    }
    let total: usize = entries.iter().map(|(_, spellings)| spellings).sum();
    assert_eq!(
        stderr.matches("use of a disallowed method").count(),
        total,
        "one error per spelling, no other:\n{stderr}"
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn the_forbidden_device_list_signers_are_refused_by_clippy() {
    assert_control_is_refused(CONTROL, ENTRIES);
}

#[test]
fn the_forbidden_trusted_revocation_calls_are_refused_by_clippy() {
    assert_control_is_refused(TRUSTED_CONTROL, TRUSTED_ENTRIES);
}

/// The `path = "..."` values of the `disallowed-methods` array of the crate's
/// `clippy.toml`.
fn banned_paths() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(|line| {
            let start = line.find("path = \"")? + "path = \"".len();
            let length = line[start..].find('"')?;
            Some(line[start..start + length].to_owned())
        })
        .collect()
}

/// Whether a ban is about signing a `DeviceList`: a method of the
/// `RecordSigner`, a function of the core's `own_list` module or the core's
/// `registration` module, which signs the first list (PS-960).
fn signs_a_device_list(path: &str) -> bool {
    path.contains("::RecordSigner::")
        || path.starts_with("pigeon_core::own_list::")
        || path.starts_with("pigeon_core::registration::")
}

/// Whether a ban is about a method of the `VerifiedDeviceList` (PS-960).
fn is_a_verified_device_list_method(path: &str) -> bool {
    path.contains("::VerifiedDeviceList::")
}

#[test]
fn every_device_list_signer_ban_has_a_control() {
    let banned = banned_paths();
    let signers: Vec<&String> = banned
        .iter()
        .filter(|path| signs_a_device_list(path))
        .collect();
    assert!(
        signers.len() >= ENTRIES.len(),
        "clippy.toml bans no device-list signer: the check would pass vacuously"
    );
    for path in &signers {
        assert!(
            ENTRIES.iter().any(|(entry, _)| entry == path),
            "the ban on `{path}` has no negative control"
        );
    }
    for (entry, _) in ENTRIES {
        assert!(
            signers.iter().any(|path| path.as_str() == *entry),
            "the control uses `{entry}`, which clippy.toml does not ban"
        );
    }
}

#[test]
fn every_trusted_revocation_ban_has_a_control() {
    let banned = banned_paths();
    let methods: Vec<&String> = banned
        .iter()
        .filter(|path| is_a_verified_device_list_method(path))
        .collect();
    assert!(
        methods.len() >= TRUSTED_ENTRIES.len(),
        "clippy.toml bans no VerifiedDeviceList method: the check would pass vacuously"
    );
    for path in &methods {
        assert!(
            TRUSTED_ENTRIES.iter().any(|(entry, _)| entry == path),
            "the ban on `{path}` has no negative control"
        );
    }
    for (entry, _) in TRUSTED_ENTRIES {
        assert!(
            methods.iter().any(|path| path.as_str() == *entry),
            "the control uses `{entry}`, which clippy.toml does not ban"
        );
    }
}

#[test]
fn the_trusted_revocation_control_is_a_listed_caller_of_the_crypto_scan() {
    let manifest = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("path = \"{TRUSTED_CONTROL_SOURCE}\"")),
        "Cargo.toml must name the control source explicitly"
    );
    assert!(
        crate_directory().join(TRUSTED_CONTROL_SOURCE).is_file(),
        "the control source is missing"
    );
    assert!(
        !crate_directory()
            .join(format!("examples/{TRUSTED_CONTROL}.rs"))
            .exists(),
        "the control must not sit in examples/, which the crypto scan reads without a list entry"
    );
    // The crypto scan reads `tests/` and admits only the files of its closed
    // list: the control must be on it, or that scan fails on the control.
    let scan =
        std::fs::read_to_string(crate_directory().join("../crypto/tests/trusted_revocations.rs"))
            .unwrap();
    assert!(
        scan.contains(&format!("\"crates/sdk/{TRUSTED_CONTROL_SOURCE}\"")),
        "crates/crypto/tests/trusted_revocations.rs must list the control as a test caller"
    );
}

#[test]
fn the_banned_signer_paths_are_found_in_the_control_source() {
    let source =
        std::fs::read_to_string(crate_directory().join(format!("examples/{CONTROL}.rs"))).unwrap();
    for needle in [
        "signer.device_list(",
        "RecordSigner::device_list(",
        "signer.device_list_with_intent(",
        "RecordSigner::device_list_with_intent(",
        "sign_own_list as renamed_signer",
        "pigeon_core::own_list::sign_own_list;",
        "use pigeon_core::own_list::*;",
        "pigeon_core::registration::first_records(",
        "registration::first_records as renamed_first_records;",
        "pigeon_core::registration::first_records;",
        "use pigeon_core::registration::*;",
    ] {
        assert!(
            source.contains(needle),
            "the control lost the shape `{needle}`"
        );
    }
}

#[test]
fn the_trusted_revocation_paths_are_found_in_the_control_source() {
    let source = std::fs::read_to_string(crate_directory().join(TRUSTED_CONTROL_SOURCE)).unwrap();
    for needle in [
        "list.with_trusted_revocations(",
        "VerifiedDeviceList::with_trusted_revocations(list",
        "<VerifiedDeviceList>::with_trusted_revocations(",
        "type Held = VerifiedDeviceList;",
        "Held::with_trusted_revocations(",
        "= VerifiedDeviceList::with_trusted_revocations;",
        "list.restricted_to_allowed_pairs(",
        "VerifiedDeviceList::restricted_to_allowed_pairs(list",
        "<VerifiedDeviceList>::restricted_to_allowed_pairs(",
        "Held::restricted_to_allowed_pairs(",
        "= VerifiedDeviceList::restricted_to_allowed_pairs;",
    ] {
        assert!(
            source.contains(needle),
            "the control lost the shape `{needle}`"
        );
    }
}

#[test]
fn the_library_passes_the_disallowed_lints() {
    let (success, stderr) = run_clippy(&["--lib"]);

    assert!(success, "the library uses a forbidden item:\n{stderr}");
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}
