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
//!   type alias and a method value, and
//!   `tests/clippy_controls/forbidden_seed_reads.rs` reads a seed by the two
//!   parsers and `Account::seed` in every spelling (PS-766);
//! - coverage: the signer entries of `clippy.toml` and the entries the control
//!   uses are compared in both directions, so a ban without a control (or a
//!   control without a ban) fails.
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
/// source is under `tests/clippy_controls/`, beside the other control sources
/// that no product build reads (PS-960, SL-HOLD-PS960 H10; PS-1096,
/// SL-HOLD-PS1096-REV-r2).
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

/// The name of the negative-control example of the seed bans (PS-766), and where its source
/// is, from the crate directory.
const SEED_CONTROL: &str = "forbidden_seed_reads";
const SEED_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_seed_reads.rs";

/// The `clippy.toml` entries the seed control uses, with how many errors clippy must report for
/// each: one per spelling (the glob import, a macro, the `<T>::` form, a rename, an alias, a
/// function value, a function pointer, a closure, the path, and for `Account::seed` a constant).
const SEED_ENTRIES: &[(&str, usize)] = &[
    ("pigeon_crypto::seed::Seed::from_provisioning", 11),
    ("pigeon_crypto::seed::Seed::parse_typed", 7),
    ("pigeon_core::account::Account::seed", 12),
];

/// The seed entries that no example can name, because the item is `pub(crate)`: the control of
/// each is its pinned `#[expect(clippy::disallowed_methods)]` in the crate (the provisioning
/// writer `src/linking/wire/provisioning.rs`, `src/linking/new_device_side/new_device/draft.rs`,
/// `src/new_device_draft/{drafter,linked_facts,publish}.rs`, `src/profile/stored_seed.rs` and the
/// test helpers of `src/test_seed.rs`), which fails `clippy -D warnings` once the entry stops
/// firing.
const SEED_ENTRIES_CONTROLLED_IN_CRATE: &[&str] = &[
    "pigeon_sdk::device_account::DeviceAccount::seed",
    "pigeon_sdk::profile::Profile::stored_seed",
    "pigeon_sdk::linking::AcceptedProvisioning::seed",
    "pigeon_sdk::linking::ProvisionedSeed::seed",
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

#[test]
fn the_forbidden_seed_reads_are_refused_by_clippy() {
    assert_control_is_refused(SEED_CONTROL, SEED_ENTRIES);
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

/// Whether a ban is about reading a seed: the two parsers of `Seed` and a method that lends or opens a
/// seed (PS-766).
fn reads_a_seed(path: &str) -> bool {
    path.starts_with("pigeon_crypto::seed::Seed::")
        || path.ends_with("::seed")
        || path.ends_with("::stored_seed")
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
fn the_trusted_revocation_control_is_registered_with_its_source_path() {
    let manifest = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("path = \"{TRUSTED_CONTROL_SOURCE}\"")),
        "Cargo.toml must name the control source explicitly"
    );
    assert!(
        crate_directory().join(TRUSTED_CONTROL_SOURCE).is_file(),
        "the control source is missing"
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
fn every_seed_ban_has_a_control() {
    let banned = banned_paths();
    let reads: Vec<&String> = banned.iter().filter(|path| reads_a_seed(path)).collect();
    assert!(
        reads.len() > SEED_ENTRIES.len(),
        "clippy.toml bans too few seed reads: the check would pass vacuously"
    );
    for path in &reads {
        assert!(
            SEED_ENTRIES.iter().any(|(entry, _)| entry == path)
                || SEED_ENTRIES_CONTROLLED_IN_CRATE.contains(&path.as_str()),
            "the ban on `{path}` has no negative control"
        );
    }
    for (entry, _) in SEED_ENTRIES {
        assert!(
            reads.iter().any(|path| path.as_str() == *entry),
            "the control uses `{entry}`, which clippy.toml does not ban"
        );
    }
    for entry in SEED_ENTRIES_CONTROLLED_IN_CRATE {
        assert!(
            banned.iter().any(|path| path == entry),
            "clippy.toml does not ban `{entry}`"
        );
    }
}

#[test]
fn the_seed_control_is_registered_with_its_source_path() {
    let manifest = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("path = \"{SEED_CONTROL_SOURCE}\"")),
        "Cargo.toml must name the control source explicitly"
    );
    assert!(
        crate_directory().join(SEED_CONTROL_SOURCE).is_file(),
        "the control source is missing"
    );
}

#[test]
fn the_seed_paths_are_found_in_the_control_source() {
    let source = std::fs::read_to_string(crate_directory().join(SEED_CONTROL_SOURCE)).unwrap();
    for needle in [
        "use pigeon_crypto::seed::*;",
        "pigeon_crypto::seed::Seed::from_provisioning(b\"x\")",
        "<Seed>::from_provisioning(",
        "RenamedSeed::from_provisioning(",
        "SeedAlias::from_provisioning(",
        "= Seed::from_provisioning;",
        "map(Seed::from_provisioning)",
        "<Seed>::parse_typed(",
        "RenamedSeed::parse_typed(",
        "SeedAlias::parse_typed(",
        "= Seed::parse_typed;",
        "pigeon_crypto::seed::Seed::parse_typed(",
        "use pigeon_core::account::*;",
        "account.seed()",
        "Account::seed(account)",
        "<Account>::seed(account)",
        "RenamedAccount::seed(account)",
        "AccountAlias::seed(account)",
        "= Account::seed;",
        "pigeon_core::account::Account::seed(account)",
        "map(Account::seed)",
        "AS_A_CONSTANT: for<'a> fn(&'a Account) -> &'a Seed = Account::seed;",
    ] {
        assert!(
            source.contains(needle),
            "the control lost the shape `{needle}`"
        );
    }
}
