// SPDX-License-Identifier: AGPL-3.0-only
//! The bans on writing a seed into a provisioning, on the root key and on the
//! device key in `clippy.toml` fire for every spelling.
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself, as `crates/crypto/tests/clippy_disallowed.rs`
//! does:
//!
//! - negative control: `tests/clippy_controls/forbidden_seed_exits.rs` writes a seed into a provisioning
//!   by `Seed::provision_into` in every spelling, and
//!   `tests/clippy_controls/forbidden_root_key.rs` calls `Unlocked::into_parts` in
//!   every spelling, and
//!   `tests/clippy_controls/forbidden_device_key.rs` calls `DeviceAuthKey::sign` in every
//!   spelling;
//! - coverage: the entries of `clippy.toml` and the entries the control
//!   uses are compared in both directions, so a ban without a control (or a
//!   control without a ban) fails.
//!
//! It needs the toolchain with `clippy` (the `./dev` image has it).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup is a test
// failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/clippy_run.rs"]
mod clippy_run;
use clippy_run::{crate_directory, run_clippy, run_clippy_with};
use std::path::Path;

/// The name of the negative-control example of the seed bans, and where its source is, from
/// the crate directory.
const SEED_CONTROL: &str = "forbidden_seed_exits";
const SEED_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_seed_exits.rs";

/// The `clippy.toml` entry the seed control uses, with how many errors clippy must report for
/// it: one per spelling (the glob import, a macro, the `<T>::` form, a rename, an alias, a method
/// call, a function value, a function pointer, a closure and the path).
const SEED_ENTRIES: &[(&str, usize)] = &[("pigeon_crypto::seed::Seed::provision_into", 10)];

/// The name of the negative-control example of the root-key entries, and where its source is,
/// from the crate directory.
const ROOT_KEY_CONTROL: &str = "forbidden_root_key";
const ROOT_KEY_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_root_key.rs";

/// The `disallowed-methods` entries of the root key that an example can name, with how many
/// errors clippy must report for each: one per spelling (a call, the three paths, the rename, the
/// alias, the glob import, a function value, a closure and the inferred binding).
const ROOT_KEY_METHODS: &[(&str, usize)] =
    &[("pigeon_crypto::local_protection::Unlocked::into_parts", 10)];

/// The `disallowed-types` entry of the root key, with how many errors clippy must report for it:
/// one per place the type is written in `forbidden_root_key`: an import, a renamed import, an
/// alias, a field, a parameter, a return, a generic bound, a turbofish, a parameter spelled through
/// a glob import, and the two mentions of the renamed import (a mention of an alias is no error).
const ROOT_KEY_TYPES: &[(&str, usize)] = &[("pigeon_crypto::local_protection::RootKey", 12)];

/// The name of the negative-control example of the device-key entries, and where its source is,
/// from the crate directory.
const DEVICE_KEY_CONTROL: &str = "forbidden_device_key";
const DEVICE_KEY_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_device_key.rs";

/// The `disallowed-methods` entry of the device key, with how many errors clippy must report for
/// it: one per spelling (a call, the three paths, the rename, the alias, the glob import, a
/// function value, a closure and the inferred key).
const DEVICE_KEY_METHODS: &[(&str, usize)] =
    &[("pigeon_crypto::device_auth::DeviceAuthKey::sign", 10)];

/// Runs clippy on the example `control` and checks that it fails with exactly
/// `entries` reported once per spelling and no other disallowed call.
fn assert_control_is_refused(control: &str, entries: &[(&str, usize)]) {
    assert_control_is_refused_with_types(control, entries, &[]);
}

/// As [`assert_control_is_refused`], and the `disallowed-types` `types` reported once per
/// spelling too, with no other disallowed type.
fn assert_control_is_refused_with_types(
    control: &str,
    entries: &[(&str, usize)],
    types: &[(&str, usize)],
) {
    assert_control_is_refused_under(control, entries, types, None);
}

/// As [`assert_control_is_refused_with_types`], judged by the `clippy.toml` of `conf_dir` (a
/// member of the workspace) instead of this package's own, and only for this package
/// (`--no-deps`), as `tests/key_protection_bans.rs` runs the control of the key-protection rows.
fn assert_control_is_refused_under(
    control: &str,
    entries: &[(&str, usize)],
    types: &[(&str, usize)],
    conf_dir: Option<&Path>,
) {
    let arguments = ["--features", "lint-negative-controls", "--example", control];
    let (success, stderr) = if conf_dir.is_some() {
        let mut with_no_deps = vec!["--no-deps"];
        with_no_deps.extend(arguments);
        run_clippy_with(&with_no_deps, conf_dir)
    } else {
        run_clippy(&arguments)
    };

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
    for (entry, spellings) in types {
        let reported = format!("disallowed type `{entry}`");
        assert_eq!(
            stderr.matches(&reported).count(),
            *spellings,
            "{control} must report `{entry}` once per spelling:\n{stderr}"
        );
    }
    let total_types: usize = types.iter().map(|(_, spellings)| spellings).sum();
    assert_eq!(
        stderr.matches("use of a disallowed type").count(),
        total_types,
        "one error per spelling of a type, no other:\n{stderr}"
    );
    assert!(
        !stderr.contains("clippy.toml"),
        "an entry of clippy.toml is unusable:\n{stderr}"
    );
}

#[test]
fn the_forbidden_seed_exits_are_refused_by_clippy() {
    assert_control_is_refused(SEED_CONTROL, SEED_ENTRIES);
}

#[test]
fn the_forbidden_root_key_spellings_are_refused_by_clippy() {
    assert_control_is_refused_with_types(ROOT_KEY_CONTROL, ROOT_KEY_METHODS, ROOT_KEY_TYPES);
}

#[test]
fn the_forbidden_device_key_spellings_are_refused_by_clippy() {
    assert_control_is_refused(DEVICE_KEY_CONTROL, DEVICE_KEY_METHODS);
}

/// The `path = "..."` values of the `disallowed-methods` array of the crate's
/// `clippy.toml`.
fn banned_paths() -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    text.lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter_map(path_value)
        .collect()
}

/// The `path = "..."` value of one line of `clippy.toml`, if it has one.
fn path_value(line: &str) -> Option<String> {
    let start = line.find("path = \"")? + "path = \"".len();
    let length = line[start..].find('"')?;
    Some(line[start..start + length].to_owned())
}

/// Asserts that `Cargo.toml` registers the control example by its source path and that the
/// source file exists.
fn assert_control_registered(source: &str) {
    let manifest = std::fs::read_to_string(crate_directory().join("Cargo.toml")).unwrap();
    assert!(
        manifest.contains(&format!("path = \"{source}\"")),
        "Cargo.toml must name the control source explicitly"
    );
    assert!(
        crate_directory().join(source).is_file(),
        "the control source is missing"
    );
}

/// Whether a ban is about a seed: a function of `Seed`.
fn is_about_a_seed(path: &str) -> bool {
    path.starts_with("pigeon_crypto::seed::Seed::")
}

#[test]
fn every_seed_ban_has_a_control() {
    let banned = banned_paths();
    let seeds: Vec<&String> = banned.iter().filter(|path| is_about_a_seed(path)).collect();
    assert!(
        seeds.len() >= SEED_ENTRIES.len(),
        "clippy.toml bans no seed function: the check would pass vacuously"
    );
    for path in &seeds {
        assert!(
            SEED_ENTRIES.iter().any(|(entry, _)| entry == path),
            "the ban on `{path}` has no negative control"
        );
    }
    for (entry, _) in SEED_ENTRIES {
        assert!(
            seeds.iter().any(|path| path.as_str() == *entry),
            "the control uses `{entry}`, which clippy.toml does not ban"
        );
    }
}

#[test]
fn the_seed_control_is_registered_with_its_source_path() {
    assert_control_registered(SEED_CONTROL_SOURCE);
}

#[test]
fn the_seed_paths_are_found_in_the_control_source() {
    let source = std::fs::read_to_string(crate_directory().join(SEED_CONTROL_SOURCE)).unwrap();
    for needle in [
        "use pigeon_crypto::seed::*;",
        "seed.provision_into(plaintext)",
        "pigeon_crypto::seed::Seed::provision_into(",
        "<Seed>::provision_into(",
        "RenamedSeed::provision_into(",
        "SeedAlias::provision_into(",
        "= Seed::provision_into;",
        "held.provision_into(target)",
        "through_macro!(",
    ] {
        assert!(
            source.contains(needle),
            "the control lost the shape `{needle}`"
        );
    }
}

/// The `path = "..."` values of the block `name` of the crate's `clippy.toml`, in file order (the
/// methods array, and the types array for the `root key type` block; the type `DeviceState` has
/// no entry).
fn block_bans(name: &str) -> Vec<String> {
    block_rows_in(&crate_directory(), name)
        .iter()
        .filter_map(|row| path_value(row))
        .collect()
}

#[test]
fn every_root_key_ban_has_a_control() {
    let methods = block_bans("root key");
    let types = block_bans("root key type");
    let controlled_methods: Vec<&str> = ROOT_KEY_METHODS.iter().map(|(entry, _)| *entry).collect();
    let controlled_types: Vec<&str> = ROOT_KEY_TYPES.iter().map(|(entry, _)| *entry).collect();
    assert_eq!(
        methods, controlled_methods,
        "the root key method block of clippy.toml and the control differ"
    );
    assert_eq!(
        types, controlled_types,
        "the root key type block of clippy.toml and the control differ"
    );
}

#[test]
fn the_root_key_control_is_registered_with_its_source_path() {
    assert_control_registered(ROOT_KEY_CONTROL_SOURCE);
}

#[test]
fn the_root_key_shapes_are_found_in_the_control_source() {
    let source = std::fs::read_to_string(crate_directory().join(ROOT_KEY_CONTROL_SOURCE)).unwrap();
    for needle in [
        "use pigeon_crypto::local_protection::Unlocked as RenamedUnlocked;",
        "type UnlockedAlias = Unlocked;",
        "use pigeon_crypto::local_protection::*;",
        "unlocked.into_parts()",
        "Unlocked::into_parts(unlocked)",
        "pigeon_crypto::local_protection::Unlocked::into_parts(unlocked)",
        "<Unlocked>::into_parts(unlocked)",
        "RenamedUnlocked::into_parts(unlocked)",
        "UnlockedAlias::into_parts(unlocked)",
        "= Unlocked::into_parts;",
        "held.into_parts()",
        "let (key, _) = unlocked.into_parts();",
        "use pigeon_crypto::local_protection::RootKey;",
        "use pigeon_crypto::local_protection::RootKey as RenamedKey;",
        "type KeyAlias = RootKey;",
        "_key: RootKey,",
        "fn takes_a_key(_key: RootKey)",
        "-> Option<RootKey>",
        "T: Into<RootKey>",
        "Vec::<RootKey>::new()",
        "pub fn takes_a_glob_key(_key: RootKey)",
    ] {
        assert!(
            source.contains(needle),
            "the control lost the shape `{needle}`"
        );
    }
}

#[test]
fn the_device_key_bans_and_their_controls_are_the_same_paths() {
    let mut banned = block_bans("device key");
    let mut controlled: Vec<String> = DEVICE_KEY_METHODS
        .iter()
        .map(|(entry, _)| (*entry).to_owned())
        .collect();
    banned.sort();
    controlled.sort();
    assert_eq!(banned, controlled);
}

#[test]
fn the_device_key_control_is_registered_with_its_source_path() {
    assert_control_registered(DEVICE_KEY_CONTROL_SOURCE);
}

#[test]
fn the_device_key_shapes_are_found_in_the_control_source() {
    let source =
        std::fs::read_to_string(crate_directory().join(DEVICE_KEY_CONTROL_SOURCE)).unwrap();
    for needle in [
        "use pigeon_crypto::device_auth::*;",
        "key.sign(b",
        " DeviceAuthKey::sign(key",
        "pigeon_crypto::device_auth::DeviceAuthKey::sign(key",
        "<DeviceAuthKey>::sign(key",
        "RenamedKey::sign(key",
        "KeyAlias::sign(key",
        "= DeviceAuthKey::sign;",
        "held.sign(b",
        "state.auth_key().sign(b",
    ] {
        assert!(
            source.contains(needle),
            "the control lost the shape `{needle}`"
        );
    }
}

/// The members other than this package with `pigeon-sdk` in their closure (ADR 0004 section 8),
/// as directories from the workspace root: they carry the rows of this package's blocks with the
/// same text.
const OTHER_MEMBERS: &[&str] = &["crates/cli", "crates/libp2p-client", "apps/client"];

/// The blocks of the methods array that those members carry, and the one of the types array.
const SHARED_BLOCKS: &[&str] = &["device key", "key-protection", "root key", "seed"];
const SHARED_TYPE_BLOCK: &str = "root key type";

/// The directory of a member of [`OTHER_MEMBERS`].
fn member_directory(member: &str) -> std::path::PathBuf {
    crate_directory().join("../..").join(member)
}

/// The rows (the lines that are not comments) of the block `name` of the `clippy.toml` in
/// `directory`, whole, so a changed reason shows.
fn block_rows_in(directory: &Path, name: &str) -> Vec<String> {
    let text = std::fs::read_to_string(directory.join("clippy.toml")).unwrap();
    let mut inside = false;
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with(&format!("# ---- {name} bans: begin")) {
            assert!(!inside, "a {name} block opens inside another");
            inside = true;
        } else if line.starts_with(&format!("# ---- {name} bans: end")) {
            assert!(inside, "a {name} block ends before it opens");
            inside = false;
        } else if inside && !line.starts_with('#') {
            rows.push(line.to_owned());
        }
    }
    assert!(
        !inside,
        "a {name} block never ends in {}",
        directory.display()
    );
    rows
}

#[test]
fn the_other_members_carry_the_blocks_of_this_package_with_the_same_text() {
    for name in SHARED_BLOCKS.iter().chain(&[SHARED_TYPE_BLOCK]) {
        let own = block_rows_in(&crate_directory(), name);
        assert!(
            !own.is_empty(),
            "the {name} block of this package has no row: the comparison would pass vacuously"
        );
        for member in OTHER_MEMBERS {
            let directory = member_directory(member);
            assert_eq!(
                block_rows_in(&directory, name),
                own,
                "the {name} block of {member} differs from clippy.toml of pigeon-sdk"
            );
        }
    }
}

#[test]
fn the_seed_root_key_and_device_key_bans_fire_under_the_other_members() {
    for member in OTHER_MEMBERS {
        let directory = member_directory(member);
        assert_control_is_refused_under(SEED_CONTROL, SEED_ENTRIES, &[], Some(&directory));
        assert_control_is_refused_under(
            ROOT_KEY_CONTROL,
            ROOT_KEY_METHODS,
            ROOT_KEY_TYPES,
            Some(&directory),
        );
        assert_control_is_refused_under(
            DEVICE_KEY_CONTROL,
            DEVICE_KEY_METHODS,
            &[],
            Some(&directory),
        );
    }
}
