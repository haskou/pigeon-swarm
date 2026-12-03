// SPDX-License-Identifier: AGPL-3.0-only
//! The bans on signing an own `DeviceList`, on signing the first records of an
//! account and on applying unsigned tombstones in `clippy.toml` fire for every
//! spelling.
//!
//! A lint rule that names something unreachable silently forbids nothing, so
//! this test runs clippy itself, as `crates/crypto/tests/clippy_disallowed.rs`
//! does:
//!
//! - negative control: `examples/forbidden_device_list_signers.rs` signs a list
//!   by a method call, a fully qualified path, a `use ... as` rename, a function
//!   value and a glob import, and clippy must report one error for each;
//!   `examples/forbidden_device_list_signers.rs` also signs the first records by
//!   the four shapes that apply to a free function, and
//!   `tests/clippy_controls/forbidden_trusted_revocations.rs` applies unsigned
//!   tombstones by a method call, a fully qualified path, the `<T>::` form, a
//!   type alias and a method value, and
//!   `tests/clippy_controls/forbidden_seed_reads.rs` reads a seed by the two
//!   parsers and `Account::seed` in every spelling, and
//!   `tests/clippy_controls/forbidden_root_key.rs` calls `Unlocked::into_parts` in
//!   every spelling, and
//!   `tests/clippy_controls/forbidden_device_key.rs` calls `DeviceState::auth_key` and
//!   `DeviceAuthKey::sign` in every spelling;
//! - coverage: the signer entries of `clippy.toml` and the entries the control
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
use clippy_run::{crate_directory, run_clippy};

/// The name of the negative-control example of the signers.
const CONTROL: &str = "forbidden_device_list_signers";

/// The name of the negative-control example of the unsigned tombstones. Its
/// source is under `tests/clippy_controls/`, beside the other control sources
/// that no product build reads.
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
    // glob import.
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

/// The name of the negative-control example of the seed bans, and where its source is, from
/// the crate directory.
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
/// `src/new_device_draft/{drafter,linked_facts,publish}.rs`, `src/profile/stored_seed.rs`, the test
/// helpers of `src/test_seed.rs` and the test helper `stored_seed` of
/// `src/profile/test_mailboxes.rs`), which fails `clippy -D warnings` once the entry stops firing.
const SEED_ENTRIES_CONTROLLED_IN_CRATE: &[&str] = &[
    "pigeon_sdk::device_account::DeviceAccount::seed",
    "pigeon_sdk::profile::capability::vault::Vault::stored_seed",
    "pigeon_sdk::linking::AcceptedProvisioning::seed",
    "pigeon_sdk::linking::ProvisionedSeed::seed",
];

/// The name of the negative-control example of the root-key entries, and where its source is,
/// from the crate directory.
const ROOT_KEY_CONTROL: &str = "forbidden_root_key";
const ROOT_KEY_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_root_key.rs";

/// The `disallowed-methods` entries of the root key that an example can name, with how many
/// errors clippy must report for each: one per spelling (a call, the three paths, the rename, the
/// alias, the glob import, a function value, a closure and the inferred binding).
const ROOT_KEY_METHODS: &[(&str, usize)] =
    &[("pigeon_crypto::local_protection::Unlocked::into_parts", 10)];

/// The root-key entries that no example can name, because the function is `pub(super)` or
/// `pub(in crate::profile)`: the control of each is its pinned
/// `#[expect(clippy::disallowed_methods)]` at its callers in the crate, which fails
/// `clippy -D warnings` once the entry stops firing. The pins are `src/profile/open/from.rs`
/// (`unlock` and `create`, each a binding with no type spelled), `src/profile/create.rs`
/// (`write_new_key_files`), `src/profile/held_lock.rs` (the signature pin of `unlock`, a `let` in
/// a const block), `src/profile/key_protection/staged/tests.rs` (`write_new_key_files`) and
/// `src/profile/tests/device_id.rs` (`create`). Every pin is a `let` or an expression statement,
/// the kinds a pinned suppression site admits for a method.
const ROOT_KEY_ENTRIES_CONTROLLED_IN_CRATE: &[&str] = &[
    "pigeon_sdk::profile::key_unlock::unlock",
    "pigeon_sdk::profile::create::create",
    "pigeon_sdk::profile::key_protection::set_up::write_new_key_files",
];

/// The name of the negative-control example of the device-key entries, and where its source is,
/// from the crate directory.
const DEVICE_KEY_CONTROL: &str = "forbidden_device_key";
const DEVICE_KEY_CONTROL_SOURCE: &str = "tests/clippy_controls/forbidden_device_key.rs";

/// The `disallowed-methods` entries of the device key, with how many errors clippy must report for
/// each: one per spelling (a call, the three paths, the rename, the alias, the glob import, a
/// function value, a closure and the inferred key).
const DEVICE_KEY_METHODS: &[(&str, usize)] = &[
    ("pigeon_store::device_state::DeviceState::auth_key", 10),
    ("pigeon_crypto::device_auth::DeviceAuthKey::sign", 10),
];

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

#[test]
fn the_forbidden_root_key_spellings_are_refused_by_clippy() {
    assert_control_is_refused(ROOT_KEY_CONTROL, ROOT_KEY_METHODS);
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

/// Whether a ban is about signing a `DeviceList`: a method of the
/// `RecordSigner`, a function of the core's `own_list` module or the core's
/// `registration` module, which signs the first list.
fn signs_a_device_list(path: &str) -> bool {
    path.contains("::RecordSigner::")
        || path.starts_with("pigeon_core::own_list::")
        || path.starts_with("pigeon_core::registration::")
}

/// Whether a ban is about a method of the `VerifiedDeviceList`.
fn is_a_verified_device_list_method(path: &str) -> bool {
    path.contains("::VerifiedDeviceList::")
}

/// Whether a ban is about reading a seed: the two parsers of `Seed` and a method that lends or
/// opens a seed.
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
    assert_control_registered(TRUSTED_CONTROL_SOURCE);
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
    assert_control_registered(SEED_CONTROL_SOURCE);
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

/// The `path = "..."` values of the block `name` of the crate's `clippy.toml`: the lines between
/// the `<name> bans: begin` and `<name> bans: end` markers (one block, in the methods array; the
/// types `RootKey` and `DeviceState` have no entry).
fn block_bans(name: &str) -> Vec<String> {
    let text = std::fs::read_to_string(crate_directory().join("clippy.toml")).unwrap();
    let mut inside = false;
    let mut paths = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        if line.starts_with(&format!("# ---- {name} bans: begin")) {
            assert!(!inside, "a {name} block opens inside another");
            inside = true;
        } else if line.starts_with(&format!("# ---- {name} bans: end")) {
            assert!(inside, "a {name} block ends before it opens");
            inside = false;
        } else if inside && let Some(path) = path_value(line) {
            paths.push(path);
        }
    }
    assert!(!inside, "a {name} block never ends");
    paths
}

#[test]
fn every_root_key_ban_has_a_control() {
    let banned = block_bans("root key");
    let examples = ROOT_KEY_METHODS.iter().map(|(entry, _)| *entry);
    let expected = examples.clone().count() + ROOT_KEY_ENTRIES_CONTROLLED_IN_CRATE.len();
    assert_eq!(
        banned.len(),
        expected,
        "the root key blocks of clippy.toml and the controls differ: {banned:?}"
    );
    for path in &banned {
        assert!(
            examples.clone().any(|entry| entry == path)
                || ROOT_KEY_ENTRIES_CONTROLLED_IN_CRATE.contains(&path.as_str()),
            "the ban on `{path}` has no negative control"
        );
    }
    for entry in examples.chain(ROOT_KEY_ENTRIES_CONTROLLED_IN_CRATE.iter().copied()) {
        assert!(
            banned.iter().any(|path| path == entry),
            "the control uses `{entry}`, which the root key blocks of clippy.toml do not ban"
        );
    }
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
        "use pigeon_store::device_state::*;",
        "use pigeon_crypto::device_auth::*;",
        "state.auth_key();",
        " DeviceState::auth_key(state)",
        "pigeon_store::device_state::DeviceState::auth_key(state)",
        "<DeviceState>::auth_key(state)",
        "RenamedState::auth_key(state)",
        "StateAlias::auth_key(state)",
        "= DeviceState::auth_key;",
        "held.auth_key()",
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
