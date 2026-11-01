// SPDX-License-Identifier: AGPL-3.0-only
//! `VerifiedDeviceList::with_trusted_revocations` (card PS-469): a verifier
//! applies the revocations its own profile stored (learned earlier through
//! `learn_from_stale`, both signatures verified then) to the list it holds.
//! Real `XEdDSA` and ML-DSA-65 keys, real device keys, real signatures; no
//! doubles.
//!
//! The function checks no signature, so the second half of this file is the
//! guard on who may call it: product source outside the definition names it
//! only in [`ALLOWED_CALLERS`] (the SDK stored-contact path, PS-464).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]
// The scanner module is shared with `source_rules.rs`; this file uses only
// `code_only`.
#![allow(dead_code)]

#[path = "source_scan/mod.rs"]
mod source_scan;
mod support;

use std::fs;
use std::path::{Component, Path, PathBuf};

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{DeviceSet, DeviceStatus, VerifiedDeviceList};
use pigeon_crypto::seed::Seed;
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use source_scan::code_only;
use support::SEED_V1;

/// The files outside `crates/crypto` that may name the function: the SDK
/// stored-contact path (PS-464), whose module documentation says who writes the
/// set and why reading it back is trusted. Paths are relative to the
/// repository root.
const ALLOWED_CALLERS: &[&str] = &["crates/sdk/src/contacts/revoked.rs"];

/// The function under guard.
const GUARDED_NAME: &str = "with_trusted_revocations";

struct Account {
    seed: Seed,
}

impl Account {
    fn new() -> Self {
        Self {
            seed: Seed::from_provisioning(SEED_V1).expect("canonical test seed"),
        }
    }

    /// The signed list `devices` at `version`, verified as a contact would.
    fn verified(&self, version: u64, devices: &DeviceSet) -> VerifiedDeviceList {
        let identity = self.seed.identity().expect("identity");
        let identity_pq = self.seed.identity_pq().expect("pq identity");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(version, devices).expect("signed");
        VerifiedDeviceList::verify(&bytes, signer.keys(), None).expect("verifies")
    }

    /// A newer signed list, joined to `held` the way a contact joins it.
    fn join_newer(
        &self,
        held: &VerifiedDeviceList,
        version: u64,
        devices: &DeviceSet,
    ) -> VerifiedDeviceList {
        let identity = self.seed.identity().expect("identity");
        let identity_pq = self.seed.identity_pq().expect("pq identity");
        let signer = RecordSigner::new(&identity, &identity_pq).expect("signer");
        let bytes = signer.device_list(version, devices).expect("signed");
        VerifiedDeviceList::verify(&bytes, signer.keys(), Some(held)).expect("joins")
    }
}

fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public")
}

fn id(number: u8) -> DeviceId {
    DeviceId::new(number).expect("valid id")
}

/// A set of listed devices, each `(id, key)` added by the owner's operation.
fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (number, key) in entries {
        set.add(id(*number), *key).expect("free id");
    }
    set
}

#[test]
fn a_listed_key_becomes_revoked_and_keeps_its_id() {
    let (laptop, phone) = (new_key(), new_key());
    let held = Account::new().verified(5, &listed(&[(1, laptop), (2, phone)]));

    // The stored set names the phone under another id: the held id wins.
    let after = held.with_trusted_revocations(&[(id(9), phone)]).unwrap();

    assert_eq!(
        after.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
    assert_eq!(after.active_device(id(2)), None);
    assert_eq!(
        after.devices().status(&laptop),
        Some(DeviceStatus::Active(id(1)))
    );
}

#[test]
fn a_revoked_key_stays_revoked_when_a_later_list_lists_it() {
    let account = Account::new();
    let (laptop, phone) = (new_key(), new_key());
    let held = account.verified(5, &listed(&[(1, laptop), (2, phone)]));
    let after = held.with_trusted_revocations(&[(id(2), phone)]).unwrap();

    // An owner device that never saw the revocation publishes a higher list
    // that still lists the phone.
    let joined = account.join_newer(&after, 7, &listed(&[(1, laptop), (2, phone)]));

    assert_eq!(
        joined.devices().status(&phone),
        Some(DeviceStatus::Revoked(id(2)))
    );
}

#[test]
fn the_held_version_and_account_are_kept() {
    let held = Account::new().verified(5, &listed(&[(1, new_key())]));

    let after = held
        .with_trusted_revocations(&[(id(2), new_key())])
        .unwrap();

    assert_eq!(after.version(), held.version());
    assert_eq!(after.account_id(), held.account_id());
}

#[test]
fn an_unknown_key_is_added_revoked_under_its_id_and_is_never_active() {
    let account = Account::new();
    let (laptop, unknown) = (new_key(), new_key());
    let held = account.verified(5, &listed(&[(1, laptop)]));

    let after = held.with_trusted_revocations(&[(id(3), unknown)]).unwrap();

    assert_eq!(
        after.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(after.active_device(id(3)), None);
    // A later list that lists the key as a live device does not activate it.
    let joined = account.join_newer(&after, 7, &listed(&[(1, laptop), (3, unknown)]));
    assert_eq!(
        joined.devices().status(&unknown),
        Some(DeviceStatus::Revoked(id(3)))
    );
    assert_eq!(joined.active_device(id(3)), None);
}

#[test]
fn an_empty_set_returns_an_equal_list() {
    let held = Account::new().verified(5, &listed(&[(1, new_key()), (2, new_key())]));

    assert_eq!(held.with_trusted_revocations(&[]).unwrap(), held);
}

#[test]
fn applying_the_set_twice_changes_nothing() {
    let held = Account::new().verified(5, &listed(&[(1, new_key()), (2, new_key())]));
    let listed_key = held.devices().active()[1].1;
    let revoked = [(id(2), listed_key), (id(4), new_key()), (id(4), new_key())];

    let once = held.with_trusted_revocations(&revoked).unwrap();
    let twice = once.with_trusted_revocations(&revoked).unwrap();

    assert_eq!(once, twice);
    assert_ne!(once, held);
}

#[test]
fn a_repeated_key_in_the_set_is_one_tombstone() {
    let held = Account::new().verified(5, &listed(&[(1, new_key())]));
    let unknown = new_key();

    let after = held
        .with_trusted_revocations(&[(id(3), unknown), (id(3), unknown)])
        .unwrap();

    assert_eq!(after.devices().revoked(), vec![unknown]);
}

/// A held list of `MAX_DEVICE_ENTRIES` listed keys.
fn full_list(account: &Account) -> (VerifiedDeviceList, Vec<DeviceAuthPublicKey>) {
    let keys: Vec<DeviceAuthPublicKey> = (0..MAX_DEVICE_ENTRIES).map(|_| new_key()).collect();
    let mut set = DeviceSet::new();
    for (index, key) in keys.iter().enumerate() {
        // One id for all: the holder before is revoked first.
        if index > 0 {
            set.revoke(&keys[index - 1]).expect("listed");
        }
        set.add(id(1), *key).expect("room");
    }
    (account.verified(5, &set), keys)
}

#[test]
fn an_unknown_key_past_the_cap_is_refused() {
    let account = Account::new();
    let (held, _) = full_list(&account);

    assert_eq!(
        held.with_trusted_revocations(&[(id(2), new_key())]),
        Err(RecordError::DeviceListFull)
    );
}

#[test]
fn a_known_key_is_revoked_at_the_cap() {
    let account = Account::new();
    let (held, keys) = full_list(&account);
    let last = *keys.last().expect("keys");

    let after = held.with_trusted_revocations(&[(id(1), last)]).unwrap();

    assert_eq!(
        after.devices().status(&last),
        Some(DeviceStatus::Revoked(id(1)))
    );
    assert_eq!(after.devices().revoked().len(), MAX_DEVICE_ENTRIES);
}

// The caller guard.

/// The lines of `source` that name the guarded function in code (comments and
/// literals blanked), as 1-based line numbers.
fn naming_lines(source: &str) -> Vec<usize> {
    code_only(source)
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(GUARDED_NAME))
        .map(|(index, _)| index + 1)
        .collect()
}

/// Whether a path (relative to the repository root) is test code: only
/// `<crates|apps>/<crate>/tests/**` and `<crate>/benches/**`. A `tests`
/// folder or a `tests.rs` or `*_tests.rs` file below `src` is product source
/// for this guard: a unit-test file that needs the call goes into
/// [`ALLOWED_CALLERS`] by its exact path.
fn is_test_path(relative: &Path) -> bool {
    let parts: Vec<&std::ffi::OsStr> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    matches!(parts.as_slice(), [top, _crate, folder, _, ..]
        if (*top == "crates" || *top == "apps") && (*folder == "tests" || *folder == "benches"))
}

/// Every product `.rs` file below `dir`, relative to `root` (build output,
/// dependencies and test paths skipped).
fn product_sources(root: &Path, dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("directory") {
        let path = entry.expect("entry").path();
        let relative = path.strip_prefix(root).expect("below the root");
        if path.is_dir() {
            let skipped = path
                .file_name()
                .is_some_and(|name| name == "target" || name == "node_modules");
            if !skipped && !is_test_path(&relative.join("x.rs")) {
                product_sources(root, &path, found);
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && !is_test_path(relative)
        {
            found.push(relative.to_path_buf());
        }
    }
}

/// The files of `pigeon-crypto` that hold the function and its wrapper.
const DEFINITION_FILES: &[&str] = &[
    "crates/crypto/src/identity_records/device_list.rs",
    "crates/crypto/src/identity_records/device_list/learn.rs",
];

/// The only place allowed callers may live (PS-464: the SDK stored-contact
/// path). Never node, net, core, cli, sdk-node or client.
const ALLOWED_CALLER_ROOT: &str = "crates/sdk/src";

/// Why `entries` is not a valid allow-list, or `Ok`: each entry must be an
/// exact existing `.rs` file below [`ALLOWED_CALLER_ROOT`] (no directory, no
/// glob, no `..`).
fn validate_allowed_callers(entries: &[&str], root: &Path) -> Result<(), String> {
    for entry in entries {
        let path = Path::new(entry);
        let plain = path
            .components()
            .all(|component| matches!(component, Component::Normal(_)));
        let glob = entry.contains(['*', '?', '[', ']', '{', '}']);
        if !plain || glob || !path.starts_with(ALLOWED_CALLER_ROOT) {
            return Err(format!(
                "{entry}: not an exact file below {ALLOWED_CALLER_ROOT}"
            ));
        }
        if path.extension().is_none_or(|extension| extension != "rs") || !root.join(path).is_file()
        {
            return Err(format!("{entry}: not an existing .rs file"));
        }
    }
    Ok(())
}

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

#[test]
fn only_the_allowed_product_files_name_the_unsigned_revocation_function() {
    let root = repository_root();
    let mut files = Vec::new();
    for product_dir in ["crates", "apps"] {
        product_sources(&root, &root.join(product_dir), &mut files);
    }
    assert!(files.len() > 100, "the scan must see the workspace");
    let mut offenders = Vec::new();
    for relative in files {
        let named = |list: &[&str]| list.iter().any(|entry| relative == Path::new(entry));
        if named(DEFINITION_FILES) || named(ALLOWED_CALLERS) {
            continue;
        }
        let source = fs::read_to_string(root.join(&relative)).expect("readable source");
        offenders.extend(
            naming_lines(&source)
                .into_iter()
                .map(|line| format!("{}:{line}", relative.display())),
        );
    }
    assert!(
        offenders.is_empty(),
        "unsigned revocations used by {offenders:?}"
    );
}

#[test]
fn the_caller_scan_sees_code_and_ignores_comments_and_strings() {
    let planted = "fn f(l: &L) {\n    l.with_trusted_revocations(&[]);\n}\n";
    let quiet =
        "// l.with_trusted_revocations(&[])\nconst S: &str = \"with_trusted_revocations\";\n";

    assert_eq!(naming_lines(planted), vec![2]);
    assert_eq!(naming_lines(quiet), Vec::<usize>::new());
}

#[test]
fn only_the_tests_and_benches_folder_of_a_crate_is_skipped() {
    for skipped in [
        "crates/sdk/tests/x.rs",
        "crates/sdk/tests/a/b.rs",
        "crates/sdk/benches/x.rs",
        "apps/client/tests/x.rs",
    ] {
        assert!(is_test_path(Path::new(skipped)), "{skipped} is skipped");
    }
    for scanned in [
        "crates/sdk/src/a/tests/x.rs",
        "crates/sdk/src/a_tests.rs",
        "crates/sdk/src/tests.rs",
        "crates/sdk/src/x/tests.rs",
        "crates/sdk/src/contacts.rs",
        "crates/tests/x.rs",
        "crates/sdk/build.rs",
    ] {
        assert!(!is_test_path(Path::new(scanned)), "{scanned} is scanned");
    }
}

#[test]
fn a_call_planted_in_a_tests_folder_of_src_is_found_by_the_walk() {
    // The walk keeps a `tests` folder below `src`: only the crate-level one
    // is skipped (a real directory tree, so the walk itself is exercised).
    let scratch = tempfile::tempdir().expect("temporary directory");
    let planted = scratch.path().join("crates/sdk/src/a/tests");
    let skipped = scratch.path().join("crates/sdk/tests");
    fs::create_dir_all(&planted).expect("planted folder");
    fs::create_dir_all(&skipped).expect("skipped folder");
    fs::write(planted.join("x.rs"), "fn f() {}\n").expect("write");
    fs::write(skipped.join("y.rs"), "fn f() {}\n").expect("write");
    let mut found = Vec::new();

    product_sources(scratch.path(), &scratch.path().join("crates"), &mut found);

    assert_eq!(found, vec![PathBuf::from("crates/sdk/src/a/tests/x.rs")]);
}

#[test]
fn the_allowed_callers_are_valid_and_the_empty_list_passes() {
    let root = repository_root();

    assert_eq!(validate_allowed_callers(ALLOWED_CALLERS, &root), Ok(()));
    assert_eq!(validate_allowed_callers(&[], &root), Ok(()));
    assert_eq!(
        validate_allowed_callers(&["crates/sdk/src/lib.rs"], &root),
        Ok(())
    );
}

#[test]
fn an_allow_list_with_a_bad_entry_is_refused() {
    let root = repository_root();
    for bad in [
        "crates/sdk/src",
        "crates/sdk/src/*.rs",
        "crates/sdk/src/../../node/src/lib.rs",
        "/crates/sdk/src/lib.rs",
        "crates/node/src/x.rs",
        "crates/node/src/lib.rs",
        "crates/core/src/lib.rs",
        "crates/sdk-node/src/lib.rs",
        "crates/sdk/src/does_not_exist_ps469.rs",
        "crates/sdk/Cargo.toml",
    ] {
        assert!(
            validate_allowed_callers(&["crates/sdk/src/lib.rs", bad], &root).is_err(),
            "{bad} must be refused"
        );
    }
}
