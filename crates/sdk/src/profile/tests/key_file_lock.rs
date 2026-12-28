// SPDX-License-Identifier: AGPL-3.0-only
//! The writes of the key files that must not race: the locators of other kinds
//! are removed only by the handle that holds the single-open lock, and never
//! while a kind change runs.
//!
//! Real profiles, real Argon2id and real key files in a temporary directory.
//! The one structural blob is the wrap of a hardware kind (`windows-tpm`, `0x02`)
//! that a kind change writes: it never opens, it only names the kind, as in the
//! tests of `pigeon-store`.

use crate::profile::environment::ProfileEnvironment;
use pigeon_test_support::files;

use super::*;

/// The locator of another kind that a crash in the middle of a kind change
/// leaves (ADR 0008 section 2.10).
const STRAY_KIND: u8 = 0x02;

/// The locator file of `kind` (`<db>.locator-<kk>`), named here because
/// `KeyFiles::locator_path` is private to the store.
fn locator_file(path: &Path, kind: u8) -> PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push(format!(".locator-{kind:02x}"));
    path.with_file_name(name)
}

fn stray_locator(path: &Path) -> PathBuf {
    locator_file(path, STRAY_KIND)
}

fn leave_a_stray_locator(path: &Path) {
    files::write(stray_locator(path), b"left by a crash").unwrap();
}

#[test]
fn a_locator_of_another_kind_goes_when_the_lock_holder_opens_the_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let profile =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open());

    assert!(profile.is_ok());
    assert!(!stray_locator(&path).exists());
}

#[test]
fn a_second_open_is_refused_and_removes_no_locator_while_the_first_holds_the_lock() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let first =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap();
    leave_a_stray_locator(&path);

    let second =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open());

    assert!(matches!(second, Err(ProfileError::AlreadyOpen)));
    assert!(stray_locator(&path).exists());
    drop(first);
    assert!(
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .is_ok()
    );
    assert!(!stray_locator(&path).exists());
}

#[test]
fn a_handle_without_the_lock_removes_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let _first =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap();
    leave_a_stray_locator(&path);

    let sharing = Profile::sharing_the_file(|| {
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
    });

    assert!(sharing.is_ok());
    assert!(stray_locator(&path).exists());
}

/// With no live first handle, a lock of
/// its own would be free, so an arm that took one would remove the locator.
#[test]
fn a_handle_without_the_lock_removes_no_locator_when_no_handle_holds_it() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let sharing = Profile::sharing_the_file(|| {
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
    });

    assert!(sharing.is_ok());
    assert!(stray_locator(&path).exists());
}

/// A handle without the lock creates nothing, before any
/// derivation: no key file, no database and no lock sidecar appear.
#[test]
fn a_handle_without_the_lock_creates_no_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = database_path(&directory);

    let refused =
        Profile::sharing_the_file(|| Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED));

    assert!(matches!(refused, Err(ProfileError::AlreadyOpen)));
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn a_wrong_password_removes_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let refused =
        Profile::open_existing_in(&path, b"another password", &ProfileEnvironment::for_open());

    assert!(refused.is_err());
    assert!(stray_locator(&path).exists());
}

#[test]
fn a_seed_of_another_account_removes_no_locator() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);

    let refused = Profile::open_or_create(&path, PASSWORD.as_bytes(), OTHER_SEED);

    assert!(matches!(refused, Err(ProfileError::AccountMismatch)));
    assert!(stray_locator(&path).exists());
}

/// The real file system whose `remove` fails.
struct RemovalFails;

impl FileOverrides for RemovalFails {
    fn remove(&self, _target: KeyFileTarget<'_>) -> io::Result<()> {
        Err(io::Error::other("read-only file system"))
    }
}

#[test]
fn a_failed_removal_does_not_fail_the_open_and_the_warning_names_no_secret() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_locator(&path);
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();

    let capture = Capture::install();
    let opened = Profile::open_in(
        &path,
        PASSWORD.as_bytes(),
        &seed,
        &Forwarding(RemovalFails),
        &quiet_environment(),
    );

    assert!(opened.is_ok());
    assert!(stray_locator(&path).exists());
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(warnings[0].contains("could not be removed"), "{warnings:?}");
    capture.assert_prints_none_of(&profile_secrets());
    assert!(!warnings[0].contains('/'), "no path: {warnings:?}");
}

// ---- a stray T1 locator ----

/// The name a stray T1 locator of these tests holds: printable text, so a
/// warning that showed it would be caught as text.
const STRAY_T1_NAME: &[u8] = b"pigeon-swarm-t1:0123456789abcdef0123456789abcdef";

/// `<db>.t1-attempts`.
fn attempt_list_file(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push(".t1-attempts");
    path.with_file_name(name)
}

/// Leaves a canonical locator of kind `0x10` naming [`STRAY_T1_NAME`].
fn leave_a_stray_t1_locator(path: &Path) {
    let mut bytes = vec![1, 0x10];
    bytes.extend_from_slice(STRAY_T1_NAME);
    files::write(locator_file(path, 0x10), bytes).unwrap();
}

/// The bytes of the stray T1 locator and of the list, `None` where none is.
fn stray_t1_state(path: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        std::fs::read(locator_file(path, 0x10)).ok(),
        std::fs::read(attempt_list_file(path)).ok(),
    )
}

/// S1: an open refused for a wrong password touches neither the stray T1 locator
/// nor the list.
#[test]
fn a_refused_open_leaves_a_stray_t1_locator_untouched() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_t1_locator(&path);
    let before = stray_t1_state(&path);

    let refused =
        Profile::open_existing_in(&path, b"another password", &ProfileEnvironment::for_open());

    assert!(refused.is_err());
    assert_eq!(stray_t1_state(&path), before);
    assert!(before.1.is_none(), "no list was there and none is");
}

/// S2: a handle without the lock lists nothing and keeps the stray T1 locator.
#[test]
fn a_handle_without_a_lock_lists_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let _first =
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap();
    leave_a_stray_t1_locator(&path);
    let before = stray_t1_state(&path);

    let sharing = Profile::sharing_the_file(|| {
        Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
    });

    assert!(sharing.is_ok());
    assert_eq!(stray_t1_state(&path), before);
}

/// S3: a stray T1 locator whose name cannot be listed (a full list) does not
/// fail the open; the two warnings (the stray, then the clean-up of the open over
/// the same list) show neither the name, as text or hex, nor a path, nor the
/// password; the locator and the list stay.
#[test]
fn a_stray_that_cannot_be_listed_does_not_fail_the_open_and_the_warning_names_no_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    leave_a_stray_t1_locator(&path);
    let mut full = vec![1, 8];
    for byte in 1..=8_u8 {
        full.extend_from_slice(&[1, 0, 4]);
        full.extend_from_slice(&[byte; 4]);
    }
    files::write(attempt_list_file(&path), &full).unwrap();
    let before = stray_t1_state(&path);
    let seed = crate::test_support::seed::from_provisioning(SEED).unwrap();

    let capture = Capture::install();
    let opened = Profile::open_in(
        &path,
        PASSWORD.as_bytes(),
        &seed,
        &PlatformFiles,
        &quiet_environment(),
    );

    assert!(opened.is_ok());
    assert_eq!(stray_t1_state(&path), before);
    let warnings = capture.warnings();
    // Two warnings, in this order: the stray locator that could not be listed,
    // then the clean-up of the open, which finds the same full list and keeps
    // all eight entries.
    assert_eq!(warnings.len(), 2, "expected two warnings, got {warnings:?}");
    assert!(
        warnings[0].contains("could not be removed") && warnings[0].contains("is full"),
        "{:?}",
        warnings[0]
    );
    assert!(
        warnings[1].contains("retired=0")
            && warnings[1].contains("dropped_live=0")
            && warnings[1].contains("kept=8"),
        "the clean-up warning carries the counts: {:?}",
        warnings[1]
    );
    capture.assert_prints_none_of(&item_name_watch(STRAY_T1_NAME));
    capture.assert_prints_none_of(&profile_secrets());
    for warning in &warnings {
        assert!(!warning.contains('/'), "no path: {warning}");
    }
}
