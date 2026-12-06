// SPDX-License-Identifier: AGPL-3.0-only
//! The mode of the key files and of the database, and what an unlock reports.

use pigeon_store::error::StoreError;

use super::*;
use crate::error::StoreCause;

/// ADR 0008 section 2.10: a wider mode found at read is not refused; it is
/// reported once, and set back to 0600 only after a successful unlock.
#[test]
fn a_widened_key_file_is_reported_once_and_tightened_after_a_successful_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        // No permission bits to widen here: the profile ACL protects the file.
        return;
    }

    let capture = Capture::install();
    open_with(
        &path,
        &Forwarding(WritesFail::new(false)),
        &quiet_environment(),
    )
    .unwrap();

    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o600,
        "not tightened after the unlock"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one report, got {warnings:?}");

    // The file is owner-only now: the next read has nothing to report.
    capture.clear();
    open_with(
        &path,
        &Forwarding(WritesFail::new(false)),
        &quiet_environment(),
    )
    .unwrap();
    let reported = capture.warnings();
    assert!(reported.is_empty(), "reported again: {reported:?}");
}

/// ADR 0008 section 2.10: only a successful unlock tightens the mode; a wrong
/// password changes no file.
#[test]
fn a_failed_unlock_leaves_a_widened_key_file_widened() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        return;
    }
    let seed = crate::test_seed::from_provisioning(SEED).unwrap();

    let refused = Profile::open_in(
        &path,
        b"wrong password",
        &seed,
        &Forwarding(WritesFail::new(false)),
        &quiet_environment(),
    );

    assert!(matches!(refused, Err(ProfileError::Protection(_))));
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "a failure changed the mode"
    );
    // The wide file still opens: the mode is not a lock.
    open_with(
        &path,
        &Forwarding(WritesFail::new(false)),
        &quiet_environment(),
    )
    .unwrap();
    assert_eq!(permission_bits(&key_file).unwrap(), 0o600);
}

/// Defence in depth: the database file is created
/// owner-only, like the key files next to it.
#[test]
fn a_new_profile_database_is_created_with_mode_0600() {
    let directory = tempfile::tempdir().unwrap();

    Profile::open_or_create(&database_path(&directory), PASSWORD.as_bytes(), SEED).unwrap();

    assert_eq!(permission_bits(&database_path(&directory)).unwrap(), 0o600);
}

/// The real file system with one mode operation made to fail: the check
/// (`refused`, like a key file on a volume that keeps no owner, or one whose
/// access control entry may grant access) or the mode change (`untightenable`,
/// like a file whose mode cannot be set).
struct ModeFaults {
    refused: bool,
    untightenable: bool,
    tighten_attempts: AtomicUsize,
}

impl ModeFaults {
    fn with_refused_mode() -> Self {
        Self {
            refused: true,
            untightenable: false,
            tighten_attempts: AtomicUsize::new(0),
        }
    }

    fn with_untightenable_mode() -> Self {
        Self {
            refused: false,
            untightenable: true,
            tighten_attempts: AtomicUsize::new(0),
        }
    }
}

impl FileOverrides for ModeFaults {
    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        if self.refused {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the volume ignores file ownership",
            ));
        }
        PlatformFiles.is_owner_only(path)
    }

    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.tighten_attempts.fetch_add(1, Ordering::SeqCst);
        if self.untightenable {
            return Err(io::Error::other("the mode cannot be changed"));
        }
        PlatformFiles.restrict_to_owner(path)
    }
}

/// ADR 0008 section 2.10, flipped by the per-file judgement: only wide mode
/// bits are reported, not refused. A key file the check refuses (here a volume
/// that keeps no owner) fails the unlock before the password is derived:
/// nothing is set back, no warning is logged, and the profile opens again once
/// the file is judged as it is.
#[test]
fn a_key_file_the_mode_check_refuses_fails_the_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    let files = Forwarding(ModeFaults::with_refused_mode());
    let capture = Capture::install();

    let opened = open_with(&path, &files, &quiet_environment());

    assert!(
        matches!(
            opened,
            Err(ProfileError::Store(StoreCause(StoreError::Io(
                io::ErrorKind::Unsupported
            ))))
        ),
        "{:?}",
        opened.map(drop)
    );
    assert_eq!(
        files.tighten_attempts.load(Ordering::SeqCst),
        0,
        "the unlock never got past the check"
    );
    assert_eq!(permission_bits(&key_file).unwrap(), 0o600);
    assert!(capture.warnings().is_empty(), "{:?}", capture.warnings());
    capture.assert_prints_none_of(&profile_secrets());
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
}

/// ADR 0008 section 2.10, flipped by the per-file judgement: a widened mode
/// whose tightening fails fails the unlock (fail closed: the file stays
/// readable by others, and nothing is opened past it). Both files were tried;
/// the widened mode itself is the one report, the file stays wide, and the next
/// open with a mode that can be set back opens and tightens it.
#[test]
fn a_mode_that_cannot_be_set_back_fails_the_unlock() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        // No permission bits to widen here: the profile ACL protects the file.
        return;
    }
    let files = Forwarding(ModeFaults::with_untightenable_mode());
    let capture = Capture::install();

    let opened = open_with(&path, &files, &quiet_environment());

    assert!(
        matches!(
            opened,
            Err(ProfileError::Store(StoreCause(StoreError::Io(
                io::ErrorKind::Other
            ))))
        ),
        "{:?}",
        opened.map(drop)
    );
    // Every file of the kind is tried even after the refused one: the key
    // file, the database, its journal and the attempt list (both absent).
    assert_eq!(
        files.tighten_attempts.load(Ordering::SeqCst),
        4,
        "the key file, the database, the journal and the attempt list"
    );
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "the refused mode change happened anyway"
    );
    let warnings = capture.warnings();
    assert_eq!(
        warnings.len(),
        1,
        "expected the one report, got {warnings:?}"
    );
    capture.assert_prints_none_of(&profile_secrets());
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(permission_bits(&key_file).unwrap(), 0o600);
}
