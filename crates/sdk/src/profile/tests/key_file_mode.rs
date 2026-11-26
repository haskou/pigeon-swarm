// SPDX-License-Identifier: AGPL-3.0-only
//! The mode of the key files and of the database, and what an unlock reports.

use super::*;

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
    open_with(&path, &WritesFail::new(false), &quiet_environment()).unwrap();

    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o600,
        "not tightened after the unlock"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one report, got {warnings:?}");

    // The file is owner-only now: the next read has nothing to report.
    capture.clear();
    open_with(&path, &WritesFail::new(false), &quiet_environment()).unwrap();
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
        &WritesFail::new(false),
        &quiet_environment(),
    );

    assert!(matches!(refused, Err(ProfileError::Protection(_))));
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "a failure changed the mode"
    );
    // The wide file still opens: the mode is not a lock.
    open_with(&path, &WritesFail::new(false), &quiet_environment()).unwrap();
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

/// The real file system with one mode operation made to fail: the stat
/// (`unreadable`, like a key file removed between the read and the check) or
/// the mode change (`untightenable`, like a file whose mode cannot be set).
struct ModeFaults {
    unreadable: bool,
    untightenable: bool,
    tighten_attempts: AtomicUsize,
}

impl ModeFaults {
    fn with_unreadable_mode() -> Self {
        Self {
            unreadable: true,
            untightenable: false,
            tighten_attempts: AtomicUsize::new(0),
        }
    }

    fn with_untightenable_mode() -> Self {
        Self {
            unreadable: false,
            untightenable: true,
            tighten_attempts: AtomicUsize::new(0),
        }
    }
}

impl FileSystem for ModeFaults {
    fn read_bounded(&self, path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
        PlatformFiles.read_bounded(path, max_len)
    }

    fn write_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.write_atomically(target, bytes)
    }

    fn create_new_atomically(&self, target: KeyFileTarget<'_>, bytes: &[u8]) -> io::Result<()> {
        PlatformFiles.create_new_atomically(target, bytes)
    }

    fn remove(&self, target: KeyFileTarget<'_>) -> io::Result<()> {
        PlatformFiles.remove(target)
    }

    fn is_owner_only(&self, path: &Path) -> io::Result<bool> {
        if self.unreadable {
            return Err(io::Error::other("the key file is gone"));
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

    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)
    }

    fn record_attempt<'lock>(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'lock>,
        prepared: pigeon_platform::keystore::PreparedLocator,
    ) -> Result<
        pigeon_platform::key_files::RecordedAttempt<'lock>,
        pigeon_platform::key_files::RecordAttemptError,
    > {
        PlatformFiles.record_attempt(target, prepared)
    }

    fn retire_attempts(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        names: &[pigeon_platform::keystore::KeyLocator],
    ) -> std::io::Result<()> {
        PlatformFiles.retire_attempts(target, names)
    }

    fn record_superseded_name(
        &self,
        target: pigeon_platform::key_files::KeyFileTarget<'_>,
        name: pigeon_store::key_files::SupersededName,
    ) -> Result<(), pigeon_platform::key_files::RecordAttemptError> {
        PlatformFiles.record_superseded_name(target, name)
    }
}

/// ADR 0008 section 2.10: a mode that cannot be read
/// is reported, not refused; the unlock goes on and no secret is in the report.
#[test]
fn a_key_file_mode_that_cannot_be_read_is_reported_and_the_unlock_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    let files = ModeFaults::with_unreadable_mode();
    let capture = Capture::install();

    let opened = open_with(&path, &files, &quiet_environment());

    let profile = opened.expect("an unreadable key file mode failed the unlock");
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o600,
        "a mode that was never seen as wide was changed"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one report, got {warnings:?}");
    assert!(warnings[0].contains("profile.db.rootkey"), "{warnings:?}");
    assert!(warnings[0].contains("could not be read"), "{warnings:?}");
    capture.assert_prints_none_of(&profile_secrets());
    // The same profile: the skipped check changed nothing.
    let expected = public_key_of(&profile);
    drop(profile);
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), expected);
}

/// ADR 0008 section 2.10: a widened mode whose
/// tightening fails does not fail the unlock either; it is reported once (the
/// widened mode itself is the other, separate report) and the file stays wide
/// for the next start.
#[test]
fn a_mode_that_cannot_be_set_back_is_reported_once_and_the_unlock_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let key_file = directory.path().join("profile.db.rootkey");
    if !widen_permission_bits(&key_file).unwrap() {
        // No permission bits to widen here: the profile ACL protects the file.
        return;
    }
    let files = ModeFaults::with_untightenable_mode();
    let capture = Capture::install();

    let opened = open_with(&path, &files, &quiet_environment());

    let profile = opened.expect("a mode that could not be set back failed the unlock");
    assert_eq!(files.tighten_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        permission_bits(&key_file).unwrap(),
        0o644,
        "the refused mode change happened anyway"
    );
    let warnings = capture.warnings();
    let failures = warnings
        .iter()
        .filter(|warning| warning.contains("could not be set back"))
        .count();
    assert_eq!(failures, 1, "expected one failure report, got {warnings:?}");
    assert_eq!(
        warnings.len(),
        2,
        "expected one report and one failure, got {warnings:?}"
    );
    capture.assert_prints_none_of(&profile_secrets());
    // The wide file still opens: the mode is not a lock.
    let expected = public_key_of(&profile);
    drop(profile);
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), expected);
    assert_eq!(permission_bits(&key_file).unwrap(), 0o600);
}
