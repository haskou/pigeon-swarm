// SPDX-License-Identifier: AGPL-3.0-only
//! The raise of the Argon2id memory cost on an unlock (ADR 0002 section 2.5) in
//! the unit tests of the profile.
//!
//! The test cost never raises (ADR 0002 section 2.3, amendment 2026-11-10), so
//! these tests write their profile at the production cost and open it in an
//! environment that raises, also at the production cost. They run in the
//! `argon2-production` filter of `.config/nextest.toml`; every other test of
//! `profile::tests` runs at the test cost, outside that group.

use super::*;

/// Reports 2.5 GiB of RAM and plenty free: the policy of ADR 0002 section 2.5
/// then allows exactly one step (256 to 320 MiB), so an unlock raises.
struct RoomForOneStep;

impl MemoryProbe for RoomForOneStep {
    fn read(&self) -> Option<MemInfo> {
        const GIB: u64 = 1024 * 1024 * 1024;
        Some(MemInfo {
            available: 64 * GIB,
            total: GIB * 5 / 2,
        })
    }
}

/// An environment that raises, at the production cost: the test cost never
/// raises (ADR 0002 section 2.3, amendment 2026-11-10), so a raise is shown only
/// on a profile written at the production cost too
/// ([`existing_production_profile`]).
pub(super) fn raising_environment() -> Environment {
    Environment::with_ports(Box::new(RoomForOneStep), Box::new(fast_clock())).with_production_cost()
}

/// A profile on disk written at the production cost, for the tests of the raise:
/// the real file system and no memory reading, so this open raises nothing.
fn existing_production_profile(directory: &tempfile::TempDir) -> PathBuf {
    let path = database_path(directory);
    let environment = Environment::with_ports(Box::new(UnknownMemory), Box::new(fast_clock()))
        .with_production_cost();
    drop(open_with(&path, &PlatformFiles, &environment).unwrap());
    path
}

#[test]
fn an_unlock_that_may_raise_stores_the_raised_wrap() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = WritesFail::new(false);

    open_with(&path, &files, &raising_environment()).unwrap();

    // This is the control of the next test: the injected environment really
    // makes the unlock raise, and the key file is the one that changes.
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_ne!(key_file_bytes(&directory), before);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
}

#[test]
fn a_failed_write_of_the_raised_wrap_only_warns_and_the_unlock_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = WritesFail::new(true);
    let warnings = Warnings::default();

    let opened = tracing::subscriber::with_default(warnings.clone(), || {
        open_with(&path, &files, &raising_environment())
    });

    let profile = opened.expect("the unlock failed because the raised wrap was not stored");
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        key_file_bytes(&directory),
        before,
        "the old wrap was changed"
    );
    let warnings = warnings.0.lock().unwrap();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(warnings[0].contains("could not be stored"), "{warnings:?}");
    assert!(warnings[0].contains("file system error"), "{warnings:?}");
    assert!(!warnings[0].contains(PASSWORD), "{warnings:?}");
    // The old wrap still opens, and the profile is the same one.
    let expected = public_key_of(&profile);
    drop(profile);
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), expected);
}

/// Card PS-867: a handle without the lock stores no raised wrap, on a profile
/// that the injected environment would raise. No first handle is alive, so an
/// arm that took a lock of its own would get one and store the raise; the
/// control that this environment raises is
/// `an_unlock_that_may_raise_stores_the_raised_wrap`.
#[test]
fn a_handle_without_the_lock_stores_no_raised_wrap() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = WritesFail::new(false);

    let opened = Profile::sharing_the_file(|| open_with(&path, &files, &raising_environment()));

    assert!(opened.is_ok());
    assert_eq!(files.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(key_file_bytes(&directory), before);
}
