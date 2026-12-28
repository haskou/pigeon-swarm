// SPDX-License-Identifier: AGPL-3.0-only
//! The raise of the Argon2id memory cost on an unlock (ADR 0002 section 2.5) in
//! the unit tests of the profile.
//!
//! The test cost never raises (ADR 0002 section 2.3, amendment 2026-11-10), so
//! these tests write their profile at the production cost and open it in an
//! environment that raises, also at the production cost. They run in the
//! `argon2-production` filter of `.config/nextest.toml`; every other test of
//! `profile::tests` runs at the test cost, outside that group.

use pigeon_crypto::mothers::doubles::{FixedMemory, ScriptedMemory};

use super::*;

/// Reports 2.5 GiB of RAM and plenty free: the policy of ADR 0002 section 2.5
/// then allows exactly one step (256 to 320 MiB), so an unlock raises.
const ROOM_FOR_ONE_STEP: FixedMemory = FixedMemory(MemInfo {
    available: 64 << 30,
    total: 5 << 29,
});

/// An environment that raises, at the production cost: the test cost never
/// raises (ADR 0002 section 2.3, amendment 2026-11-10), so a raise is shown only
/// on a profile written at the production cost too
/// ([`existing_production_profile`]).
pub(super) fn raising_environment() -> Environment {
    Environment::with_ports(Box::new(ROOM_FOR_ONE_STEP), Box::new(fast_clock()))
        .with_production_cost()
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

/// Also the wiring of the raise notice: the one set on the environment is the
/// one the unlock calls, once for the one raise.
#[test]
fn an_unlock_that_may_raise_stores_the_raised_wrap() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = Forwarding(WritesFail::new(false));
    let notices = Arc::new(AtomicUsize::new(0));
    let environment = raising_environment().with_raise_starts({
        let notices = Arc::clone(&notices);
        Arc::new(move || {
            notices.fetch_add(1, Ordering::SeqCst);
        })
    });

    open_with(&path, &files, &environment).unwrap();

    // This is the control of the next test: the injected environment really
    // makes the unlock raise, and the key file is the one that changes.
    assert_eq!(notices.load(Ordering::SeqCst), 1);
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_ne!(key_file_bytes(&directory), before);
    Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
}

#[test]
fn a_failed_write_of_the_raised_wrap_only_warns_and_the_unlock_succeeds() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = Forwarding(WritesFail::new(true));
    let capture = Capture::install();

    let opened = open_with(&path, &files, &raising_environment());

    let profile = opened.expect("the unlock failed because the raised wrap was not stored");
    assert_eq!(files.attempts.load(Ordering::SeqCst), 1);
    assert_eq!(
        key_file_bytes(&directory),
        before,
        "the old wrap was changed"
    );
    let warnings = capture.warnings();
    assert_eq!(warnings.len(), 1, "expected one warning, got {warnings:?}");
    assert!(warnings[0].contains("could not be stored"), "{warnings:?}");
    assert!(warnings[0].contains("file system error"), "{warnings:?}");
    capture.assert_prints_none_of(&profile_secrets());
    // The old wrap still opens, and the profile is the same one.
    let expected = public_key_of(&profile);
    drop(profile);
    let again = Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap();
    assert_eq!(public_key_of(&again), expected);
}

/// A handle without the lock stores no raised wrap, on a profile
/// that the injected environment would raise. No first handle is alive, so an
/// arm that took a lock of its own would get one and store the raise; the
/// control that this environment raises is
/// `an_unlock_that_may_raise_stores_the_raised_wrap`.
#[test]
fn a_handle_without_the_lock_stores_no_raised_wrap() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = Forwarding(WritesFail::new(false));

    let opened = Profile::sharing_the_file(|| open_with(&path, &files, &raising_environment()));

    assert!(opened.is_ok());
    assert_eq!(files.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(key_file_bytes(&directory), before);
}

/// The open of the profile at `path` with the password alone, in `mode`, over
/// `files`: the entries of `open/stored.rs` with an environment of this module.
fn open_stored_with(
    path: &Path,
    files: &dyn FileSystem,
    environment: &Environment,
    mode: OpenMode,
) -> Result<Profile, ProfileError> {
    Profile::open_from(
        crate::profile::error::take_the_lock(path)?,
        path,
        PASSWORD.as_bytes(),
        crate::profile::stored_seed::SeedSource::Stored,
        OpenRequest {
            device_id: None,
            mode,
        },
        files,
        environment,
    )
}

/// Try anyway covers the root-key derivation of its open only (ADR 0002
/// section 2.4.1 rules a and d): its raise plans on the reading the check
/// refused and stores nothing, though the next reading would allow a step and
/// a plain open on that reading raises (the control is
/// `an_unlock_that_may_raise_stores_the_raised_wrap`).
#[test]
fn a_try_anyway_open_raises_nothing_on_the_reading_its_check_refused() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_production_profile(&directory);
    let before = key_file_bytes(&directory);
    let files = Forwarding(WritesFail::new(false));
    let low_then_room = || {
        Environment::with_ports(
            Box::new(ScriptedMemory::answering(&[
                Some(super::unlock_refusal::LOW_MEMORY.0),
                Some(ROOM_FOR_ONE_STEP.0),
            ])),
            Box::new(fast_clock()),
        )
        .with_production_cost()
    };
    let token = open_stored_with(&path, &files, &low_then_room(), OpenMode::OpenExisting)
        .err()
        .unwrap()
        .try_anyway()
        .expect("the plain open is refused for memory");

    let opened = open_stored_with(&path, &files, &low_then_room(), token.spend());

    assert!(opened.is_ok(), "{:?}", opened.err());
    assert_eq!(files.attempts.load(Ordering::SeqCst), 0);
    assert_eq!(key_file_bytes(&directory), before);
}
