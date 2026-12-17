// SPDX-License-Identifier: AGPL-3.0-only
//! The refusal of an unlock as the client reads it, and the one open of Try
//! anyway (ADR 0002 sections 2.4.1 and 2.6), through the product entries with
//! real keys and a memory reading below the check.

use pigeon_crypto::mothers::doubles::FixedMemory;

use super::*;
use crate::profile::{UnlockRefusal, environment::ProfileEnvironment};

/// Less free memory than the check asks for at the test cost (the matrix plus
/// 256 MiB of headroom). The one copy of the crate: the handle tests use it too.
pub(crate) const LOW_MEMORY: FixedMemory = FixedMemory(MemInfo {
    available: 100 << 20,
    total: 8 << 30,
});

fn low_memory() -> ProfileEnvironment {
    ProfileEnvironment::with_ports(Box::new(LOW_MEMORY), Box::new(fast_clock()))
}

#[test]
fn a_wrong_password_is_the_class_of_a_wrong_password_or_factor_and_changes_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let before = files_of(directory.path());

    let refused =
        Profile::open_existing_in(&path, b"not the password", &ProfileEnvironment::for_open())
            .err()
            .unwrap();

    assert_eq!(
        refused.unlock_refusal(),
        Some(UnlockRefusal::WrongPasswordOrFactor)
    );
    assert_eq!(refused.key_store_class(), None);
    assert!(refused.try_anyway().is_none());
    assert_eq!(files_of(directory.path()), before);
}

#[test]
fn try_anyway_opens_once_and_the_next_open_checks_the_memory_again() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let before = files_of(directory.path());

    let refused = Profile::open_existing_in(&path, PASSWORD.as_bytes(), &low_memory())
        .err()
        .unwrap();
    let class = refused.unlock_refusal();
    let unchanged = files_of(directory.path()) == before;
    let token = refused
        .try_anyway()
        .expect("a refusal for memory gives a token");
    let opened = Profile::open_existing_anyway_in(&path, PASSWORD.as_bytes(), &low_memory(), token);
    let opened_key = opened.map(|profile| public_key_of(&profile));
    let again = Profile::open_existing_in(&path, PASSWORD.as_bytes(), &low_memory())
        .err()
        .unwrap();

    assert_eq!(class, Some(UnlockRefusal::NotEnoughMemory));
    assert!(unchanged, "a refusal for memory changed a file");
    let expected = public_key_of(
        &Profile::open_existing_in(&path, PASSWORD.as_bytes(), &ProfileEnvironment::for_open())
            .unwrap(),
    );
    assert_eq!(
        opened_key.unwrap(),
        expected,
        "the token open is the profile"
    );
    assert_eq!(
        again.unlock_refusal(),
        Some(UnlockRefusal::NotEnoughMemory),
        "the choice was kept for a later open"
    );
}

#[test]
fn a_try_anyway_with_a_wrong_password_is_still_a_wrong_password_and_changes_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = existing_profile(&directory);
    let before = files_of(directory.path());
    let token = Profile::open_existing_in(&path, PASSWORD.as_bytes(), &low_memory())
        .err()
        .unwrap()
        .try_anyway()
        .unwrap();

    let refused =
        Profile::open_existing_anyway_in(&path, b"not the password", &low_memory(), token)
            .err()
            .unwrap();

    assert_eq!(
        refused.unlock_refusal(),
        Some(UnlockRefusal::WrongPasswordOrFactor)
    );
    assert_eq!(files_of(directory.path()), before);
}
