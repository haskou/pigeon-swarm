// SPDX-License-Identifier: AGPL-3.0-only
//! The removal of a profile that kept no list of its own (ADR 0025 2.8.4, the
//! recovery paragraph). Such a profile is removed only on
//! two facts: the record that a recovery made it, and a verified served list
//! that does not list its key. The profile of a linked new device or of a first
//! device also keeps no list for a while, so neither fact alone is enough.
//! Seeds, keys, records and signatures are real; only the transport is a
//! double.

use crate::profile::environment::DraftEnvironment;
use pigeon_crypto::{device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceSet};

use super::*;
use crate::{
    profile::Profile,
    recovery::{Finish, GateResult, Removal},
};

const PASSWORD: &[u8] = b"a password for the leftover tests";

/// A `DeviceList` of the account of `SEED` at `version` with these (id, key)
/// pairs listed.
fn list_with(version: u64, entries: &[(u8, DeviceAuthPublicKey)]) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    for (device_id, key) in entries {
        devices.add(id(*device_id), *key).unwrap();
    }
    let account = account_of(SEED);
    crate::test_signing::device_list(
        &RecordSigner::new(
            &account.identity().unwrap(),
            &account.identity_pq().unwrap(),
        )
        .unwrap(),
        version,
        &devices,
    )
    .unwrap()
}

fn other_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A candidate that found the account with the first device listed.
async fn candidate() -> RecoveryCandidate {
    let (doc, list) = records(SEED, 1, &[1]);
    let node = OneNode::answering(vec![record(doc), record(list)]);
    begin(&node, SEED).await.unwrap()
}

/// The profile a recovery creates for device 2 (`activate` does the same).
fn recovery_profile(directory: &tempfile::TempDir) -> (std::path::PathBuf, Profile) {
    let path = directory.path().join("profile.db");
    let seed = crate::test_seed::from_provisioning(SEED.as_bytes()).unwrap();
    let profile = Profile::create_with_seed_as_device(
        &path,
        PASSWORD,
        &seed,
        id(2),
        &crate::profile::environment::DraftEnvironment::for_open(),
    )
    .unwrap();
    (path, profile)
}

/// The profile of a device that is not made by a recovery (a linked new
/// device, for example), with the same id.
fn other_profile(directory: &tempfile::TempDir) -> (std::path::PathBuf, Profile) {
    let path = directory.path().join("profile.db");
    let profile = Profile::open_or_create_as_device_in(
        &path,
        PASSWORD,
        SEED.as_bytes(),
        id(2),
        &DraftEnvironment::for_open(),
    )
    .unwrap();
    (path, profile)
}

fn own_key(profile: &Profile) -> DeviceAuthPublicKey {
    profile.device().auth_key().public_key().unwrap()
}

async fn finish_over(connector: &OneNode, path: &std::path::Path) -> Result<Finish, RecoveryError> {
    candidate()
        .await
        .finish(
            connector,
            path,
            PASSWORD,
            GateResult::PasswordVerified,
            0,
            &TestClock,
        )
        .await
}

async fn give_up_over(
    connector: &OneNode,
    path: &std::path::Path,
) -> Result<Removal, RecoveryError> {
    candidate()
        .await
        .give_up(connector, path, PASSWORD, GateResult::PasswordVerified)
        .await
}

#[tokio::test]
async fn a_recovery_leftover_whose_key_the_node_does_not_list_is_removed() {
    for giving_up in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let (path, profile) = recovery_profile(&directory);
        drop(profile);
        let served = list_with(1, &[(1, other_key())]);
        let connector = OneNode::answering(vec![record(served)]);

        let removal = if giving_up {
            give_up_over(&connector, &path).await.unwrap()
        } else {
            match finish_over(&connector, &path).await.unwrap() {
                Finish::Removed(removal) => removal,
                Finish::Recovered(_) => panic!("nothing was sent, so nothing is recovered"),
            }
        };

        assert_eq!(removal, Removal::NothingWasSent);
        assert!(!path.exists(), "giving_up: {giving_up}");
    }
}

#[tokio::test]
async fn a_recovery_leftover_whose_key_the_node_lists_is_kept() {
    // Nothing the profile kept explains the listing, so it is not removed.
    for giving_up in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let (path, profile) = recovery_profile(&directory);
        let listed = list_with(2, &[(1, other_key()), (2, own_key(&profile))]);
        drop(profile);
        let connector = OneNode::answering(vec![record(listed)]);

        let error = if giving_up {
            give_up_over(&connector, &path).await.err().unwrap()
        } else {
            finish_over(&connector, &path).await.err().unwrap()
        };

        assert!(
            matches!(error, RecoveryError::LeftoverIsListed),
            "giving_up: {giving_up}"
        );
        assert!(path.exists(), "giving_up: {giving_up}");
    }
}

#[tokio::test]
async fn a_recovery_leftover_whose_key_the_node_lists_revoked_is_kept() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = recovery_profile(&directory);
    let mut devices = DeviceSet::new();
    devices.add(id(1), other_key()).unwrap();
    devices.add(id(2), own_key(&profile)).unwrap();
    devices.revoke(&own_key(&profile)).unwrap();
    drop(profile);
    let account = account_of(SEED);
    let revoked = crate::test_signing::device_list(
        &RecordSigner::new(
            &account.identity().unwrap(),
            &account.identity_pq().unwrap(),
        )
        .unwrap(),
        3,
        &devices,
    )
    .unwrap();
    let connector = OneNode::answering(vec![record(revoked)]);

    let error = finish_over(&connector, &path).await.err().unwrap();

    assert!(matches!(error, RecoveryError::LeftoverIsListed));
    assert!(path.exists());
}

#[tokio::test]
async fn a_profile_that_kept_no_list_and_no_recovery_made_is_refused_before_any_request() {
    // A linked new device: its key is listed, it has kept no list of its own.
    for giving_up in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let (path, profile) = other_profile(&directory);
        let listed = list_with(2, &[(1, other_key()), (2, own_key(&profile))]);
        drop(profile);
        let connector = OneNode::answering(vec![record(listed)]);

        let error = if giving_up {
            give_up_over(&connector, &path).await.err().unwrap()
        } else {
            finish_over(&connector, &path).await.err().unwrap()
        };

        assert!(
            matches!(error, RecoveryError::NotARecoveryLeftover),
            "giving_up: {giving_up}"
        );
        assert_eq!(connector.connections(), 0, "giving_up: {giving_up}");
        assert!(path.exists(), "giving_up: {giving_up}");
    }
}

#[tokio::test]
async fn a_profile_whose_key_the_node_does_not_list_is_still_kept_without_the_recovery_record() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = other_profile(&directory);
    drop(profile);
    let connector = OneNode::answering(vec![record(list_with(1, &[(1, other_key())]))]);

    let error = finish_over(&connector, &path).await.err().unwrap();

    assert!(matches!(error, RecoveryError::NotARecoveryLeftover));
    assert!(path.exists());
}

#[tokio::test]
async fn a_leftover_whose_node_serves_no_list_is_kept() {
    let directory = tempfile::tempdir().unwrap();
    let (path, profile) = recovery_profile(&directory);
    drop(profile);
    let connector = OneNode::answering(vec![DirectoryResponse::error(ErrorCode::NotFound)]);

    let error = finish_over(&connector, &path).await.err().unwrap();

    assert!(matches!(error, RecoveryError::DeviceListMissing));
    assert!(path.exists());
}
