// SPDX-License-Identifier: AGPL-3.0-only
//! The read of the rows over a real profile (spec section 3.13.8): what
//! [`Profile::own_device_rows`] returns for a profile with no own list and for
//! one that keeps its first list. The state of each key is `rows_from`, tested
//! in `tests/notices/device_commands/listing` of `pigeon-cli`.

use crate::identifiers::{
    DeviceAuthPublicKey as SdkDeviceAuthPublicKey, RegistrationId as SdkRegistrationId,
};
use crate::test_seed::device_id as id;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::registration::network_ids;
use pigeon_crypto::{
    clock::Clock,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    device_fingerprint::DeviceFingerprint,
    identity_records::device_list::{DeviceSet, observation::observed_set::ObservedSet},
    registration_id::RegistrationId,
};

use super::{OwnDeviceRow, OwnDeviceState, refuse_signing_unless_allowed, rows_from};
use crate::{device_account::DeviceAccount, error::SdkError, profile::Profile, test_signing};

const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"own devices test password";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn new_profile(directory: &tempfile::TempDir) -> Profile {
    Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap()
}

/// A profile that holds no own list has no rows: the rows come from the held
/// list and the observed set, never from the network. Kills: a read that makes
/// up a row for the profile's own key.
#[test]
fn a_profile_with_no_own_list_has_no_rows() {
    let directory = tempfile::tempdir().unwrap();
    let profile = new_profile(&directory);

    assert_eq!(profile.own_device_rows().unwrap(), []);
}

/// A profile that keeps its first list has one row: its own key, active, with
/// its id and the mark of this device. Kills: a read that returns no rows for a
/// held list, a row of another key, an own key that is not marked.
#[test]
fn a_profile_that_keeps_its_first_list_has_one_active_row_for_its_own_key() {
    let directory = tempfile::tempdir().unwrap();
    let profile = new_profile(&directory);
    let account = profile.device_account().unwrap();
    let first = test_signing::first_records(
        account.account(),
        profile.device().auth_key(),
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    profile
        .keep_published_records(
            profile.account_id(),
            &first.identity_doc,
            &first.device_list,
        )
        .unwrap();

    let rows = profile.own_device_rows().unwrap();

    let own_key = profile.device().auth_key().public_key().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].key(), &SdkDeviceAuthPublicKey::from_crypto(own_key));
    assert_eq!(rows[0].device_id(), profile.device_id());
    assert_eq!(rows[0].state(), OwnDeviceState::Active);
    assert!(rows[0].is_this_device());
    assert_eq!(
        rows[0].fingerprint().to_string(),
        DeviceFingerprint::of(&own_key).to_string()
    );
}

/// Real device keys, ascending by their bytes (the order the lists keep).
fn keys<const N: usize>() -> [DeviceAuthPublicKey; N] {
    let mut keys: Vec<DeviceAuthPublicKey> = (0..N)
        .map(|_| {
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap()
        })
        .collect();
    keys.sort_by_key(DeviceAuthPublicKey::serialize);
    keys.try_into().unwrap()
}

/// A list of `entries` (id, key), in order, none revoked.
fn listed(entries: &[(u8, DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (device, key) in entries {
        set.add(id(*device), *key).unwrap();
    }
    set
}

/// The rows of `held` as the device with key `own` sees them, nothing observed.
fn rows_of(held: &DeviceSet, own: &DeviceAuthPublicKey) -> Vec<OwnDeviceRow> {
    let account_id = DeviceAccount::from_seed_bytes(
        pigeon_crypto::mothers::provisioning_a(),
        SdkRegistrationId::from_crypto(RegistrationId::generate()),
    )
    .unwrap()
    .account_id()
    .unwrap();
    rows_from(
        held,
        &ObservedSet::empty(account_id),
        &SdkDeviceAuthPublicKey::from_crypto(*own),
    )
}

/// Every key the entry may be asked about: no key, the own key, a key of
/// another device, and a key that no row holds.
fn asked_keys(
    own: &DeviceAuthPublicKey,
    other: &DeviceAuthPublicKey,
    stranger: &DeviceAuthPublicKey,
) -> [Option<SdkDeviceAuthPublicKey>; 4] {
    [
        None,
        Some(SdkDeviceAuthPublicKey::from_crypto(*own)),
        Some(SdkDeviceAuthPublicKey::from_crypto(*other)),
        Some(SdkDeviceAuthPublicKey::from_crypto(*stranger)),
    ]
}

/// A standby device signs only the revocation of its own key: the own key
/// passes, another key and a signature that names no key are refused, and the
/// active key that another device holds under the id of this device is another
/// key, refused although it carries the own id. Kills: the standby arm of the
/// entry mapped to active, the own key compared with `!=`, a `None` that counts
/// as the own key, a comparison by id.
#[test]
fn a_standby_device_may_name_only_its_own_key() {
    let [own, large, sibling] = keys();
    // `own` and `large` share id 1 (`large` holds it), `sibling` holds id 2.
    let held = listed(&[(1, own), (2, sibling)])
        .merge(&listed(&[(1, large)]))
        .unwrap();
    let rows = rows_of(&held, &own);
    assert_eq!(
        rows.iter()
            .find(|row| row.is_this_device())
            .unwrap()
            .state(),
        OwnDeviceState::Standby,
        "premise"
    );

    assert_eq!(
        refuse_signing_unless_allowed(&rows, Some(&SdkDeviceAuthPublicKey::from_crypto(own))),
        Ok(())
    );
    assert_eq!(
        refuse_signing_unless_allowed(&rows, Some(&SdkDeviceAuthPublicKey::from_crypto(large))),
        Err(SdkError::OwnKeyStandby),
        "the active key under the own id"
    );
    assert_eq!(
        refuse_signing_unless_allowed(&rows, Some(&SdkDeviceAuthPublicKey::from_crypto(sibling))),
        Err(SdkError::OwnKeyStandby)
    );
    assert_eq!(
        refuse_signing_unless_allowed(&rows, None),
        Err(SdkError::OwnKeyStandby)
    );
}

/// A removed device signs nothing, whatever key it names, its own included.
/// Kills: the removed arm mapped to active or standby, the own key let through.
#[test]
fn a_removed_device_may_name_no_key() {
    let [own, sibling, stranger] = keys();
    let mut held = listed(&[(1, own), (2, sibling)]);
    held.revoke(&own).unwrap();
    let rows = rows_of(&held, &own);
    assert_eq!(
        rows.iter()
            .find(|row| row.is_this_device())
            .unwrap()
            .state(),
        OwnDeviceState::Removed,
        "premise"
    );

    for revoking in asked_keys(&own, &sibling, &stranger) {
        assert_eq!(
            refuse_signing_unless_allowed(&rows, revoking.as_ref()),
            Err(SdkError::OwnDeviceRemoved),
            "naming {revoking:?}"
        );
    }
}

/// An active device signs for any key and for no key. Kills: the active arm
/// mapped to standby or removed.
#[test]
fn an_active_device_may_name_any_key() {
    let [own, sibling, stranger] = keys();
    let rows = rows_of(&listed(&[(1, own), (2, sibling)]), &own);

    for revoking in asked_keys(&own, &sibling, &stranger) {
        assert_eq!(
            refuse_signing_unless_allowed(&rows, revoking.as_ref()),
            Ok(())
        );
    }
}

/// A device whose key no row holds (a profile before its first list) is not
/// refused: the entry reads the missing row as unlisted, the signing side of
/// the rule, as the signing entries do. Kills: a missing row read as removed or
/// standby, the entry that returns an error for no own row.
#[test]
fn a_device_with_no_row_of_its_own_may_name_any_key() {
    let [first, own, stranger] = keys();
    let rows = rows_of(&listed(&[(1, first)]), &own);
    assert!(!rows.iter().any(OwnDeviceRow::is_this_device), "premise");

    for revoking in asked_keys(&own, &first, &stranger) {
        assert_eq!(
            refuse_signing_unless_allowed(&rows, revoking.as_ref()),
            Ok(())
        );
    }
}
