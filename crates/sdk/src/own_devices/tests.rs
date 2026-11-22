// SPDX-License-Identifier: AGPL-3.0-only
//! The read of the rows over a real profile (spec section 3.13.8): what
//! [`Profile::own_device_rows`] returns for a profile with no own list and for
//! one that keeps its first list. The state of each key is `rows_from`, tested
//! in `tests/notices/device_commands/listing` of `pigeon-cli`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::registration::network_ids;
use pigeon_crypto::{clock::Clock, device::DeviceId, device_fingerprint::DeviceFingerprint};

use super::{OwnDeviceState, refuse_signing_unless_allowed};
use crate::{error::SdkError, profile::Profile, test_signing};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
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
    assert_eq!(rows[0].key(), &own_key);
    assert_eq!(rows[0].device_id(), profile.device_id());
    assert_eq!(rows[0].state(), OwnDeviceState::Active);
    assert!(rows[0].is_this_device());
    assert_eq!(
        rows[0].fingerprint().to_string(),
        DeviceFingerprint::of(&own_key).to_string()
    );
}

fn id(value: u8) -> DeviceId {
    DeviceId::new(value).unwrap()
}

/// A standby device signs only the revocation of the id it holds itself: the
/// own id passes, another id and a signature that names no device are refused.
/// Kills: the standby arm of the entry mapped to active, the own id compared
/// with `!=`, a `None` that counts as the own id.
#[test]
fn a_standby_device_may_name_only_its_own_id() {
    let standby = OwnDeviceState::Standby;

    assert_eq!(
        refuse_signing_unless_allowed(standby, id(1), Some(id(1))),
        Ok(())
    );
    assert_eq!(
        refuse_signing_unless_allowed(standby, id(1), Some(id(2))),
        Err(SdkError::OwnKeyStandby)
    );
    assert_eq!(
        refuse_signing_unless_allowed(standby, id(1), None),
        Err(SdkError::OwnKeyStandby)
    );
}

/// A removed device signs nothing, whatever id it names; so does a row in the
/// state `Revoked`, which is never this device's own and reads as removed.
/// Kills: the removed arm mapped to active or standby, the own id let through.
#[test]
fn a_removed_device_may_name_no_id() {
    for state in [OwnDeviceState::Removed, OwnDeviceState::Revoked] {
        for revoking in [None, Some(id(1)), Some(id(2))] {
            assert_eq!(
                refuse_signing_unless_allowed(state, id(1), revoking),
                Err(SdkError::OwnDeviceRemoved),
                "{state} naming {revoking:?}"
            );
        }
    }
}

/// An active device signs for any id and for no id. Kills: the active arm
/// mapped to standby or removed.
#[test]
fn an_active_device_may_name_any_id() {
    for revoking in [None, Some(id(1)), Some(id(2))] {
        assert_eq!(
            refuse_signing_unless_allowed(OwnDeviceState::Active, id(1), revoking),
            Ok(())
        );
    }
}
