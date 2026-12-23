// SPDX-License-Identifier: AGPL-3.0-only
//! The holder check of the commit of a send (ADR 0011 section 2.6 point
//! 6.5): the device a session is for must still be the active holder of its id
//! in the contact the commit compares against. A real profile holds the contact
//! of an account; the lists are real signed lists, and the device is the key
//! that account's first list gave to its id.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::{
    account::Account,
    registration::{FIRST_VERSION, network_ids},
};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    registration_id::RegistrationId,
};

use super::*;
use crate::error::PeerBundleCause;
use crate::{contacts::Source, test_support::signing};

mod removed;

const PASSWORD: &[u8] = b"holder check test password";
const SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_a();

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

/// A profile that holds the contact of the account of `contact` (its first
/// records accepted), and what is needed to sign later lists of that account.
struct Scene {
    _directory: tempfile::TempDir,
    profile: Profile,
    contact: Account,
    key: DeviceAuthKey,
    identity_doc: Vec<u8>,
    holder: RemoteDevice,
}

fn scene() -> Scene {
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::open_or_create(
        &directory.path().join("profile.db"),
        PASSWORD,
        pigeon_crypto::mothers::provisioning_b(),
    )
    .unwrap();
    let contact = Account::for_device(
        crate::test_support::seed::from_provisioning(SEED).unwrap(),
        DeviceId::new(1).unwrap(),
        RegistrationId::generate(),
    );
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let records = signing::first_records(
        &contact,
        &key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &TestClock,
    )
    .unwrap();
    let held = profile
        .accept_answers_into_basis(
            Source::Served,
            &contact.account_id().unwrap(),
            &[(&records.identity_doc, &records.device_list)],
        )
        .unwrap();
    let holder = held
        .contact
        .device_list_crypto()
        .active_device(contact.device_id())
        .unwrap();
    Scene {
        _directory: directory,
        profile,
        contact,
        key,
        identity_doc: records.identity_doc,
        holder,
    }
}

impl Scene {
    /// The contact after the profile accepted `devices` as the next list of the
    /// account.
    fn contact_after(&self, devices: &DeviceSet) -> ReadContact {
        let identity = self.contact.identity().unwrap();
        let identity_pq = self.contact.identity_pq().unwrap();
        let list = signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            FIRST_VERSION + 1,
            devices,
        )
        .unwrap();
        self.profile
            .accept_answers_into_basis(
                Source::Served,
                &self.contact.account_id().unwrap(),
                &[(&self.identity_doc, &list)],
            )
            .unwrap()
    }

    /// The set with the key of the contact revoked.
    fn revoked_key_set(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        let key = self.key.public_key().unwrap();
        devices.add(self.contact.device_id(), key).unwrap();
        devices.revoke(&key).unwrap();
        devices
    }
}

fn is_device_not_active(outcome: &Result<(), SdkError>) -> bool {
    matches!(
        outcome,
        Err(SdkError::PeerBundle(PeerBundleCause(
            DirectoryError::DeviceNotActive
        )))
    )
}

#[test]
fn the_active_holder_of_its_id_is_accepted() {
    let scene = scene();
    let held = scene
        .profile
        .read_contact(&scene.contact.account_id().unwrap());

    ensure_holder(&held.unwrap().unwrap(), &scene.holder).unwrap();
}

#[test]
fn another_key_under_the_id_of_the_device_is_refused() {
    let scene = scene();
    let mut devices = scene.revoked_key_set();
    let newcomer = DeviceAuthKey::generate_for_tests().unwrap();
    devices
        .add(scene.contact.device_id(), newcomer.public_key().unwrap())
        .unwrap();
    let held = scene.contact_after(&devices);

    let outcome = ensure_holder(&held, &scene.holder);

    assert!(is_device_not_active(&outcome), "{outcome:?}");
}

#[test]
fn a_device_whose_id_has_no_active_key_is_refused() {
    let scene = scene();
    let held = scene.contact_after(&scene.revoked_key_set());

    let outcome = ensure_holder(&held, &scene.holder);

    assert!(is_device_not_active(&outcome), "{outcome:?}");
}
