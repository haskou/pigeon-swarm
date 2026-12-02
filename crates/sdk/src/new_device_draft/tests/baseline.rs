// SPDX-License-Identifier: AGPL-3.0-only
//! The baseline of the own-device notice that activation writes (ADR 0027
//! section 2.6, "A newly linked device"; ADR 0025 section 2.8.5): the
//! provisioning list as the first observed set, the activation list observed
//! with the new key as the exempt listing, and L and T written with them in
//! the activation transaction (the staging database). Real keys, real
//! signatures, real `SQLCipher` files.

use crate::identifiers::{DeviceAuthPublicKey as SdkDeviceAuthPublicKey, DeviceId as SdkDeviceId};
use crate::profile::{environment::ProfileEnvironment, own_observation::OwnDeviceNoticeKind};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, VerifiedDeviceList},
    },
    seed::Seed,
};

use super::{
    activation::{LISTED_VERSION, activate_facts, database_path, device, listed},
    drafted, network, seed,
};
use crate::{
    new_device_draft::activate::LinkedFacts,
    profile::{Profile, own_observation::OwnDeviceEvent},
};

use crate::test_seed::NEW_DEVICE_PASSWORD as PASSWORD;

fn key_larger_than(key: &DeviceAuthPublicKey) -> DeviceAuthPublicKey {
    loop {
        let candidate = pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap();
        if candidate.serialize() > key.serialize() {
            return candidate;
        }
    }
}

/// The list of `devices` at `version`, signed for the account of `seed`, with
/// the bytes it verified from.
fn signed(seed: &Seed, version: u64, devices: &DeviceSet) -> (VerifiedDeviceList, Vec<u8>) {
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = crate::test_signing::device_list(&signer, version, devices).unwrap();
    let list = VerifiedDeviceList::verify(&bytes, signer.keys(), None).unwrap();
    (list, bytes)
}

fn account_of(seed: &Seed) -> AccountId {
    *pigeon_core::account::seed_account_keys(seed)
        .unwrap()
        .account_id()
}

/// A relink: the old device key `old` (larger than the new key) was revoked
/// under id 2 before the linking, and the new key takes the free id 2. The
/// provisioning list revokes `old`; the activation list lists the new key at 2.
struct Relink {
    drafted: super::Drafted,
    seed: Seed,
    old: DeviceAuthPublicKey,
    provisioning: VerifiedDeviceList,
    activation: VerifiedDeviceList,
    activation_bytes: Vec<u8>,
    identity_doc: Vec<u8>,
    existing: DeviceAuthPublicKey,
}

fn relink(extra_at_activation: Option<DeviceAuthPublicKey>) -> Relink {
    let drafted = drafted();
    let seed = seed();
    let new_key = drafted.draft.device_key();
    let old = key_larger_than(new_key.as_crypto());
    let existing = pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let mut provisioned = DeviceSet::new();
    provisioned.add(device(1), existing).unwrap();
    provisioned.add(device(2), old).unwrap();
    provisioned.revoke(&old).unwrap();
    let mut activated = provisioned.clone();
    activated.add(device(2), new_key.to_crypto()).unwrap();
    if let Some(sneaked) = extra_at_activation {
        activated.add(device(3), sneaked).unwrap();
    }
    let (provisioning, _) = signed(&seed, LISTED_VERSION - 1, &provisioned);
    let (activation, activation_bytes) = signed(&seed, LISTED_VERSION, &activated);
    let identity_doc = {
        let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        signer
            .identity_doc(1, vec![network(b"public")], None)
            .unwrap()
    };
    Relink {
        drafted,
        seed,
        old,
        provisioning,
        activation,
        activation_bytes,
        identity_doc,
        existing,
    }
}

impl Relink {
    fn activate(&self, directory: &tempfile::TempDir) -> Profile {
        let facts = LinkedFacts {
            provisioning_list: &self.provisioning,
            activation_list: &self.activation,
            identity_doc_bytes: &self.identity_doc,
            activation_list_bytes: &self.activation_bytes,
            ..listed(&self.drafted, &self.seed, device(2))
        };
        activate_facts(&self.drafted, &facts, &database_path(directory)).unwrap()
    }
}

#[test]
fn a_relinked_device_takes_the_old_key_tombstone_into_its_baseline_and_a_late_pre_revocation_list_raises_nothing()
 {
    let directory = tempfile::tempdir().unwrap();
    let scene = relink(None);
    let profile = scene.activate(&directory);
    let account_id = account_of(&scene.seed);
    let anchor = profile.observation_anchor(&account_id).unwrap().unwrap();
    assert_eq!(anchor.listing_id(), device(2));
    assert_eq!(anchor.baseline_tombstones(), vec![scene.old]);
    let observed = profile.observed_device_set(&account_id).unwrap();
    // A list from before the revocation: it lists the old key, larger than
    // the new one, as not revoked under the listing id, and not the new key.
    let mut late = DeviceSet::new();
    late.add(device(1), scene.existing).unwrap();
    late.add(device(2), scene.old).unwrap();
    let (identity, identity_pq) = (
        scene.seed.identity().unwrap(),
        scene.seed.identity_pq().unwrap(),
    );
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let bytes = crate::test_signing::device_list(&signer, LISTED_VERSION - 2, &late).unwrap();

    profile
        .observe_received_own_list(&account_id, signer.keys(), &bytes)
        .unwrap();

    assert_eq!(profile.pending_own_device_notices().unwrap(), []);
    assert_eq!(profile.observed_device_set(&account_id).unwrap(), observed);
}

#[test]
fn the_listing_id_and_baseline_tombstones_survive_a_restart_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let scene = relink(None);
    let account_id = account_of(&scene.seed);
    let profile = scene.activate(&directory);
    let before = profile.observation_anchor(&account_id).unwrap().unwrap();
    let set_before = profile.observed_device_set(&account_id).unwrap();
    drop(profile);

    let reopened = {
        Profile::open_existing_in(
            &database_path(&directory),
            PASSWORD.as_bytes(),
            &ProfileEnvironment::for_open(),
        )
        .unwrap()
    };

    let after = reopened.observation_anchor(&account_id).unwrap().unwrap();
    assert_eq!(after, before);
    assert_eq!(after.listing_id(), device(2));
    assert_eq!(after.baseline_tombstones(), vec![scene.old]);
    assert_eq!(
        reopened.observed_device_set(&account_id).unwrap(),
        set_before
    );
}

#[test]
fn a_key_anyone_else_listed_between_provisioning_and_activation_raises_a_notice_at_activation() {
    let directory = tempfile::tempdir().unwrap();
    let sneaked = pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap();
    let scene = relink(Some(sneaked));

    let profile = scene.activate(&directory);

    let pending = profile.pending_own_device_notices().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].notice().kind(), OwnDeviceNoticeKind::DeviceAdded);
    assert_eq!(
        pending[0].notice().key(),
        Some((
            SdkDeviceId::from_crypto(device(3)),
            SdkDeviceAuthPublicKey::from_crypto(sneaked)
        ))
    );
    let mut events = profile.own_device_events().unwrap();
    assert!(matches!(
        events.try_next(),
        Some(OwnDeviceEvent::PendingOwnDeviceListNotices { .. })
    ));
}

#[test]
fn the_new_devices_own_listing_raises_nothing_at_activation() {
    let directory = tempfile::tempdir().unwrap();
    let scene = relink(None);

    let profile = scene.activate(&directory);

    assert_eq!(profile.pending_own_device_notices().unwrap(), []);
}
