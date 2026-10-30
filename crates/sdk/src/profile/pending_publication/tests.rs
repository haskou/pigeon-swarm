// SPDX-License-Identifier: AGPL-3.0-only
//! The record of a publication in progress (card PS-817): the four states of
//! its table, and a strict reader that never takes a damaged record for "no
//! record". A real profile, real signed bundle and batch.

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    prekey_batch::{PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch},
    prekeys::{PrivatePrekeys, generate_static_prekeys_with_registration_id},
    seed::Seed,
};
use pigeon_platform::clock::SystemClock;

use super::{MAX_NODE_ADDRESS_BYTES, PendingPublication, PublicationState, RECORD_NAME};
use crate::{
    kdf_slots::{KdfSlot, exclusive_memory_lock},
    profile::{Profile, ProfileError},
};

const SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &[u8] = b"pending publication test password";
const NODE: &[u8] = b"a node peer id";
const ADDRESS: &str = "/ip4/127.0.0.1/tcp/4001/p2p/a-node-peer-id";

struct Disk {
    _directory: tempfile::TempDir,
    _slot: KdfSlot,
    profile: Profile,
}

fn disk() -> Disk {
    let slot = exclusive_memory_lock();
    let directory = tempfile::tempdir().unwrap();
    let profile =
        Profile::open_or_create(&directory.path().join("profile.db"), PASSWORD, SEED).unwrap();
    Disk {
        _directory: directory,
        _slot: slot,
        profile,
    }
}

/// A real signed bundle and batch of the profile's device, and the private
/// halves that go with them.
fn publication(profile: &Profile) -> (PendingPublication, PrivatePrekeys) {
    let seed = Seed::from_provisioning(SEED).unwrap();
    let identity = seed.identity().unwrap();
    let account_id = AccountId::of(&identity.public_key().unwrap());
    let device_id = profile.device_id();
    let key: &DeviceAuthKey = profile.device().auth_key();
    let (public, mut private) = generate_static_prekeys_with_registration_id(
        &identity,
        device_id,
        profile.device().registration_id(),
        &SystemClock,
    )
    .unwrap();
    let bundle = sign_device_bundle(key, 1, &public).unwrap();
    let (one_time, secrets) = generate_one_time_prekeys(2, &|_| false).unwrap();
    let batch = sign_prekey_batch(
        key,
        NODE,
        PrekeyBatchContent {
            account_id: &account_id,
            device_id: DeviceId::new(device_id.get()).unwrap(),
            sequence: 1,
            one_time_prekeys: one_time,
        },
    )
    .unwrap();
    private.add_one_time_prekeys(secrets);
    (
        PendingPublication::new(NODE.to_vec(), ADDRESS.to_owned(), bundle, batch),
        private,
    )
}

#[test]
fn a_profile_that_started_nothing_is_fresh() {
    let disk = disk();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
}

#[test]
fn a_record_and_kept_keys_read_back_as_the_publication_that_was_written() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();

    let PublicationState::Interrupted(read) = disk.profile.publication_state().unwrap() else {
        panic!("a record with kept keys is an interrupted publication");
    };

    assert_eq!(*read, pending);
    assert_eq!(read.node_peer_id(), NODE);
    assert_eq!(read.node_address(), ADDRESS);
}

#[test]
fn a_record_that_was_read_re_encodes_to_the_identical_stored_bytes() {
    // Canonical form: one publication has one stored encoding, so the record
    // the SDK reads is exactly the record it wrote.
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();
    let stored = disk.profile.database.get(RECORD_NAME).unwrap().unwrap();

    let PublicationState::Interrupted(read) = disk.profile.publication_state().unwrap() else {
        panic!("a record with kept keys is an interrupted publication");
    };

    assert_eq!(read.encode().unwrap(), *stored);
}

#[test]
fn a_record_without_kept_keys_is_fresh_because_nothing_was_sent() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Fresh
    ));
}

#[test]
fn kept_keys_without_a_record_are_a_published_bundle() {
    let disk = disk();
    let (_pending, private) = publication(&disk.profile);
    disk.profile.keep_private_prekeys(&private).unwrap();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
}

#[test]
fn finishing_deletes_the_record_and_the_keys_stay() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    disk.profile.keep_pending_publication(&pending).unwrap();
    disk.profile.keep_private_prekeys(&private).unwrap();

    disk.profile.finish_publication().unwrap();

    assert!(matches!(
        disk.profile.publication_state().unwrap(),
        PublicationState::Published
    ));
    assert_eq!(
        disk.profile.held_one_time_prekey_ids().unwrap().len(),
        2,
        "the private keys are kept for the published prekeys"
    );
}

/// The record with every shape of damage a reader must refuse.
fn damaged_records(valid: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut records = vec![("empty", Vec::new())];
    for length in 1..valid.len() {
        records.push(("truncated", valid[..length].to_vec()));
    }
    let mut trailing = valid.to_vec();
    trailing.push(0);
    records.push(("a byte after the batch", trailing));
    let mut format = valid.to_vec();
    format[0] = 2;
    records.push(("another format byte", format));
    let mut no_peer = valid.to_vec();
    no_peer[1] = 0;
    records.push(("an empty peer id", no_peer));
    records.push(("garbage", vec![0xAB; 64]));
    let address_at = 2 + NODE.len();
    let mut no_address = valid.to_vec();
    no_address[address_at..address_at + 2].copy_from_slice(&0_u16.to_be_bytes());
    records.push(("an empty address", no_address));
    let mut huge_address = valid.to_vec();
    let too_long = u16::try_from(MAX_NODE_ADDRESS_BYTES + 1).unwrap();
    huge_address[address_at..address_at + 2].copy_from_slice(&too_long.to_be_bytes());
    records.push(("an address over the cap", huge_address));
    let mut not_text = valid.to_vec();
    not_text[address_at + 2] = 0xFF;
    records.push(("an address that is not UTF-8", not_text));
    records
}

#[test]
fn an_address_over_the_cap_is_not_written_and_one_at_the_cap_is() {
    let disk = disk();
    let (pending, _private) = publication(&disk.profile);
    let (bundle, batch) = pending.into_messages();
    let at_cap = PendingPublication::new(
        NODE.to_vec(),
        "a".repeat(MAX_NODE_ADDRESS_BYTES),
        bundle.clone(),
        batch.clone(),
    );
    let over_cap = PendingPublication::new(
        NODE.to_vec(),
        "a".repeat(MAX_NODE_ADDRESS_BYTES + 1),
        bundle.clone(),
        batch.clone(),
    );
    let empty = PendingPublication::new(NODE.to_vec(), String::new(), bundle, batch);

    assert!(disk.profile.keep_pending_publication(&at_cap).is_ok());
    for refused in [over_cap, empty] {
        assert!(matches!(
            disk.profile.keep_pending_publication(&refused),
            Err(ProfileError::PendingPublicationMalformed)
        ));
    }
}

#[test]
fn a_damaged_record_is_refused_whatever_the_keys_and_is_never_read_as_no_record() {
    let disk = disk();
    let (pending, private) = publication(&disk.profile);
    let valid = pending.encode().unwrap();

    for (shape, record) in damaged_records(&valid) {
        disk.profile.database.put(RECORD_NAME, &record).unwrap();
        assert!(
            matches!(
                disk.profile.publication_state(),
                Err(ProfileError::PendingPublicationMalformed)
            ),
            "{shape}: refused before any key is kept"
        );
    }

    disk.profile.keep_private_prekeys(&private).unwrap();
    for (shape, record) in damaged_records(&valid) {
        disk.profile.database.put(RECORD_NAME, &record).unwrap();
        assert!(
            matches!(
                disk.profile.publication_state(),
                Err(ProfileError::PendingPublicationMalformed)
            ),
            "{shape}: refused with the keys kept"
        );
    }
}
