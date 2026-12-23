// SPDX-License-Identifier: AGPL-3.0-only
//! A floor-implied revocation of a key the contact held live (spec §3.10.4
//! point 7.2, rows D19 and G11): the join drops the key with no tombstone, and
//! the transaction that stores the contact still deletes what the key left
//! behind (the write grant it gave; its session rows go through the same
//! `delete_rows` call) and counts the removal in the contact's aggregate
//! notice, n = 1, because the record holds no tombstone a notice could name
//! (spec section 3.10.4 point 6.6), whether the floor came with a newer list,
//! a stale list or a newer list joined at the entry cap. A replay of the same
//! list deletes nothing and raises nothing.
//!
//! Alice's devices: her first device (id 1, first listed at v1), K (id 2, at
//! v2) and L (id 3, at v3); the compacting lists add M (id 4, at v16). Every
//! compacting list has the floor 15, so it revokes K by its floor.

use pigeon_crypto::{device_auth::DeviceAuthPublicKey, write_grant::WriteGrant};
use pigeon_proto::identity_records::MAX_DEVICE_ENTRIES;
use pigeon_store::{contacts, received_grants};

use super::{
    super::{Disk, PUBLIC, Person, alice, fixture::device},
    device_notices::unix_seconds,
};
use crate::{
    ContactDeviceEvent, ContactDeviceNotice, ContactDevicesRemoved, StoredContact,
    error::SdkError,
    profile::{Profile, directory::address::sender_address},
    test_network::network,
    test_support::signing::{CheckpointEntry, checkpoint_list, live, tombstone},
};

/// The floor of every compacting list of these tests.
pub(super) const COMPACTED_FLOOR: u64 = 15;
/// The compacted count of every compacting list of these tests.
pub(super) const COMPACTED_COUNT: u32 = 1;

pub(super) fn new_key() -> DeviceAuthPublicKey {
    pigeon_crypto::mothers::device_auth_public_key()
}

pub(crate) struct Story {
    pub(crate) alice: Person,
    doc: Vec<u8>,
    first: DeviceAuthPublicKey,
    pub(crate) k: DeviceAuthPublicKey,
    pub(crate) l: DeviceAuthPublicKey,
    pub(crate) m: DeviceAuthPublicKey,
}

impl Story {
    pub(crate) fn new() -> Self {
        let alice = alice();
        let doc = alice.identity_doc(1, &[PUBLIC]);
        let first = alice.device_key.public_key().unwrap();
        Self {
            alice,
            doc,
            first,
            k: new_key(),
            l: new_key(),
            m: new_key(),
        }
    }

    pub(crate) fn first_device(&self) -> CheckpointEntry {
        live(self.alice.account.device_id().get(), self.first, 1)
    }

    /// Alice's list of `version` with the checkpoint `(floor, count)`.
    pub(crate) fn list(
        &self,
        version: u64,
        floor: u64,
        compacted_count: u32,
        entries: &[CheckpointEntry],
    ) -> Vec<u8> {
        let account = &self.alice.account;
        checkpoint_list(
            &account.identity().unwrap(),
            &account.identity_pq().unwrap(),
            version,
            floor,
            compacted_count,
            entries,
        )
    }

    /// Whether K holds its id in `contact`.
    pub(crate) fn k_is_active_in(&self, contact: &StoredContact) -> bool {
        contact
            .device_list_crypto()
            .active_device(device(2))
            .is_some_and(|holder| holder.key() == &self.k)
    }

    pub(crate) fn stored(&self, profile: &Profile) -> contacts::ContactRecord {
        contacts::load(&profile.database, &self.alice.account_id())
            .unwrap()
            .expect("a stored contact")
    }

    /// The list of `version` that lists K and L live, no checkpoint.
    fn listing_k(&self, version: u64) -> Vec<u8> {
        self.list(
            version,
            0,
            0,
            &[self.first_device(), live(2, self.k, 2), live(3, self.l, 3)],
        )
    }

    /// The list of `version` under the floor 15 that omits K (first listed at
    /// v2, so the floor revokes it) and lists L and M.
    fn compacted(&self, version: u64) -> Vec<u8> {
        self.list(
            version,
            COMPACTED_FLOOR,
            COMPACTED_COUNT,
            &[self.first_device(), live(3, self.l, 3), live(4, self.m, 16)],
        )
    }

    pub(crate) fn accept(&self, profile: &Profile, list: &[u8]) -> Result<StoredContact, SdkError> {
        profile.accept_contact_crypto(&self.alice.account_id(), &self.doc, list)
    }

    /// Stores a write grant of the device that holds `key` in `public`.
    pub(super) fn plant_grant(&self, profile: &Profile, key: &DeviceAuthPublicKey) {
        let mut record = vec![1, u8::try_from(PUBLIC.len()).unwrap()];
        record.extend_from_slice(PUBLIC);
        record.extend_from_slice(&[7_u8; 32]);
        record.extend_from_slice(&[9_u8; 32]);
        record.extend_from_slice(&1_u64.to_be_bytes());
        crate::grant_node::append_node_for_tests(&mut record, 1);
        profile
            .vault
            .store_received_grant(
                &profile.database,
                &sender_address(&self.alice.account_id(), key),
                &WriteGrant::parse(&record).unwrap(),
            )
            .unwrap();
    }

    /// Whether the profile holds a write grant of the device that holds `key`.
    pub(super) fn holds_grant(&self, profile: &Profile, key: &DeviceAuthPublicKey) -> bool {
        received_grants::held_version(
            &profile.database,
            &sender_address(&self.alice.account_id(), key),
            &network(PUBLIC),
        )
        .unwrap()
        .is_some()
    }

    /// The pending notices that name a device, as `(device id, key)` pairs.
    pub(super) fn pending(&self, profile: &Profile) -> Vec<(u8, DeviceAuthPublicKey)> {
        let notices = profile.pending_contact_device_notices().unwrap();
        assert!(
            notices
                .iter()
                .all(|notice| notice.account_id().to_crypto() == self.alice.account_id()),
            "every notice names Alice"
        );
        notices
            .iter()
            .map(|notice| (notice.device_id().get(), notice.key().to_crypto()))
            .collect()
    }

    /// The count of Alice's pending aggregate notice, if there is one.
    pub(super) fn removed(&self, profile: &Profile) -> Option<u32> {
        let removed = profile.pending_contact_devices_removed().unwrap();
        assert!(removed.len() <= 1, "one aggregate per contact");
        removed.first().map(|aggregate| {
            assert_eq!(aggregate.account_id().to_crypto(), self.alice.account_id());
            aggregate.count()
        })
    }

    /// The profile holds Alice's list of `version` with K and L live, and a
    /// write grant of each.
    fn holding_k_and_l(&self, profile: &Profile, version: u64) {
        let held = self.accept(profile, &self.listing_k(version)).unwrap();
        assert!(held.device_list_crypto().active_device(device(2)).is_some());
        self.plant_grant(profile, &self.k);
        self.plant_grant(profile, &self.l);
    }

    /// What every case checks after the floor revoked K: K holds nothing in
    /// the joined list, K's grant is gone and L's stays, no notice names a
    /// device and the aggregate counts K alone.
    fn assert_k_revoked_by_the_floor(&self, profile: &Profile, contact: &StoredContact) {
        assert_eq!(contact.device_list_crypto().devices().status(&self.k), None);
        assert!(!self.holds_grant(profile, &self.k), "K's grant is deleted");
        assert!(self.holds_grant(profile, &self.l), "L's grant stays");
        assert_eq!(self.pending(profile), [], "no tombstone to name");
        assert_eq!(self.removed(profile), Some(1), "K is counted");
    }
}

/// The next event, which must be a removal: its notices that name a device and
/// its aggregates.
pub(super) fn removal(
    events: &mut crate::ContactDeviceEvents,
) -> (Vec<ContactDeviceNotice>, Vec<ContactDevicesRemoved>) {
    match events.try_next() {
        Some(ContactDeviceEvent::ContactDeviceRemoved { notices, removed }) => (notices, removed),
        other => panic!("expected a removal event, got {other:?}"),
    }
}

#[test]
fn a_newer_list_whose_floor_revokes_a_live_key_deletes_its_grant_and_counts_it_in_the_aggregate() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.holding_k_and_l(&profile, 10);
    let mut events = profile.contact_device_events().unwrap();
    let before = unix_seconds();

    let accepted = story.accept(&profile, &story.compacted(20)).unwrap();

    assert_eq!(
        accepted.device_list_crypto().version(),
        20,
        "the newer-list join"
    );
    story.assert_k_revoked_by_the_floor(&profile, &accepted);
    let (notices, removed) = removal(&mut events);
    assert_eq!(notices, []);
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].count(), 1);
    assert!((before..=unix_seconds()).contains(&removed[0].raised_at_unix_seconds()));
    assert!(events.try_next().is_none());
}

#[test]
fn a_stale_list_whose_floor_revokes_a_live_key_deletes_its_grant_and_counts_it_in_the_aggregate() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.holding_k_and_l(&profile, 20);

    // v18 is below the held v20: the stale step learns the floor.
    let learned = story.accept(&profile, &story.compacted(18)).unwrap();

    assert_eq!(
        learned.device_list_crypto().version(),
        20,
        "the held version stays"
    );
    story.assert_k_revoked_by_the_floor(&profile, &learned);
}

#[test]
fn a_newer_list_joined_at_the_cap_whose_floor_revokes_a_live_key_deletes_its_grant_and_counts_it() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    // v17 is at the cap: the first device, K, L and 1 021 tombstones first
    // listed at v16, which the floor 15 does not cover.
    let fillers: Vec<CheckpointEntry> = (0..MAX_DEVICE_ENTRIES - 3)
        .map(|_| tombstone(5, new_key(), 16))
        .collect();
    let mut at_the_cap = vec![
        story.first_device(),
        live(2, story.k, 2),
        live(3, story.l, 3),
    ];
    at_the_cap.extend_from_slice(&fillers);
    let held = story
        .accept(&profile, &story.list(17, 0, 0, &at_the_cap))
        .unwrap();
    assert_eq!(
        held.device_list_crypto().held_entry_count(),
        MAX_DEVICE_ENTRIES
    );
    story.plant_grant(&profile, &story.k);
    story.plant_grant(&profile, &story.l);
    // v20 adds M and N: with the tombstones held, the join passes the cap, so
    // the held entries take only the revocations (the cap fallback).
    let n = new_key();
    let newer = story.list(
        20,
        COMPACTED_FLOOR,
        COMPACTED_COUNT,
        &[
            story.first_device(),
            live(3, story.l, 3),
            live(4, story.m, 16),
            live(6, n, 20),
        ],
    );

    let accepted = story.accept(&profile, &newer).unwrap();

    let devices = accepted.device_list_crypto().devices();
    assert_eq!(
        (devices.status(&story.m), devices.status(&n)),
        (None, None),
        "the cap fallback added no listed key"
    );
    story.assert_k_revoked_by_the_floor(&profile, &accepted);
}

#[test]
fn a_replay_of_the_list_whose_floor_revoked_a_key_deletes_nothing_and_raises_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.holding_k_and_l(&profile, 10);
    let compacted = story.compacted(20);
    story.accept(&profile, &compacted).unwrap();
    let mut events = profile.contact_device_events().unwrap();
    assert_eq!(removal(&mut events).1.len(), 1, "the first store's notice");
    // A grant that appears under K after the revocation is not the replay's
    // business: the diff is against the stored contact.
    story.plant_grant(&profile, &story.k);

    story.accept(&profile, &compacted).unwrap();

    assert!(story.holds_grant(&profile, &story.k), "nothing is deleted");
    assert_eq!(story.pending(&profile), []);
    assert_eq!(story.removed(&profile), Some(1), "no second count");
    assert!(events.try_next().is_none(), "no event");
}
