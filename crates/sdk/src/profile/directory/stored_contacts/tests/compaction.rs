// SPDX-License-Identifier: AGPL-3.0-only
//! Tombstone compaction at a contact (spec §3.10.4 points 7.5, 7.6 and 7.7,
//! row D22): the contact keeps the floor of its joined list in its record, so
//! a floor learned from a stale list survives a restart and a newer list that
//! lists a compacted key under its original `added_at` revives nothing; the
//! revoked keys a floor covers leave the stored set in the commit that raises
//! the floor.
//!
//! Alice's devices: her first device (first listed at v1), K (id 2, at v2), L
//! (id 3, at v3) and M (id 4, at v16).

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceStatus,
};
use pigeon_store::contacts;

use super::{Disk, PUBLIC, Person, alice, fixture::device, held};
use crate::{
    StoredContact,
    error::SdkError,
    profile::Profile,
    test_signing::{CheckpointEntry, checkpoint_list, live, tombstone},
};

struct Story {
    alice: Person,
    doc: Vec<u8>,
    first: DeviceAuthPublicKey,
    k: DeviceAuthPublicKey,
    l: DeviceAuthPublicKey,
    m: DeviceAuthPublicKey,
}

impl Story {
    fn new() -> Self {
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

    fn first_device(&self) -> CheckpointEntry {
        live(self.alice.account.device_id().get(), self.first, 1)
    }

    /// Alice's list of `version` with the checkpoint `(floor, count)`.
    fn list(&self, version: u64, checkpoint: (u64, u32), entries: &[CheckpointEntry]) -> Vec<u8> {
        let account = &self.alice.account;
        checkpoint_list(
            &account.identity().unwrap(),
            &account.identity_pq().unwrap(),
            version,
            checkpoint,
            entries,
        )
    }

    fn accept(&self, profile: &Profile, list: &[u8]) -> Result<StoredContact, SdkError> {
        profile.accept_contact(&self.alice.account_id(), &self.doc, list)
    }

    /// Whether K holds its id in `contact`.
    fn k_is_active_in(&self, contact: &StoredContact) -> bool {
        contact
            .device_list()
            .active_device(device(2))
            .is_some_and(|holder| holder.key() == &self.k)
    }

    fn stored(&self, profile: &Profile) -> contacts::ContactRecord {
        contacts::load(&profile.database, &self.alice.account_id())
            .unwrap()
            .expect("a stored contact")
    }
}

fn new_key() -> DeviceAuthPublicKey {
    pigeon_crypto::device_auth::DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

#[test]
fn a_floor_learned_from_a_stale_list_survives_a_restart_and_revives_no_compacted_key() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    // v20 of one fork lists K; v18 of another fork compacted (floor 15) and
    // omits K, first listed at v2: the stale step learns that K is revoked.
    let listing_k = story.list(
        20,
        (0, 0),
        &[
            story.first_device(),
            live(2, story.k, 2),
            live(3, story.l, 3),
        ],
    );
    let compacted = story.list(
        18,
        (15, 1),
        &[
            story.first_device(),
            live(3, story.l, 3),
            live(4, story.m, 16),
        ],
    );
    story.accept(&profile, &listing_k).unwrap();
    let learned = story.accept(&profile, &compacted);
    assert!(
        learned
            .as_ref()
            .is_ok_and(|contact| !story.k_is_active_in(contact)),
        "the stale list revokes K by its floor: {:?}",
        learned.err()
    );
    drop(profile);
    let reopened = disk.open();
    let relisting_k = story.list(
        21,
        (0, 0),
        &[
            story.first_device(),
            live(2, story.k, 2),
            live(3, story.l, 3),
        ],
    );

    let after = story.accept(&reopened, &relisting_k);

    assert!(
        after
            .as_ref()
            .is_ok_and(|contact| !story.k_is_active_in(contact)),
        "the floor 15 the contact learned still revokes K after the restart: {:?}",
        after.err()
    );
    assert_eq!(
        story.stored(&reopened).floor(),
        15,
        "the record holds the floor"
    );
    assert!(!story.k_is_active_in(&held(&reopened, &story.alice)));
}

#[test]
fn the_revoked_keys_a_floor_covers_leave_the_stored_set_in_that_commit() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    let listing = story.list(
        3,
        (0, 0),
        &[
            story.first_device(),
            live(2, story.k, 2),
            live(3, story.l, 3),
        ],
    );
    let revoking = story.list(
        4,
        (0, 0),
        &[
            story.first_device(),
            tombstone(2, story.k, 2),
            live(3, story.l, 3),
        ],
    );
    story.accept(&profile, &listing).unwrap();
    story.accept(&profile, &revoking).unwrap();
    assert_eq!(
        story.stored(&profile).revoked_keys(),
        [(device(2), story.k)]
    );
    let compacted = story.list(
        20,
        (15, 1),
        &[
            story.first_device(),
            live(3, story.l, 3),
            live(4, story.m, 16),
        ],
    );

    let accepted = story.accept(&profile, &compacted);

    assert!(
        accepted.is_ok(),
        "a list whose floor drops K's tombstone is taken: {:?}",
        accepted.err()
    );
    let record = story.stored(&profile);
    assert_eq!(record.revoked_keys(), [], "K is absent (row D22)");
    assert_eq!((record.floor(), record.compacted_count()), (15, 1));
    drop(profile);
    let reopened = disk.open();
    let contact = held(&reopened, &story.alice);
    assert_eq!(contact.device_list().devices().status(&story.k), None);
    assert_eq!(contact.device_list().devices().floor(), 15);
    assert_eq!(
        contact.device_list().devices().status(&story.m),
        Some(DeviceStatus::Active(device(4)))
    );
}
