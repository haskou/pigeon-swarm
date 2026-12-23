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

use pigeon_crypto::identity_records::device_list::DeviceStatus;

use super::revoked_keys::floor_implied::Story;
use super::{Disk, fixture::device, held};
use crate::test_support::signing::{live, tombstone};

#[test]
fn a_floor_learned_from_a_stale_list_survives_a_restart_and_revives_no_compacted_key() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    // v20 of one fork lists K; v18 of another fork compacted (floor 15) and
    // omits K, first listed at v2: the stale step learns that K is revoked.
    let listing_k = story.list(
        20,
        0,
        0,
        &[
            story.first_device(),
            live(2, story.k, 2),
            live(3, story.l, 3),
        ],
    );
    let compacted = story.list(
        18,
        15,
        1,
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
        0,
        0,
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
        0,
        0,
        &[
            story.first_device(),
            live(2, story.k, 2),
            live(3, story.l, 3),
        ],
    );
    let revoking = story.list(
        4,
        0,
        0,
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
        15,
        1,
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
    assert_eq!(
        contact.device_list_crypto().devices().status(&story.k),
        None
    );
    assert_eq!(contact.device_list_crypto().devices().floor(), 15);
    assert_eq!(
        contact.device_list_crypto().devices().status(&story.m),
        Some(DeviceStatus::Active(device(4)))
    );
}
