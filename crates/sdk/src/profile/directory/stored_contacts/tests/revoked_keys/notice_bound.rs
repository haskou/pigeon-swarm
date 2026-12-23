// SPDX-License-Identifier: AGPL-3.0-only
//! The bound on a contact's notices under floors (spec section 3.10.4 point
//! 6.6): the notices of tombstones a floor drops are counted in the one
//! aggregate, so a contact whose unacknowledged removals pass 1 024 still
//! stores every later revocation, a replay counts nothing twice, and an
//! acknowledge of a count read before more removals leaves those pending.
//!
//! Alice's v11 revokes 1 022 keys (first listed at v11) beside her first
//! device; v20 has the floor 15, which drops them all, and lists K (id 2,
//! first listed at v20, so a later tombstone of K is above the floor).

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::DeviceStatus,
};

use super::{
    super::{Disk, fixture::device},
    floor_implied::{Story, new_key, removal},
};
use crate::{
    ContactDeviceEvents,
    profile::Profile,
    test_support::signing::{CheckpointEntry, live, tombstone},
};

/// The keys v11 revokes, which leave a tombstone only until the floor of v20.
const DROPPED: usize = 1_022;

/// The count of the floor of v20.
const DROPPED_COUNT: u32 = 1_022;

/// The profile holds Alice's v20: the 1 022 notices of v11 are counted in the
/// aggregate, no notice names a device, and K is live with a write grant.
fn past_a_floor(profile: &Profile, story: &Story) {
    story
        .accept(profile, &story.list(10, 0, 0, &[story.first_device()]))
        .unwrap();
    let mut v11 = vec![story.first_device()];
    v11.extend((0..DROPPED).map(|_| tombstone(5, new_key(), 11)));
    story.accept(profile, &story.list(11, 0, 0, &v11)).unwrap();
    assert_eq!(story.pending(profile).len(), DROPPED);
    story
        .accept(
            profile,
            &story.list(
                20,
                15,
                DROPPED_COUNT,
                &[story.first_device(), live(2, story.k, 20)],
            ),
        )
        .unwrap();
    assert_eq!(story.pending(profile), []);
    assert_eq!(story.removed(profile), Some(DROPPED_COUNT));
    story.plant_grant(profile, &story.k);
}

/// Alice's v21, which revokes K and two new keys: with the 1 022 counted
/// removals, 1 025 are unacknowledged.
fn revoking_k(story: &Story) -> (Vec<u8>, [DeviceAuthPublicKey; 2]) {
    let others = [new_key(), new_key()];
    let entries: Vec<CheckpointEntry> = [
        story.first_device(),
        tombstone(2, story.k, 20),
        tombstone(3, others[0], 21),
        tombstone(4, others[1], 21),
    ]
    .into();
    (story.list(21, 15, DROPPED_COUNT, &entries), others)
}

/// The keys of the pending notices that name a device, sorted.
fn named(profile: &Profile, story: &Story) -> Vec<[u8; 33]> {
    let mut keys: Vec<[u8; 33]> = story
        .pending(profile)
        .iter()
        .map(|(_, key)| key.serialize())
        .collect();
    keys.sort_unstable();
    keys
}

/// Reads every event the stream has queued, so the next one is new.
fn drained(events: &mut ContactDeviceEvents) {
    while events.try_next().is_some() {}
}

fn sorted(keys: &[DeviceAuthPublicKey]) -> Vec<[u8; 33]> {
    let mut keys: Vec<[u8; 33]> = keys.iter().map(DeviceAuthPublicKey::serialize).collect();
    keys.sort_unstable();
    keys
}

#[test]
fn a_contact_whose_unacknowledged_removals_pass_1024_keeps_revoking() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    past_a_floor(&profile, &story);
    let (v21, others) = revoking_k(&story);

    let contact = story.accept(&profile, &v21).unwrap();

    let devices = contact.device_list_crypto().devices();
    assert_eq!(
        devices.status(&story.k),
        Some(DeviceStatus::Revoked(device(2)))
    );
    assert!(
        contact
            .device_list_crypto()
            .active_device(device(2))
            .is_none(),
        "nothing goes to K"
    );
    assert!(
        !story.holds_grant(&profile, &story.k),
        "K's grant is deleted"
    );
    assert_eq!(
        named(&profile, &story),
        sorted(&[story.k, others[0], others[1]]),
        "K and the two new keys are named"
    );
    assert_eq!(
        story.removed(&profile),
        Some(DROPPED_COUNT),
        "the count is kept"
    );
}

#[test]
fn a_replay_past_the_bound_deletes_nothing_raises_nothing_and_counts_nothing() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    past_a_floor(&profile, &story);
    let mut events = profile.contact_device_events().unwrap();
    let (v21, _) = revoking_k(&story);
    story.accept(&profile, &v21).unwrap();
    let before = named(&profile, &story);
    drained(&mut events);
    // A grant that appears under K after its revocation is not the replay's
    // business: the diff is against the stored contact.
    story.plant_grant(&profile, &story.k);

    story.accept(&profile, &v21).unwrap();

    assert!(story.holds_grant(&profile, &story.k), "nothing is deleted");
    assert_eq!(named(&profile, &story), before, "no notice is added");
    assert_eq!(
        story.removed(&profile),
        Some(DROPPED_COUNT),
        "n is unchanged"
    );
    assert!(events.try_next().is_none(), "no event");
}

#[test]
fn acknowledging_a_count_read_before_a_later_floor_leaves_the_removals_counted_since() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    past_a_floor(&profile, &story);
    let mut events = profile.contact_device_events().unwrap();
    let (v21, _) = revoking_k(&story);
    story.accept(&profile, &v21).unwrap();
    let read = profile.pending_contact_devices_removed().unwrap();
    drained(&mut events);
    // v30 has the floor 25: it drops the three tombstones of v21.
    let v30 = story.list(30, 25, DROPPED_COUNT + 3, &[story.first_device()]);
    story.accept(&profile, &v30).unwrap();
    let (notices, removed) = removal(&mut events);
    assert_eq!(notices, []);
    assert_eq!(
        removed[0].count(),
        DROPPED_COUNT + 3,
        "the event shows the total"
    );

    profile.acknowledge_contact_devices_removed(&read).unwrap();

    assert_eq!(story.pending(&profile), [], "no notice names a device");
    assert_eq!(
        story.removed(&profile),
        Some(3),
        "the three counted since stay"
    );
}
