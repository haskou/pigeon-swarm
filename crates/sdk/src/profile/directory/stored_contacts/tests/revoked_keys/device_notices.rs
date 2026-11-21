// SPDX-License-Identifier: AGPL-3.0-only
//! The notice of a removed contact device (ADR 0011 section 2.6, merge list,
//! point 6.6; cases D1 to D9 of the holder note): a contact whose revoked set
//! gains a key raises one persisted notice in the transaction that stores the
//! revocation, the safety number and the other devices stay, and the notice
//! survives a restart and a stream nobody reads until the user acknowledges it.
//! The profile is a real `SQLCipher` file, the accounts and the lists are really
//! signed, and a restart is the profile opened again from its file.

use std::{
    fmt::Write as _,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet, identity_doc::account_of_doc},
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    contact_device_notices::ContactDeviceNotice,
    contacts,
    error::{ContactError, StoreError},
};

use super::{
    super::{BOB_SEED, Disk, PUBLIC, Person, alice, fixture::device, revoked},
    Story,
    key_set::revoking_many_keys,
};
use crate::{
    ContactDeviceEvent, ContactDeviceEvents,
    contacts::StoredContact,
    error::SdkError,
    profile::{Profile, directory::revoked_rows::newly_revoked},
};

/// The name prefix of the notices records, pinned here so a rename is a visible
/// format change.
const NOTICE_PREFIX: &str = "contact.device_notices.v1.";

/// The notices pending in `profile`, which must be exactly one: that of `K`.
fn the_notice_of_k(profile: &Profile, story: &Story) -> ContactDeviceNotice {
    let mut pending = profile.pending_contact_device_notices().unwrap();
    assert_eq!(pending.len(), 1);
    let notice = pending.remove(0);
    assert_eq!(notice.account_id(), &story.alice.account_id());
    assert_eq!(notice.device_id(), device(2));
    assert_eq!(
        notice.key().serialize(),
        story.key.public_key().unwrap().serialize()
    );
    notice
}

fn events_of(profile: &Profile) -> ContactDeviceEvents {
    profile.contact_device_events().unwrap()
}

/// The notices of the next event, which must be a removal.
fn removal_in(events: &mut ContactDeviceEvents) -> Vec<ContactDeviceNotice> {
    match events.try_next() {
        Some(ContactDeviceEvent::ContactDeviceRemoved { notices }) => notices,
        other => panic!("expected a removal event, got {other:?}"),
    }
}

/// How long a test waits for an event that the profile must already have
/// queued: the stream is a plain channel, so this is a failure bound, never a
/// delay. A missing event fails the test at once instead of hanging it.
const EVENT_DEADLINE: Duration = Duration::from_secs(5);

/// The next event of `events`, awaited with a deadline.
async fn next_event(events: &mut ContactDeviceEvents) -> Option<ContactDeviceEvent> {
    tokio::time::timeout(EVENT_DEADLINE, events.next())
        .await
        .expect("the event was queued before the deadline")
}

/// The names of the notices records of `profile`.
fn notice_record_names(profile: &Profile) -> Vec<String> {
    profile.database.names_with_prefix(NOTICE_PREFIX).unwrap()
}

/// The local clock in Unix seconds, as a test reads it.
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn pending_count(profile: &Profile) -> usize {
    profile.pending_contact_device_notices().unwrap().len()
}

/// What the safety number of the contact is made of, as stored: the account, the
/// pinned ML-DSA key and the exact `IdentityDoc` bytes.
fn identity_of(profile: &Profile, story: &Story) -> (Vec<u8>, Vec<u8>) {
    let record = contacts::load(&profile.database, &story.alice.account_id())
        .unwrap()
        .unwrap();
    (
        record.identity_doc().bytes().to_vec(),
        record.identity_pq().as_bytes().to_vec(),
    )
}

// D1

#[test]
fn a_learned_revocation_shows_one_notice_and_keeps_the_safety_number() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let identity_before = identity_of(&profile, &story);
    let mut events = events_of(&profile);
    let before = unix_seconds();

    // Learned from an older list: the stale path.
    let learned = story.accept(&profile, &story.revoking_v4).unwrap();

    let notice = the_notice_of_k(&profile, &story);
    // The time is the local clock at the commit (display only).
    assert!((before..=unix_seconds()).contains(&notice.raised_at_unix_seconds()));
    assert_eq!(removal_in(&mut events), vec![notice]);
    assert!(events.try_next().is_none());
    assert_eq!(identity_of(&profile, &story), identity_before);
    assert_eq!(learned.account_id(), &story.alice.account_id());
    // The contact's other device is not blocked.
    assert!(learned.device_list().active_device(device(1)).is_some());
}

#[test]
fn a_revocation_learned_from_a_newer_list_shows_the_same_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let identity_before = identity_of(&profile, &story);
    let mut events = events_of(&profile);
    let revoking_v7 = story
        .alice
        .device_list(7, &super::super::revoked(&story.alice, &story.key));

    let learned = story.accept(&profile, &revoking_v7).unwrap();

    let notice = the_notice_of_k(&profile, &story);
    assert_eq!(removal_in(&mut events), vec![notice]);
    assert_eq!(identity_of(&profile, &story), identity_before);
    assert!(learned.device_list().active_device(device(1)).is_some());
}

// D2

#[test]
fn a_replay_of_the_revocation_raises_no_second_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut events = events_of(&profile);
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    assert_eq!(removal_in(&mut events), vec![notice.clone()]);
    let revoking_v7 = story
        .alice
        .device_list(7, &super::super::revoked(&story.alice, &story.key));

    let same_older_list = story.accept(&profile, &story.revoking_v4);
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &revoking_v7).unwrap();

    assert!(same_older_list.is_err());
    assert_eq!(
        profile.pending_contact_device_notices().unwrap(),
        vec![notice]
    );
    assert!(events.try_next().is_none());
}

// D3

#[test]
fn two_removed_keys_raise_two_notices_in_one_event() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let mut events = events_of(&profile);
    let (stale, revoked) = revoking_many_keys(&alice, 10, 2);

    profile
        .accept_contact(&alice.account_id(), &doc, &stale)
        .unwrap();

    let mut expected: Vec<Vec<u8>> = revoked
        .iter()
        .map(|(_, key)| key.serialize().to_vec())
        .collect();
    expected.sort();
    let notified = removal_in(&mut events);
    let keys = |notices: &[ContactDeviceNotice]| -> Vec<Vec<u8>> {
        notices
            .iter()
            .map(|notice| notice.key().serialize().to_vec())
            .collect()
    };
    assert_eq!(keys(&notified), expected);
    assert_eq!(
        keys(&profile.pending_contact_device_notices().unwrap()),
        expected
    );
    assert!(events.try_next().is_none());
}

#[test]
fn a_later_revocation_adds_its_notice_beside_the_pending_one() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    let (second, _) = revoking_many_keys(&alice, 9, 1);

    profile
        .accept_contact(&alice.account_id(), &doc, &first)
        .unwrap();
    profile
        .accept_contact(&alice.account_id(), &doc, &second)
        .unwrap();

    assert_eq!(pending_count(&profile), 2);
}

// D4

#[test]
fn the_first_sight_of_a_contact_whose_list_revokes_a_key_raises_no_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    let mut events = events_of(&profile);
    let revoking_v6 = story
        .alice
        .device_list(6, &super::super::revoked(&story.alice, &story.key));

    let first = story.accept(&profile, &revoking_v6).unwrap();

    assert!(story.is_revoked_in(&first));
    assert_eq!(pending_count(&profile), 0);
    assert!(events.try_next().is_none());
    assert_eq!(notice_record_names(&profile), Vec::<String>::new());
}

// D5, D6

#[test]
fn a_notice_raised_before_a_restart_is_pending_and_is_the_first_event_of_the_next_unlock() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    // The stream is never taken: a command line or a bot.
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    drop(profile);

    let reopened = disk.open();
    let mut events = events_of(&reopened);

    assert_eq!(
        events.try_next(),
        Some(ContactDeviceEvent::PendingContactDeviceNotices {
            notices: vec![notice.clone()]
        })
    );
    assert!(events.try_next().is_none());
    assert!(reopened.contact_device_events().is_none());
    assert_eq!(
        reopened.pending_contact_device_notices().unwrap(),
        vec![notice]
    );
}

#[test]
fn a_profile_with_no_notice_queues_no_pending_event_at_unlock() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    drop(profile);

    let reopened = disk.open();

    assert!(events_of(&reopened).try_next().is_none());
}

#[test]
fn a_dropped_stream_loses_no_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    drop(events_of(&profile));

    story.accept(&profile, &story.revoking_v4).unwrap();

    the_notice_of_k(&profile, &story);
}

#[tokio::test]
async fn the_stream_yields_the_removal_a_commit_raised_and_ends_when_the_profile_is_gone() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut events = events_of(&profile);
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    drop(profile);

    assert_eq!(
        next_event(&mut events).await,
        Some(ContactDeviceEvent::ContactDeviceRemoved {
            notices: vec![notice]
        }),
        "a queued event is read before the end"
    );
    assert_eq!(
        next_event(&mut events).await,
        None,
        "the profile that made it is gone"
    );
}

#[tokio::test]
async fn the_first_event_of_an_unlock_is_waited_for_with_the_pending_notices() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    drop(profile);

    let reopened = disk.open();
    let mut events = events_of(&reopened);

    assert_eq!(
        next_event(&mut events).await,
        Some(ContactDeviceEvent::PendingContactDeviceNotices {
            notices: vec![notice]
        })
    );
}

/// The contact of Alice as the store holds it.
fn stored_record(profile: &Profile, story: &Story) -> contacts::ContactRecord {
    contacts::load(&profile.database, &story.alice.account_id())
        .unwrap()
        .unwrap()
}

#[test]
fn the_keys_newly_revoked_are_the_revoked_keys_the_held_contact_lacks() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let listing = stored_record(&profile, &story);
    story.accept(&profile, &story.revoking_v4).unwrap();
    let revoking = stored_record(&profile, &story);
    let key = story.key.public_key().unwrap().serialize().to_vec();
    let serialized = |keys: Vec<DeviceAuthPublicKey>| -> Vec<Vec<u8>> {
        keys.iter().map(|key| key.serialize().to_vec()).collect()
    };
    let nothing = Vec::<Vec<u8>>::new();

    assert_eq!(
        serialized(newly_revoked(Some(&listing), &revoking)),
        vec![key.clone()],
        "a key the held contact does not hold as revoked"
    );
    assert_eq!(
        serialized(newly_revoked(None, &revoking)),
        vec![key],
        "with no contact held, every revoked key is new (the sweep at open)"
    );
    assert_eq!(
        serialized(newly_revoked(Some(&revoking), &revoking)),
        nothing,
        "a key already held is not new"
    );
    assert_eq!(
        serialized(newly_revoked(Some(&revoking), &listing)),
        nothing
    );
    assert_eq!(serialized(newly_revoked(None, &listing)), nothing);
}

// D7

#[test]
fn a_rolled_back_revocation_raises_no_notice_and_no_event() {
    let (_disk, profile) = Disk::new();
    let (_other_disk, other_profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&other_profile, &story.listing_v6).unwrap();
    // Another handle learned the revocation; this one holds version 6 only.
    let learned: StoredContact = story.accept(&other_profile, &story.revoking_v4).unwrap();
    let read = profile
        .read_contact(&story.alice.account_id())
        .unwrap()
        .unwrap();
    let mut events = events_of(&profile);

    let failed =
        profile.store_contact_with(&story.alice.account_id(), Some(&read), &learned, |_| {
            Err(StoreError::Contact(ContactError::ContactChanged))
        });

    assert_eq!(
        failed.err(),
        Some(SdkError::Store(StoreError::Contact(
            ContactError::ContactChanged
        )))
    );
    assert_eq!(pending_count(&profile), 0);
    assert!(events.try_next().is_none());
    assert!(!story.is_revoked_in(&story.contact(&profile)));

    // Control: the same call that succeeds raises the notice and the event.
    profile
        .store_contact_with(&story.alice.account_id(), Some(&read), &learned, |_| Ok(()))
        .unwrap();
    let notice = the_notice_of_k(&profile, &story);
    assert_eq!(removal_in(&mut events), vec![notice]);
}

// D8

#[test]
fn an_acknowledged_notice_is_gone_and_a_replay_raises_it_no_more() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut events = events_of(&profile);
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    assert_eq!(removal_in(&mut events), vec![notice.clone()]);

    profile
        .acknowledge_contact_device_notices(std::slice::from_ref(&notice))
        .unwrap();
    // Twice is not an error: the notice is just not there.
    profile
        .acknowledge_contact_device_notices(&[notice])
        .unwrap();
    let replay = story.accept(&profile, &story.revoking_v4);
    story.accept(&profile, &story.listing_v6).unwrap();
    // A newer list that carries the revocation again is stored (it is newer), so
    // it reaches the diff: the key is in the contact's revoked set already.
    let revoking_v7 = story
        .alice
        .device_list(7, &super::super::revoked(&story.alice, &story.key));
    story.accept(&profile, &revoking_v7).unwrap();
    drop(profile);
    let reopened = disk.open();

    assert!(replay.is_err());
    assert_eq!(pending_count(&reopened), 0);
    assert!(events.try_next().is_none());
    assert!(events_of(&reopened).try_next().is_none());
    assert_eq!(notice_record_names(&reopened), Vec::<String>::new());
    // Acknowledging changes no contact: the key stays revoked.
    assert!(story.is_revoked_in(&story.contact(&reopened)));
}

#[test]
fn acknowledging_one_notice_keeps_the_others_of_the_contact_and_of_another_contact() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let (stale, _) = revoking_many_keys(&alice, 10, 2);
    profile
        .accept_contact(&alice.account_id(), &doc, &stale)
        .unwrap();
    let bob = Story::of(Person::new(BOB_SEED));
    bob.accept(&profile, &bob.listing_v6).unwrap();
    bob.accept(&profile, &bob.revoking_v4).unwrap();
    let all = profile.pending_contact_device_notices().unwrap();
    assert_eq!(all.len(), 3);
    let alices: Vec<&ContactDeviceNotice> = all
        .iter()
        .filter(|notice| notice.account_id() == &alice.account_id())
        .collect();
    assert_eq!(alices.len(), 2);

    profile
        .acknowledge_contact_device_notices(&[alices[0].clone()])
        .unwrap();

    let kept = profile.pending_contact_device_notices().unwrap();
    assert_eq!(kept.len(), 2);
    assert!(!kept.contains(alices[0]));
    assert!(kept.contains(alices[1]));
    assert!(
        kept.iter()
            .any(|notice| notice.account_id() == &bob.alice.account_id())
    );
}

// Attribution through the contact row (spec section 3.13.7)

/// The account of Alice's classical identity key and Bob's ML-DSA-87 key: self
/// consistent and another account than Alice's, with her classical key (the
/// test-only signer of `pigeon-crypto`, mode (b); the product signer refuses
/// keys of two seeds). Its `IdentityDoc` is signed once: signing is
/// randomized, and the same version signed again is another record.
struct SharedClassicalKey {
    alice: Person,
    bob: Person,
    doc: Vec<u8>,
}

impl SharedClassicalKey {
    fn new() -> Self {
        let (alice, bob) = (alice(), Person::new(BOB_SEED));
        let networks = vec![NetworkId::new(PUBLIC.to_vec()).unwrap()];
        let doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
            &alice.account.identity().unwrap(),
            &bob.account.identity_pq().unwrap(),
            1,
            networks,
        )
        .unwrap();
        Self { alice, bob, doc }
    }

    fn account_id(&self) -> AccountId {
        account_of_doc(&self.doc).unwrap()
    }

    /// Accepts the `DeviceList` of `version` over `devices` with the document.
    fn accept(&self, profile: &Profile, version: u64, devices: &DeviceSet) {
        let list = RecordSigner::shared_classical_key_device_list_for_tests(
            &self.alice.account.identity().unwrap(),
            &self.bob.account.identity_pq().unwrap(),
            version,
            devices,
        )
        .unwrap();
        profile
            .accept_contact(&self.account_id(), &self.doc, &list)
            .unwrap();
    }
}

/// The name of the contact row of `account_id`, pinned here like the prefix of
/// the notices records.
fn contact_row(account_id: &AccountId) -> String {
    let mut name = String::from("contact.v1.");
    for byte in account_id.as_bytes() {
        write!(name, "{byte:02x}").unwrap();
    }
    name
}

/// Alice (the story) and the account that shares her classical key, each a
/// contact whose list revoked a key of its own: `K` for Alice, the returned key
/// for the other account.
fn two_accounts_with_one_classical_key(
    profile: &Profile,
) -> (Story, SharedClassicalKey, DeviceAuthPublicKey) {
    let story = Story::new();
    let twin = SharedClassicalKey::new();
    let twin_key = DeviceAuthKey::generate_for_tests().unwrap();
    story.accept(profile, &story.listing_v6).unwrap();
    twin.accept(profile, 6, &twin.alice.two_devices(&twin_key));
    story.accept(profile, &story.revoking_v4).unwrap();
    twin.accept(profile, 7, &revoked(&twin.alice, &twin_key));
    (story, twin, twin_key.public_key().unwrap())
}

#[test]
fn two_contacts_that_share_a_classical_key_each_get_only_their_own_notice() {
    let (_disk, profile) = Disk::new();

    let (story, twin, twin_key) = two_accounts_with_one_classical_key(&profile);

    assert_ne!(twin.account_id(), story.alice.account_id());
    let pending = profile.pending_contact_device_notices().unwrap();
    assert_eq!(pending.len(), 2);
    let key_of = |account: &AccountId| -> Vec<[u8; 33]> {
        pending
            .iter()
            .filter(|notice| notice.account_id() == account)
            .map(|notice| notice.key().serialize())
            .collect()
    };
    assert_eq!(
        key_of(&story.alice.account_id()),
        vec![story.key.public_key().unwrap().serialize()]
    );
    assert_eq!(key_of(&twin.account_id()), vec![twin_key.serialize()]);
}

#[test]
fn the_notice_of_a_row_that_fails_the_account_check_is_left_out_and_shown_under_no_other_account() {
    let (_disk, profile) = Disk::new();
    let (story, twin, twin_key) = two_accounts_with_one_classical_key(&profile);
    // The row of the other account now holds Alice's contact: the same
    // classical key, but its document names the account of Alice's two keys,
    // so the row name is not the account of the document.
    let alices = profile
        .database
        .get(&contact_row(&story.alice.account_id()))
        .unwrap()
        .unwrap()
        .to_vec();
    profile
        .database
        .put(&contact_row(&twin.account_id()), &alices)
        .unwrap();

    let pending = profile.pending_contact_device_notices().unwrap();

    assert_eq!(pending, vec![the_notice_of_k(&profile, &story)]);
    assert!(
        pending
            .iter()
            .all(|notice| notice.key().serialize() != twin_key.serialize())
    );
}

// D9

/// The record of `keys` (all under device id 2, ascending by key), laid out by
/// hand so a test can plant what the store never writes.
fn planted_record(keys: &[DeviceAuthPublicKey]) -> Vec<u8> {
    let mut sorted: Vec<[u8; 33]> = keys.iter().map(DeviceAuthPublicKey::serialize).collect();
    sorted.sort_unstable();
    let mut record = vec![0x01];
    record.extend_from_slice(&u16::try_from(keys.len()).unwrap().to_be_bytes());
    for key in sorted {
        record.push(DeviceId::new(2).unwrap().get());
        record.extend_from_slice(&key);
        record.extend_from_slice(&0_u64.to_be_bytes());
    }
    record
}

/// The one notices record of `profile`: its name and bytes.
fn stored_notices(profile: &Profile) -> (String, Vec<u8>) {
    let names = profile.database.names_with_prefix(NOTICE_PREFIX).unwrap();
    assert_eq!(names.len(), 1);
    let bytes = profile.database.get(&names[0]).unwrap().unwrap().to_vec();
    (names[0].clone(), bytes)
}

#[test]
fn a_malformed_notices_record_is_refused_when_read_and_when_a_revocation_would_raise() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    profile
        .accept_contact(&alice.account_id(), &doc, &first)
        .unwrap();
    let (name, mut record) = stored_notices(&profile);
    // A trailing byte: not what the store writes.
    record.push(0);
    profile.database.put(&name, &record).unwrap();
    let (second, _) = revoking_many_keys(&alice, 9, 1);

    let read = profile.pending_contact_device_notices();
    let raised = profile.accept_contact(&alice.account_id(), &doc, &second);

    let refused = SdkError::Store(StoreError::Contact(
        ContactError::ContactDeviceNoticesMalformed,
    ));
    assert_eq!(read.err(), Some(refused.clone()));
    assert_eq!(raised.err(), Some(refused));
    // Nothing was written over it, and the revocation was not stored without it.
    assert_eq!(stored_notices(&profile), (name, record));
    assert_eq!(
        contacts::load(&profile.database, &alice.account_id())
            .unwrap()
            .unwrap()
            .revoked_keys()
            .len(),
        1
    );
}

#[test]
fn a_notices_record_of_a_contact_that_is_not_stored_is_refused() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    let (name, record) = stored_notices(&profile);
    // The same record under the name of an account the profile has no contact of.
    let other = format!("{NOTICE_PREFIX}{}", "ab".repeat(32));
    profile.database.put(&other, &record).unwrap();
    profile.database.delete(&name).unwrap();

    let read = profile.pending_contact_device_notices();

    assert_eq!(
        read.err(),
        Some(SdkError::Store(StoreError::Contact(
            ContactError::ContactDeviceNoticesMalformed
        )))
    );
}

#[test]
fn a_record_that_would_pass_the_cap_refuses_the_revocation_whole() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    profile
        .accept_contact(&alice.account_id(), &doc, &first)
        .unwrap();
    let (name, _) = stored_notices(&profile);
    // A record at the cap whose keys are not in the revoked set: the writer
    // never makes it, because a notice names a key of the revoked set.
    let at_cap: Vec<DeviceAuthPublicKey> = (0..contacts::MAX_REVOKED_KEYS)
        .map(|_| {
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap()
        })
        .collect();
    let planted = planted_record(&at_cap);
    profile.database.put(&name, &planted).unwrap();
    let (second, _) = revoking_many_keys(&alice, 9, 1);

    let raised = profile.accept_contact(&alice.account_id(), &doc, &second);

    assert_eq!(
        raised.err(),
        Some(SdkError::Store(StoreError::Contact(
            ContactError::ContactDeviceNoticesFull
        )))
    );
    assert_eq!(stored_notices(&profile), (name, planted));
    assert_eq!(
        contacts::load(&profile.database, &alice.account_id())
            .unwrap()
            .unwrap()
            .revoked_keys()
            .len(),
        1
    );
}

#[test]
fn the_notice_that_fills_the_cap_exactly_is_raised() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    profile
        .accept_contact(&alice.account_id(), &doc, &first)
        .unwrap();
    let (name, _) = stored_notices(&profile);
    // One below the cap: the next notice makes it exactly `MAX_REVOKED_KEYS`.
    let below_cap: Vec<DeviceAuthPublicKey> = (0..contacts::MAX_REVOKED_KEYS - 1)
        .map(|_| {
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap()
        })
        .collect();
    profile
        .database
        .put(&name, &planted_record(&below_cap))
        .unwrap();
    let (second, _) = revoking_many_keys(&alice, 9, 1);

    profile
        .accept_contact(&alice.account_id(), &doc, &second)
        .unwrap();

    assert_eq!(pending_count(&profile), contacts::MAX_REVOKED_KEYS);
}
