// SPDX-License-Identifier: AGPL-3.0-only
//! The notice of a removed contact device (ADR 0011 section 2.6, merge list,
//! point 6.6): a contact whose revoked set
//! gains a key raises one persisted notice in the transaction that stores the
//! revocation, the safety number and the other devices stay, and the notice
//! is listed, also after a restart, until the user acknowledges the line that
//! counts it.
//! The profile is a real `SQLCipher` file, the accounts and the lists are really
//! signed, and a restart is the profile opened again from its file.

use std::time::{SystemTime, UNIX_EPOCH};

use pigeon_crypto::work_count;
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    identity_records::{RecordSigner, device_list::DeviceSet, identity_doc::account_of_doc},
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    contact_device_notices::plant_row_for_a_test,
    contacts,
    error::{ContactError, StoreError},
};

use super::{
    super::{
        BOB_SEED, Disk, OWNER_SEED, PASSWORD, PUBLIC, Person, alice, fixture::device, revoked,
    },
    Story,
    key_set::revoking_many_keys,
    stored_notices::{NOTICE_PREFIX, Named, listed, stored, woke},
};
use crate::{
    ContactDeviceChange, ContactDeviceChangeError, ContactDeviceChangeKind,
    contacts::StoredContact,
    error::{SdkError, StoreCause},
    identifiers::AccountId as SdkAccountId,
    profile::{Profile, ProfileError, directory::revoked_rows::newly_revoked_entries},
};

/// The lines about the devices of `account`.
fn changes_of(
    profile: &Profile,
    account: &AccountId,
) -> Result<Vec<ContactDeviceChange>, SdkError> {
    profile.contact_device_changes(SdkAccountId::from_crypto(*account))
}

/// The one line about the devices of `account`.
fn line_of(profile: &Profile, account: &AccountId) -> ContactDeviceChange {
    let mut changes = changes_of(profile, account).unwrap();
    assert_eq!(changes.len(), 1);
    changes.remove(0)
}

/// The one notice of Alice pending in `profile`, which must be that of `K`, listed as one line.
fn the_notice_of_k(profile: &Profile, story: &Story) -> Named {
    let account = story.alice.account_id();
    let mut pending = stored(profile, &account);
    assert_eq!((pending.named.len(), pending.counted), (1, None));
    let notice = pending.named.remove(0);
    assert_eq!(notice.device_id, 2);
    assert_eq!(notice.key, story.key.public_key().unwrap().serialize());
    let line = line_of(profile, &account);
    assert_eq!(
        (line.kind(), line.count(), line.last_seen()),
        (ContactDeviceChangeKind::Removed, 1, Some(notice.raised_at))
    );
    notice
}

/// The names of the notices records of `profile`.
fn notice_record_names(profile: &Profile) -> Vec<String> {
    profile.database.names_with_prefix(NOTICE_PREFIX).unwrap()
}

/// The local clock in Unix seconds, as a test reads it.
pub(super) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// How many removed devices of Alice the user has not seen.
fn pending_count(profile: &Profile) -> usize {
    listed(profile, &alice().account_id()).map_or(0, |count| usize::try_from(count).unwrap())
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
    let mut wake = profile.contact_device_notice_wake();
    let before = unix_seconds();

    // Learned from an older list: the stale path.
    let learned = story.accept(&profile, &story.revoking_v4).unwrap();

    let notice = the_notice_of_k(&profile, &story);
    // The time is the local clock at the commit (display only).
    assert!((before..=unix_seconds()).contains(&notice.raised_at));
    assert!(woke(&mut wake), "the commit that raised it");
    assert_eq!(identity_of(&profile, &story), identity_before);
    assert_eq!(learned.account_id().to_crypto(), story.alice.account_id());
    // The contact's other device is not blocked.
    assert!(
        learned
            .device_list_crypto()
            .active_device(device(1))
            .is_some()
    );
}

#[test]
fn a_revocation_learned_from_a_newer_list_shows_the_same_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let identity_before = identity_of(&profile, &story);
    let mut wake = profile.contact_device_notice_wake();
    let revoking_v7 = story
        .alice
        .device_list(7, &super::super::revoked(&story.alice, &story.key));

    let learned = story.accept(&profile, &revoking_v7).unwrap();

    the_notice_of_k(&profile, &story);
    assert!(woke(&mut wake), "the commit that raised it");
    assert_eq!(identity_of(&profile, &story), identity_before);
    assert!(
        learned
            .device_list_crypto()
            .active_device(device(1))
            .is_some()
    );
}

// D2

#[test]
fn a_replay_of_the_revocation_raises_no_second_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut wake = profile.contact_device_notice_wake();
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    assert!(woke(&mut wake));
    let revoking_v7 = story
        .alice
        .device_list(7, &super::super::revoked(&story.alice, &story.key));

    let same_older_list = story.accept(&profile, &story.revoking_v4);
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &revoking_v7).unwrap();

    assert!(same_older_list.is_err());
    assert_eq!(the_notice_of_k(&profile, &story), notice);
    assert!(!woke(&mut wake), "a replay raises nothing");
}

// D3

#[test]
fn two_removed_keys_raise_two_notices_that_are_one_line() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    let mut wake = profile.contact_device_notice_wake();
    let (stale, revoked) = revoking_many_keys(&alice, 10, 2);

    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &stale)
        .unwrap();

    let mut expected: Vec<[u8; 33]> = revoked.iter().map(|(_, key)| key.serialize()).collect();
    expected.sort_unstable();
    let named: Vec<[u8; 33]> = stored(&profile, &alice.account_id())
        .named
        .iter()
        .map(|notice| notice.key)
        .collect();
    assert_eq!(named, expected);
    assert!(woke(&mut wake));
    assert_eq!(pending_count(&profile), 2);
}

#[test]
fn a_later_revocation_adds_its_notice_beside_the_pending_one() {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    let (second, _) = revoking_many_keys(&alice, 9, 1);

    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &first)
        .unwrap();
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &second)
        .unwrap();

    assert_eq!(pending_count(&profile), 2);
}

// D4

#[test]
fn the_first_sight_of_a_contact_whose_list_revokes_a_key_raises_no_notice() {
    let (_disk, profile) = Disk::new();
    let story = Story::new();
    let mut wake = profile.contact_device_notice_wake();
    let revoking_v6 = story
        .alice
        .device_list(6, &super::super::revoked(&story.alice, &story.key));

    let first = story.accept(&profile, &revoking_v6).unwrap();

    assert!(story.is_revoked_in(&first));
    assert_eq!(pending_count(&profile), 0);
    assert!(!woke(&mut wake));
    assert_eq!(notice_record_names(&profile), Vec::<String>::new());
}

// D5, D6

#[test]
fn a_notice_raised_before_a_restart_is_still_listed() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    // Nobody listens and nobody lists: a command line or a bot.
    story.accept(&profile, &story.revoking_v4).unwrap();
    let notice = the_notice_of_k(&profile, &story);
    drop(profile);

    assert_eq!(the_notice_of_k(&disk.open(), &story), notice);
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
    let serialized = |entries: Vec<contacts::RevokedKey>| -> Vec<Vec<u8>> {
        entries
            .iter()
            .map(|(_, key)| key.serialize().to_vec())
            .collect()
    };
    let nothing = Vec::<Vec<u8>>::new();

    assert_eq!(
        serialized(newly_revoked_entries(Some(&listing), &revoking)),
        vec![key.clone()],
        "a key the held contact does not hold as revoked"
    );
    assert_eq!(
        serialized(newly_revoked_entries(None, &revoking)),
        vec![key],
        "with no contact held, every revoked key is new"
    );
    assert_eq!(
        serialized(newly_revoked_entries(Some(&revoking), &revoking)),
        nothing,
        "a key already held is not new"
    );
    assert_eq!(
        serialized(newly_revoked_entries(Some(&revoking), &listing)),
        nothing
    );
    assert_eq!(serialized(newly_revoked_entries(None, &listing)), nothing);
}

// D7

#[test]
fn a_rolled_back_revocation_raises_no_notice_and_no_wake() {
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
    let mut wake = profile.contact_device_notice_wake();

    let failed =
        profile.store_contact_with(&story.alice.account_id(), Some(&read), &learned, |_| {
            Err(StoreError::Contact(ContactError::ContactChanged))
        });

    assert_eq!(
        failed.err(),
        Some(SdkError::Store(StoreCause(StoreError::Contact(
            ContactError::ContactChanged
        ))))
    );
    assert_eq!(pending_count(&profile), 0);
    assert!(!woke(&mut wake));
    assert!(!story.is_revoked_in(&story.contact(&profile)));

    // Control: the same call that succeeds raises the notice and wakes.
    profile
        .store_contact_with(&story.alice.account_id(), Some(&read), &learned, |_| Ok(()))
        .unwrap();
    the_notice_of_k(&profile, &story);
    assert!(woke(&mut wake));
}

// D8

#[test]
fn an_acknowledged_notice_is_gone_and_a_replay_raises_it_no_more() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    let mut wake = profile.contact_device_notice_wake();
    story.accept(&profile, &story.revoking_v4).unwrap();
    assert!(woke(&mut wake));
    let account = story.alice.account_id();
    let (first, second) = (line_of(&profile, &account), line_of(&profile, &account));

    profile.acknowledge_contact_device_change(first).unwrap();
    assert!(woke(&mut wake), "another view lists again");
    // A second view that showed the same line gives it back too: there is nothing left to end.
    profile.acknowledge_contact_device_change(second).unwrap();
    assert!(woke(&mut wake));
    let replay = story.accept(&profile, &story.revoking_v4);
    story.accept(&profile, &story.listing_v6).unwrap();
    // A newer list that carries the revocation again is stored (it is newer), so
    // it reaches the diff: the key is in the contact's revoked set already.
    let revoking_v7 = story
        .alice
        .device_list(7, &super::super::revoked(&story.alice, &story.key));
    story.accept(&profile, &revoking_v7).unwrap();
    assert!(!woke(&mut wake), "nothing was raised again");
    drop(profile);
    let reopened = disk.open();

    assert!(replay.is_err());
    assert_eq!(pending_count(&reopened), 0);
    assert_eq!(notice_record_names(&reopened), Vec::<String>::new());
    // Acknowledging changes no contact: the key stays revoked.
    assert!(story.is_revoked_in(&story.contact(&reopened)));
}

/// Alice as a contact whose first `count` removed devices are pending; the list that revokes one
/// more is the last value.
fn alice_with_removals(profile: &Profile, count: usize) -> (Person, Vec<u8>, Vec<u8>) {
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    let (first, _) = revoking_many_keys(&alice, 10, count);
    for list in [main, first] {
        profile
            .accept_contact_crypto(&alice.account_id(), &doc, &list)
            .unwrap();
    }
    let (next, _) = revoking_many_keys(&alice, 9, 1);
    (alice, doc, next)
}

#[test]
fn acknowledging_the_line_of_one_contact_keeps_that_of_another() {
    let (_disk, profile) = Disk::new();
    let (alice, _, _) = alice_with_removals(&profile, 2);
    let bob = Story::of(Person::new(BOB_SEED));
    bob.accept(&profile, &bob.listing_v6).unwrap();
    bob.accept(&profile, &bob.revoking_v4).unwrap();
    let shown = line_of(&profile, &alice.account_id());
    assert_eq!(shown.count(), 2);

    profile.acknowledge_contact_device_change(shown).unwrap();

    assert_eq!(listed(&profile, &alice.account_id()), None);
    assert_eq!(listed(&profile, &bob.alice.account_id()), Some(1));
}

#[test]
fn a_removal_between_the_list_and_the_acknowledgement_stays_pending() {
    let (_disk, profile) = Disk::new();
    let (alice, doc, next) = alice_with_removals(&profile, 2);
    let shown = line_of(&profile, &alice.account_id());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &next)
        .unwrap();
    assert_eq!(listed(&profile, &alice.account_id()), Some(3));

    profile.acknowledge_contact_device_change(shown).unwrap();

    assert_eq!(listed(&profile, &alice.account_id()), Some(1));
}

#[test]
fn a_line_of_an_earlier_open_is_refused_before_any_read() {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    let account = story.alice.account_id();
    let (shown, control) = (line_of(&profile, &account), line_of(&profile, &account));
    let reopened = disk.open();
    let mut wake = reopened.contact_device_notice_wake();
    let (_, record) = stored_notices(&reopened);
    // A record that does not decode, so a read would give another error.
    plant_row_for_a_test(&reopened.database, &account, b"not a record").unwrap();

    let refused = reopened.acknowledge_contact_device_change(shown);

    assert_eq!(refused, Err(ContactDeviceChangeError::OfAnotherHandle));
    assert!(!woke(&mut wake), "nothing changed");
    // Control: the open that listed the line meets the record.
    assert!(matches!(
        profile.acknowledge_contact_device_change(control),
        Err(ContactDeviceChangeError::Own(SdkError::Store(_)))
    ));
    plant_row_for_a_test(&reopened.database, &account, &record).unwrap();
    assert_eq!(listed(&reopened, &account), Some(1));
}

#[test]
fn a_line_whose_time_is_unknown_for_one_removal_gives_no_time() {
    let (_disk, profile) = Disk::new();
    let (alice, _, _) = alice_with_removals(&profile, 1);
    assert!(
        line_of(&profile, &alice.account_id()).last_seen().is_some(),
        "control"
    );
    let (_, mut record) = stored_notices(&profile);
    let time = record.len() - 8;
    record[time..].fill(0);
    plant_row_for_a_test(&profile.database, &alice.account_id(), &record).unwrap();

    let line = line_of(&profile, &alice.account_id());

    assert_eq!((line.count(), line.last_seen()), (1, None));
}

#[test]
fn a_printed_line_shows_what_its_getters_give_and_names_nobody() {
    let (_disk, profile) = Disk::new();
    let (alice, _, _) = alice_with_removals(&profile, 1);
    let line = line_of(&profile, &alice.account_id());

    let printed = format!("{line:?}");

    assert_eq!(
        printed,
        format!(
            "ContactDeviceChange {{ kind: Removed, count: 1, last_seen: Some({}), .. }}",
            line.last_seen().unwrap()
        )
    );
}

#[test]
fn the_list_of_one_contact_checks_no_device_key_with_several_contacts_in_the_store() {
    let (_disk, profile) = Disk::new();
    let (alice, doc, next) = alice_with_removals(&profile, 30);
    let bob = Story::of(Person::new(BOB_SEED));
    bob.accept(&profile, &bob.listing_v6).unwrap();
    bob.accept(&profile, &bob.revoking_v4).unwrap();
    let account = SdkAccountId::from_crypto(alice.account_id());

    work_count::reset();
    let changes = profile.contact_device_changes(account).unwrap();
    let checks = work_count::take().canonical_key_checks;

    assert_eq!((changes[0].count(), checks), (30, 0));
    // Control: the counter counts the keys of the raise, which reads the same record.
    work_count::reset();
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &next)
        .unwrap();
    assert!(work_count::take().canonical_key_checks >= 30);
}

// Two accounts that share a classical key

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
            .accept_contact_crypto(&self.account_id(), &self.doc, &list)
            .unwrap();
    }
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
    the_notice_of_k(&profile, &story);
    let twins = stored(&profile, &twin.account_id());
    assert_eq!(twins.named.len(), 1);
    assert_eq!(twins.named[0].key, twin_key.serialize());
    let shown = line_of(&profile, &twin.account_id());
    profile.acknowledge_contact_device_change(shown).unwrap();
    assert_eq!(listed(&profile, &twin.account_id()), None);
    the_notice_of_k(&profile, &story);
}

// D9

/// The record of `keys` (all under device id 2, ascending by key, no
/// aggregate), laid out by hand so a test can plant what the store never
/// writes.
fn planted_record(keys: &[DeviceAuthPublicKey]) -> Vec<u8> {
    let mut sorted: Vec<[u8; 33]> = keys.iter().map(DeviceAuthPublicKey::serialize).collect();
    sorted.sort_unstable();
    let mut record = vec![0x03];
    record.extend_from_slice(&u16::try_from(keys.len()).unwrap().to_be_bytes());
    for key in sorted {
        record.push(0x01);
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
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &first)
        .unwrap();
    let (name, mut record) = stored_notices(&profile);
    // A trailing byte: not what the store writes.
    record.push(0);
    plant_row_for_a_test(&profile.database, &alice.account_id(), &record).unwrap();
    let (second, _) = revoking_many_keys(&alice, 9, 1);

    let read = changes_of(&profile, &alice.account_id());
    let raised = profile.accept_contact_crypto(&alice.account_id(), &doc, &second);

    let refused = SdkError::Store(StoreCause(StoreError::Contact(
        ContactError::ContactDeviceNoticesMalformed,
    )));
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
fn a_planted_record_at_the_cap_whose_keys_the_contact_does_not_hold_is_counted_and_the_revocation_stored()
 {
    let (_disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    let (first, _) = revoking_many_keys(&alice, 10, 1);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &first)
        .unwrap();
    // A record at the cap whose keys are not in the revoked set: the writer
    // never makes it, because a notice names only a key of the revoked set.
    let at_cap: Vec<DeviceAuthPublicKey> = (0..contacts::MAX_REVOKED_KEYS)
        .map(|_| pigeon_crypto::mothers::device_auth_public_key())
        .collect();
    plant_row_for_a_test(
        &profile.database,
        &alice.account_id(),
        &planted_record(&at_cap),
    )
    .unwrap();
    let (second, newly) = revoking_many_keys(&alice, 9, 1);

    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &second)
        .unwrap();

    let pending = stored(&profile, &alice.account_id());
    let named: Vec<[u8; 33]> = pending.named.iter().map(|notice| notice.key).collect();
    assert_eq!(
        named,
        [newly[0].1.serialize()],
        "only the key the contact holds as revoked keeps a notice"
    );
    assert_eq!(
        pending.counted.map(|(count, _)| count),
        Some(u32::try_from(contacts::MAX_REVOKED_KEYS).unwrap())
    );
    assert_eq!(
        pending_count(&profile),
        contacts::MAX_REVOKED_KEYS + 1,
        "one line counts both"
    );
    assert_eq!(
        contacts::load(&profile.database, &alice.account_id())
            .unwrap()
            .unwrap()
            .revoked_keys()
            .len(),
        2,
        "the revocation is stored"
    );
}

/// The store error that refuses the next open of `disk` once `profile`, which holds it open, is
/// closed.
fn refusal_of_the_open(disk: &Disk, profile: Profile) -> StoreError {
    drop(profile);
    match Profile::open_or_create(&disk.path, PASSWORD.as_bytes(), OWNER_SEED) {
        Err(ProfileError::Store(StoreCause(refused))) => refused,
        Err(other) => panic!("another refusal: {other}"),
        Ok(_) => panic!("the profile opened"),
    }
}

/// A profile that holds one notice of Alice.
fn profile_with_one_notice() -> (Disk, Profile) {
    let (disk, profile) = Disk::new();
    let story = Story::new();
    story.accept(&profile, &story.listing_v6).unwrap();
    story.accept(&profile, &story.revoking_v4).unwrap();
    (disk, profile)
}

const NOTICES_REFUSED: StoreError =
    StoreError::Contact(ContactError::ContactDeviceNoticesMalformed);

#[test]
fn a_notices_record_of_another_layout_refuses_the_open() {
    let (disk, profile) = profile_with_one_notice();
    let (_, mut record) = stored_notices(&profile);
    record.push(0);
    plant_row_for_a_test(&profile.database, &alice().account_id(), &record).unwrap();

    assert_eq!(refusal_of_the_open(&disk, profile), NOTICES_REFUSED);
}

#[test]
fn a_notices_record_of_no_contact_refuses_the_open() {
    let (disk, profile) = profile_with_one_notice();
    let (_, record) = stored_notices(&profile);
    let bob = Person::new(BOB_SEED);
    plant_row_for_a_test(&profile.database, &bob.account_id(), &record).unwrap();

    assert_eq!(refusal_of_the_open(&disk, profile), NOTICES_REFUSED);
}

/// The canonical key checks of an open of a profile whose one contact revoked `count` keys and has
/// a pending notice for each.
fn key_checks_of_an_open(count: usize) -> u32 {
    let (disk, profile) = Disk::new();
    let alice = alice();
    let doc = alice.identity_doc(1, &[PUBLIC]);
    let main = alice.device_list(20, &alice.first_devices());
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &main)
        .unwrap();
    let (revoking, _) = revoking_many_keys(&alice, 10, count);
    profile
        .accept_contact_crypto(&alice.account_id(), &doc, &revoking)
        .unwrap();
    assert_eq!(pending_count(&profile), count);
    drop(profile);

    work_count::reset();
    let _reopened = disk.open();
    work_count::take().canonical_key_checks
}

#[test]
fn the_open_checks_no_key_of_the_revoked_keys_and_notices_of_a_contact() {
    assert_eq!(key_checks_of_an_open(30), key_checks_of_an_open(1));
}
