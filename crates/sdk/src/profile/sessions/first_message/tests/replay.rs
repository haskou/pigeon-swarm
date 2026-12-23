// SPDX-License-Identifier: AGPL-3.0-only
//! A replayed first message on the device-bound accept path of a real profile
//! (ADR 0011 section 2.6, "Replay and delivery order"). The receiver published
//! no one-time prekey, so nothing but the session state and the seen-base-key
//! table can tell a replay from a new message; each message carries the
//! sender's `IdentityDoc` and `DeviceList`. A refused replay changes no stored
//! record (contact, session, prekeys, seen base keys: every row of the
//! database is compared), hands out no plaintext and no outcome.

use std::collections::BTreeMap;

use pigeon_core::base_key_list::{AccountBaseKeyCap, base_key_room};
use pigeon_crypto::{error::CryptoError, session::record::SessionRecordAddress};
use pigeon_store::sessions;

use super::sessions::{plant_row_in, wipe_the_held_pair};
use super::*;
use crate::error::CoreCause;

/// The prefix of the seen-base-key rows (`pigeon_store::seen_base_keys`).
const SEEN_PREFIX: &str = "seen-base-key.v1.";

/// How many newer states push a state out of a session record: libsignal
/// keeps the current state and 40 archived ones (pinned libsignal v0.105.4,
/// `consts.rs`, `ARCHIVED_STATES_MAX_LENGTH`).
const NEWER_STATES_TO_EVICT: usize = 41;

/// Every row of the profile's database, name and value. Compared whole, never
/// printed: session rows hold libsignal state.
fn rows(profile: &Profile) -> BTreeMap<String, Vec<u8>> {
    let database = &profile.database;
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

fn seen_rows(profile: &Profile) -> usize {
    profile
        .database
        .names_with_prefix(SEEN_PREFIX)
        .unwrap()
        .len()
}

/// Whether `opened` is the refusal of a replay, read at the open.
fn is_refused_as_a_replay(opened: &Result<Received, ReceiveError>) -> bool {
    matches!(
        opened,
        Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
            CryptoError::DuplicateMessage
        ))))
    )
}

/// Bob, who published no one-time prekey, and Alice's first message to him,
/// already accepted once.
fn bob_accepted_alices_first_message() -> (Receiver, Sender, Vec<u8>) {
    let bob = receiver(0);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"only once");
    let opened = bob.profile.inbox(clock()).open(&bob.device.account, &first);
    assert_eq!(opened.unwrap().as_slice(), b"only once");
    (bob, alice, first)
}

/// Alice starts `count` more sessions with Bob, each a new state in the
/// record Bob holds for her device.
fn newer_states(bob: &Receiver, alice: &Sender, count: usize) {
    let mut inbox = bob.profile.inbox(clock());
    for _ in 0..count {
        let newer = bob.first_message_from(alice, 0, b"a newer state");
        assert_eq!(
            inbox.open(&bob.device.account, &newer).unwrap().as_slice(),
            b"a newer state"
        );
    }
}

/// Opens `message` on a profile opened again from disk, and checks that the
/// refusal stored nothing.
fn replay_after_a_restart(bob: &Receiver, message: &[u8]) -> Result<Received, ReceiveError> {
    let restarted = bob.restarted();
    let before = rows(&restarted);
    let replayed = restarted.inbox(clock()).open(&bob.device.account, message);
    assert!(
        rows(&restarted) == before,
        "a refused replay changes no stored row"
    );
    replayed
}

#[test]
fn a_first_message_stores_the_base_key_of_the_state_it_started() {
    let (bob, _alice, _first) = bob_accepted_alices_first_message();
    assert_eq!(seen_rows(&bob.profile), 1);
}

#[test]
fn a_first_message_that_spends_a_one_time_prekey_stores_its_base_key_too() {
    let bob = receiver(1);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"with a one-time prekey");

    let opened = bob.profile.inbox(clock()).open(&bob.device.account, &first);

    assert_eq!(opened.unwrap().as_slice(), b"with a one-time prekey");
    assert_eq!(bob.held_ids(), Vec::<u32>::new());
    assert_eq!(seen_rows(&bob.profile), 1);
}

#[test]
fn a_replayed_first_message_is_refused_after_reopening_the_profile() {
    let (bob, _alice, first) = bob_accepted_alices_first_message();

    let replayed = replay_after_a_restart(&bob, &first);

    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
}

#[test]
fn a_replayed_first_message_is_refused_after_its_state_left_the_archived_states() {
    let (bob, alice, first) = bob_accepted_alices_first_message();
    newer_states(&bob, &alice, NEWER_STATES_TO_EVICT);

    let replayed = replay_after_a_restart(&bob, &first);

    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
    assert_eq!(seen_rows(&bob.profile), NEWER_STATES_TO_EVICT + 1);
}

/// The control of the case above: the state really left the record, so only
/// the seen-base-key row refused the replay. Without the row the same replay
/// opens again as a session start, which is what the table exists to prevent;
/// what is left of it is the seen message id, which does not show the text a
/// second time (`AlreadyShown`, not the refusal of a replay).
#[test]
fn a_replay_past_the_archived_states_opens_again_once_its_seen_row_is_gone() {
    let (bob, alice, first) = bob_accepted_alices_first_message();
    let first_seen = bob.profile.database.names_with_prefix(SEEN_PREFIX).unwrap();
    newer_states(&bob, &alice, NEWER_STATES_TO_EVICT);
    let wiped = wipe_the_held_pair(&bob);
    assert_eq!(
        wiped,
        first_seen.len() + NEWER_STATES_TO_EVICT,
        "the wipe of the pair takes the row of the replayed state and the rows of the newer states"
    );

    let replayed = bob
        .restarted()
        .inbox(clock())
        .open(&bob.device.account, &first);

    assert!(!is_refused_as_a_replay(&replayed), "{replayed:?}");
    assert!(
        matches!(replayed, Err(ReceiveError::AlreadyShown)),
        "{replayed:?}"
    );
}

#[test]
fn a_replayed_first_message_is_refused_after_its_session_row_was_deleted() {
    let (bob, alice, first) = bob_accepted_alices_first_message();
    let address = SessionRecordAddress::of(&alice.device.remote).unwrap();
    let deleted = bob
        .profile
        .database
        .transaction(|transaction| sessions::delete_in(transaction, &address))
        .unwrap();
    assert!(deleted, "the row was there");
    assert!(
        bob.contact_of(&alice).is_some(),
        "the key is not revoked: the contact stays"
    );

    let replayed = replay_after_a_restart(&bob, &first);

    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
}

/// A seen row that is not the one the store writes is never read as "not
/// seen": the replay that reaches it fails its open and stores nothing.
#[test]
fn a_damaged_seen_row_fails_the_open_instead_of_reading_as_not_seen() {
    let (bob, alice, first) = bob_accepted_alices_first_message();
    let address = SessionRecordAddress::of(&alice.device.remote).unwrap();
    bob.profile
        .database
        .transaction(|transaction| sessions::delete_in(transaction, &address))
        .unwrap();
    for name in bob.profile.database.names_with_prefix(SEEN_PREFIX).unwrap() {
        plant_row_in(&bob.profile, &name, &[2]);
    }

    let replayed = replay_after_a_restart(&bob, &first);

    assert!(
        matches!(
            replayed,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
                CryptoError::SessionStoreFailed
            ))))
        ),
        "{replayed:?}"
    );
}

/// The sending key is revoked, which deletes its session rows (ADR 0011
/// section 2.6, merge list, point 6.5). The replay opens on an empty record,
/// so it is the seen-base-key row that refuses it, at the open; the list in
/// effect, which names no holder of the id, would refuse it after that.
#[test]
fn a_replayed_first_message_is_refused_after_the_sending_key_was_revoked() {
    let (bob, alice, first) = bob_accepted_alices_first_message();
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    let alice_key = alice.key.public_key().unwrap();
    devices
        .add(alice.device.account.device_id(), alice_key)
        .unwrap();
    devices.revoke(&alice_key).unwrap();
    let revoking =
        crate::test_support::signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &revoking)
        .unwrap();
    let address = SessionRecordAddress::of(&alice.device.remote).unwrap();
    assert_eq!(
        bob.profile
            .database
            .get(&sessions::row_name(&address))
            .unwrap(),
        None,
        "the revocation deleted the session row"
    );

    let replayed = replay_after_a_restart(&bob, &first);

    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
}

/// Another handle stores the base key of the message in the gap between the
/// bind and the commit: the commit is rolled back whole, and the retry of the
/// round refuses the message at its open. The hook runs before the commit's
/// transaction starts, so the other handle always writes first.
#[test]
fn a_base_key_seen_between_open_and_commit_rolls_back_the_commit() {
    let bob = receiver(0);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"accepted elsewhere");
    let before = rows(&bob.profile);
    let other = bob.restarted();
    let account = *alice.account_id().as_bytes();
    let _hook = set_before_commit(move |fresh_state| {
        let base_key = fresh_state.expect("a first message to Bob starts a state");
        let key = pigeon_store::seen_base_keys::BaseKeyEntry::of(base_key);
        other
            .database
            .transaction(|transaction| {
                let cap = AccountBaseKeyCap::FULL;
                let read = pigeon_store::seen_base_keys::read_list_in(transaction, &account, cap)?;
                let room = base_key_room(cap, read).expect("the list has room");
                pigeon_store::seen_base_keys::insert_listed_in(transaction, room, &key)
            })
            .unwrap();
    });

    let opened = bob.profile.inbox(clock()).open(&bob.device.account, &first);

    assert!(is_refused_as_a_replay(&opened), "{opened:?}");
    let mut after = rows(&bob.profile);
    let planted: Vec<String> = after
        .keys()
        .filter(|name| name.starts_with("seen-base-key."))
        .cloned()
        .collect();
    assert_eq!(planted.len(), 2, "only the other handle's row and its list");
    for name in &planted {
        after.remove(name);
    }
    assert!(after == before, "no contact, session or prekey was stored");
    assert!(bob.contact_of(&alice).is_none());
}

/// Message 2 before Bob's first reply is a session-starting message too, but
/// it continues the state message 1 started: it stores no base key and is
/// never taken for a replay.
#[test]
fn an_honest_second_first_message_before_the_reply_still_opens() {
    let bob = receiver(0);
    let alice = sender("alice");
    let mut conversation = bob.conversation(&alice, 0);
    let one = alice.seal(&mut conversation, b"message one");
    let two = alice.seal(&mut conversation, b"message two");
    assert!(Inbox::starts_session(&two).unwrap());
    let mut inbox = bob.profile.inbox(clock());

    let first = inbox.open(&bob.device.account, &one).unwrap();
    let second = inbox.open(&bob.device.account, &two).unwrap();

    assert_eq!(first.as_slice(), b"message one");
    assert_eq!(second.as_slice(), b"message two");
    assert_eq!(seen_rows(&bob.profile), 1);
}
