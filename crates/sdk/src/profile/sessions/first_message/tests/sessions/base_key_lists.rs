// SPDX-License-Identifier: AGPL-3.0-only
//! The per-account list of seen base keys in a real profile (ADR 0014 section 2.6.2): every
//! fresh state a first message starts is listed under its sender account, a message request, an
//! accepted contact and the own account alike, and a fresh state of an account at its cap is
//! refused for good with nothing stored and nothing evicted. A held state still opens, a replay
//! is still refused at the open, and other accounts are not touched. Real profiles, real
//! sessions, real signed records; every test lowers the account cap to 4 with the test-only seam
//! (`lower_base_key_cap`), and the one test of the full cap is the first below.

use pigeon_core::base_key_list::AccountBaseKeyCap;
use pigeon_crypto::{error::CryptoError, hex, session::record::SessionRecordAddress};
use pigeon_store::{correspondents, sessions};

use super::own_support::{first_message_to, siblings};
use super::*;
use crate::error::CoreCause;

/// The cap every scene but the first runs under.
const LOWERED: usize = 4;

/// The prefix of the seen-base-key rows.
const SEEN_PREFIX: &str = "seen-base-key.v1.";

/// `bob` opens `message` with a fresh inbox.
fn receive(bob: &Receiver, message: &[u8]) -> Result<Received, ReceiveError> {
    bob.profile
        .inbox(clock())
        .open(&bob.device.account, message)
}

/// `message` opens at `bob` and shows `text`.
fn assert_shown(bob: &Receiver, message: &[u8], text: &[u8]) {
    let opened = receive(bob, message);
    assert_eq!(opened.unwrap().as_slice(), text);
}

/// A first message of `from` that starts a fresh state: `bob` published no one-time prekey, and
/// every call starts a new conversation with a new base key.
fn fresh(bob: &Receiver, from: &Sender, text: &[u8]) -> Vec<u8> {
    bob.first_message_from(from, 0, text)
}

fn accept(profile: &Profile, account: &AccountId) {
    correspondents::add_for_a_test(&profile.database, account).unwrap();
}

/// How many entries the list of `account` in `profile` holds, `None` when it has none.
fn listed(profile: &Profile, account: &AccountId) -> Option<usize> {
    let name = format!("seen-base-key.list.v1.{}", hex::encode(account.as_bytes()));
    profile
        .database
        .get(&name)
        .unwrap()
        .map(|stored| usize::from(stored[1]))
}

fn seen_rows(profile: &Profile) -> Vec<String> {
    profile.database.names_with_prefix(SEEN_PREFIX).unwrap()
}

fn has_request_head(profile: &Profile, account: &AccountId) -> bool {
    let name = format!("message-request.v1.a.{}", hex::encode(account.as_bytes()));
    profile.database.get(&name).unwrap().is_some()
}

/// Every row of the database, name and value: compared whole to prove that a refusal stored
/// nothing (no row, no list change, no session, no history, no seen id, no acknowledgement).
fn every_row(profile: &Profile) -> Vec<(String, Vec<u8>)> {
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

fn is_refused_as_a_replay(opened: &Result<Received, ReceiveError>) -> bool {
    matches!(
        opened,
        Err(ReceiveError::Core(CoreCause(CoreError::Crypto(
            CryptoError::DuplicateMessage
        ))))
    )
}

/// Bob with `alice` accepted after her first fresh state, at `entries` listed fresh states; the
/// first message of each is returned.
fn accepted_at(entries: usize) -> (Receiver, Sender, Vec<Vec<u8>>) {
    let bob = receiver(0);
    let alice = sender("alice");
    let mut sent = Vec::new();
    for number in 0..entries {
        let message = fresh(&bob, &alice, format!("state {number}").as_bytes());
        assert_shown(&bob, &message, format!("state {number}").as_bytes());
        if number == 0 {
            accept(&bob.profile, &alice.account_id());
        }
        sent.push(message);
    }
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(entries));
    (bob, alice, sent)
}

#[test]
fn a_profile_that_was_given_no_override_holds_the_full_account_cap() {
    assert_eq!(
        super::super::super::store::base_key_cap(),
        AccountBaseKeyCap::FULL
    );
    let lowered = lower_base_key_cap(LOWERED);
    assert_eq!(
        super::super::super::store::base_key_cap(),
        AccountBaseKeyCap::lowered(LOWERED).unwrap()
    );
    drop(lowered);
    assert_eq!(
        super::super::super::store::base_key_cap(),
        AccountBaseKeyCap::FULL
    );
}

#[test]
fn an_accepted_contacts_fifth_fresh_state_is_refused_for_good_and_stores_nothing() {
    let _cap = lower_base_key_cap(LOWERED);
    let (bob, alice, _) = accepted_at(LOWERED);
    let before = every_row(&bob.profile);

    let refused = receive(&bob, &fresh(&bob, &alice, b"one too many"));

    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(every_row(&bob.profile), before);
}

#[test]
fn at_the_cap_a_replay_of_a_listed_first_message_is_refused_as_a_replay_and_changes_nothing() {
    let _cap = lower_base_key_cap(LOWERED);
    let (bob, _alice, sent) = accepted_at(LOWERED);
    let before = every_row(&bob.profile);

    let replayed = receive(&bob, &sent[1]);

    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
    assert_eq!(every_row(&bob.profile), before);
}

#[test]
fn at_the_cap_a_repeated_first_message_of_a_held_state_opens_and_another_contact_opens() {
    let _cap = lower_base_key_cap(LOWERED);
    let (bob, alice, _) = accepted_at(LOWERED - 1);
    let mut held = bob.conversation(&alice, 0);
    assert_shown(
        &bob,
        &alice.seal(&mut held, b"the last fresh state"),
        b"the last fresh state",
    );
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(LOWERED));

    let repeated = alice.seal(&mut held, b"again on the held state");
    assert!(Inbox::starts_session(&repeated).unwrap());
    assert_shown(&bob, &repeated, b"again on the held state");

    let carol = sender("carol");
    assert_shown(&bob, &fresh(&bob, &carol, b"hello bob"), b"hello bob");
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(LOWERED));
    assert_eq!(listed(&bob.profile, &carol.account_id()), Some(1));
}

/// `from` forgets its session with the device of `to`, the way a reinstall loses it: its next
/// send starts a fresh state from a bundle.
fn forget(from: &Party, to: &Party) {
    let address = SessionRecordAddress::of(&to.remote()).unwrap();
    from.profile
        .database
        .transaction(|transaction| sessions::delete_in(transaction, &address))
        .unwrap();
}

#[tokio::test]
async fn at_the_cap_an_established_message_of_an_accepted_contact_opens_and_a_fifth_fresh_state_does_not()
 {
    let _cap = lower_base_key_cap(LOWERED);
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    accept(&bob.profile, &alice.account_id());
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"hello alice");
    let established = send(&alice, &mut bob, b"on the held state").await.unwrap();
    assert!(!starts_session(&established), "an established message");
    for number in 1..LOWERED {
        forget(&alice, &bob);
        let message = send(&alice, &mut bob, format!("fresh {number}").as_bytes())
            .await
            .unwrap();
        assert!(starts_session(&message));
        open(&bob, &message).unwrap();
    }
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(LOWERED));
    forget(&alice, &bob);
    let fifth = send(&alice, &mut bob, b"one too many").await.unwrap();

    let refused = open(&bob, &fifth);
    let shown = open(&bob, &established);

    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(shown.unwrap().as_slice(), b"on the held state");
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(LOWERED));
    assert_eq!(seen_rows(&bob.profile).len(), LOWERED);
}

/// Device 1 and device 2 of the account of `word`, each attaching the one list that names both.
fn two_devices(word: &str) -> (Sender, Sender) {
    let mut one = sender_as_device(word, 1);
    let mut two = sender_as_device(word, 2);
    let identity = one.device.account.identity().unwrap();
    let identity_pq = one.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            one.device.account.device_id(),
            one.key.public_key().unwrap(),
        )
        .unwrap();
    devices
        .add(
            two.device.account.device_id(),
            two.key.public_key().unwrap(),
        )
        .unwrap();
    let list =
        crate::test_support::signing::device_list(&signer, FIRST_VERSION + 1, &devices).unwrap();
    two.device.doc_bytes = one.device.doc_bytes.clone();
    for device in [&mut one.device, &mut two.device] {
        let account = device.account.account_id().unwrap();
        let doc = VerifiedIdentityDoc::verify(&device.doc_bytes, &account, None, None).unwrap();
        device.own_list = VerifiedDeviceList::verify(&list, doc.keys(), None).unwrap();
        device.remote = device
            .own_list
            .active_device(device.account.device_id())
            .unwrap();
        device.list_bytes.clone_from(&list);
    }
    (one, two)
}

#[test]
fn at_three_entries_a_new_device_of_the_contact_opens_its_first_session() {
    let _cap = lower_base_key_cap(LOWERED);
    let bob = receiver(0);
    let (one, two) = two_devices("alice");
    for number in 0..3 {
        assert_shown(
            &bob,
            &fresh(&bob, &one, b"from device one"),
            b"from device one",
        );
        if number == 0 {
            accept(&bob.profile, &one.account_id());
        }
    }
    assert_eq!(listed(&bob.profile, &one.account_id()), Some(3));

    assert_shown(
        &bob,
        &fresh(&bob, &two, b"from device two"),
        b"from device two",
    );

    assert_eq!(listed(&bob.profile, &one.account_id()), Some(LOWERED));
}

#[test]
fn after_the_wipe_of_the_pair_holding_its_entries_a_fresh_state_at_the_cap_opens() {
    let _cap = lower_base_key_cap(LOWERED);
    let (bob, alice, _) = accepted_at(LOWERED);
    assert_eq!(wipe_the_held_pair(&bob), LOWERED);

    assert_shown(
        &bob,
        &fresh(&bob, &alice, b"after the wipe"),
        b"after the wipe",
    );

    assert_eq!(
        listed(&bob.profile, &alice.account_id()),
        Some(1),
        "the entries of the wiped pair left the list"
    );
}

#[test]
fn a_request_with_three_entries_keeps_them_when_accepted_then_one_more_opens_and_the_next_is_refused()
 {
    let _cap = lower_base_key_cap(LOWERED);
    let bob = receiver(0);
    let alice = sender("alice");
    for number in 0..3 {
        let text = format!("request {number}");
        assert_shown(&bob, &fresh(&bob, &alice, text.as_bytes()), text.as_bytes());
    }
    assert!(has_request_head(&bob.profile, &alice.account_id()));
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(3));

    accept(&bob.profile, &alice.account_id());
    assert!(!has_request_head(&bob.profile, &alice.account_id()));
    assert_eq!(
        listed(&bob.profile, &alice.account_id()),
        Some(3),
        "acceptance keeps the list"
    );
    assert_shown(&bob, &fresh(&bob, &alice, b"accepted"), b"accepted");
    let refused = receive(&bob, &fresh(&bob, &alice, b"one too many"));

    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(LOWERED));
}

#[tokio::test]
async fn the_own_accounts_fifth_fresh_state_from_a_sibling_is_refused_for_good_while_a_held_sibling_state_opens()
 {
    let _cap = lower_base_key_cap(LOWERED);
    let mut siblings = siblings().await;
    let own = siblings.one.account_id();
    for _ in 0..LOWERED {
        forget(&siblings.two, &siblings.one);
        let first = first_message_to(&siblings.two, &mut siblings.one).await;
        open(&siblings.one, &first).unwrap();
    }
    assert_eq!(listed(&siblings.one.profile, &own), Some(LOWERED));
    let held = first_message_to(&siblings.two, &mut siblings.one).await;
    assert!(
        starts_session(&held),
        "a repeated first message of the held state"
    );
    open(&siblings.one, &held).unwrap();
    forget(&siblings.two, &siblings.one);
    let fifth = first_message_to(&siblings.two, &mut siblings.one).await;
    let before = every_row(&siblings.one.profile);

    let refused = open(&siblings.one, &fifth);

    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(every_row(&siblings.one.profile), before);
    assert_eq!(listed(&siblings.one.profile, &own), Some(LOWERED));
}

#[test]
fn a_user_deleted_accepted_contact_at_the_cap_leaves_no_list_and_every_row_and_comes_back_as_a_request_of_one_entry()
 {
    let _cap = lower_base_key_cap(LOWERED);
    let (bob, alice, sent) = accepted_at(LOWERED);
    let rows = seen_rows(&bob.profile);
    assert_eq!(rows.len(), LOWERED);

    bob.profile.delete_contact(&alice.account_id()).unwrap();

    assert_eq!(listed(&bob.profile, &alice.account_id()), None);
    assert_eq!(
        seen_rows(&bob.profile),
        rows,
        "every row stays until the wipe"
    );
    let replayed = receive(&bob, &sent[0]);
    assert!(is_refused_as_a_replay(&replayed), "{replayed:?}");
    assert_shown(&bob, &fresh(&bob, &alice, b"hello again"), b"hello again");
    assert!(has_request_head(&bob.profile, &alice.account_id()));
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(1));
}

#[test]
fn two_handles_at_three_entries_leave_exactly_four_and_the_other_message_is_refused_for_good() {
    let _cap = lower_base_key_cap(LOWERED);
    let (bob, alice, _) = accepted_at(LOWERED - 1);
    let first = fresh(&bob, &alice, b"through this handle");
    let other_message = fresh(&bob, &alice, b"through the other handle");
    let other = bob.restarted();
    let seed = bob.seed.clone();
    // Once: the other handle's commit moves the session row, so this handle's commit is
    // contended and its retry reaches the hook again.
    let mut pending = Some(other_message);
    let _hook = set_before_commit(move |_| {
        let Some(message) = pending.take() else {
            return;
        };
        let account = other.account(&seed).unwrap();
        let opened = other.inbox(clock()).open(&account, &message);
        assert_eq!(opened.unwrap().as_slice(), b"through the other handle");
    });

    let refused = receive(&bob, &first);

    assert!(
        matches!(refused, Err(ReceiveError::BaseKeysFull)),
        "{refused:?}"
    );
    assert_eq!(listed(&bob.profile, &alice.account_id()), Some(LOWERED));
    assert_eq!(seen_rows(&bob.profile).len(), LOWERED);
}
