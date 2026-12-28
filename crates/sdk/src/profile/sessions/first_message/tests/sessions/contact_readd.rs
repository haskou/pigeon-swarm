// SPDX-License-Identifier: AGPL-3.0-only
//! A first message of an account the user deleted (ADR 0011 section 2.6.7, "The re-add of a
//! deleted account"): it is handled like one of a stranger and checked against the tombstone in
//! the transaction that stores its contact. A list below the floor, or one that lists a key the
//! tombstone holds as revoked, is refused with nothing written and the prekey unspent; a message
//! that goes forward is stored as a new contact that brings none of the state the delete
//! removed; a message on a session the delete removed cannot be opened. Real profiles, real
//! sessions, real signed lists.

use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey, identity_records::device_list::VerifiedDeviceList,
};
use pigeon_store::{contacts::load_tombstone, error::ContactError};

use super::{
    contact_deletion::{hold_everything_of, rows_of},
    *,
};
use crate::{ContactDeviceChangeKind, error::StoreCause};

/// The account of `alice` as a list of `version` that holds its first device and, per entry of
/// `others`, one more device under the id given, revoked or not.
fn list_of(alice: &Sender, version: u64, others: &[(u8, &DeviceAuthPublicKey, bool)]) -> Vec<u8> {
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    for (id, key, revoked) in others {
        devices.add(DeviceId::new(*id).unwrap(), **key).unwrap();
        if *revoked {
            devices.revoke(key).unwrap();
        }
    }
    crate::test_support::signing::device_list(&signer, version, &devices).unwrap()
}

/// `alice` as a sender that attaches `list` to its messages instead of its first list.
fn attaching(mut alice: Sender, list: Vec<u8>) -> Sender {
    let doc = VerifiedIdentityDoc::verify(&alice.device.doc_bytes, &alice.account_id(), None, None)
        .unwrap();
    alice.device.own_list = VerifiedDeviceList::verify(&list, doc.keys(), None).unwrap();
    alice.device.list_bytes = list;
    alice
}

fn session_rows(receiver: &Receiver) -> usize {
    receiver
        .profile
        .database
        .names_with_prefix("session.v1.")
        .unwrap()
        .len()
}

fn tombstone_bytes(receiver: &Receiver, alice: &Sender) -> Option<Vec<u8>> {
    let name = format!(
        "contact.tombstone.v1.{}",
        pigeon_crypto::hex::encode(alice.account_id().as_bytes())
    );
    receiver
        .profile
        .database
        .get(&name)
        .unwrap()
        .map(|value| value.to_vec())
}

/// Bob holds the contact `alice` at its list version 2, which adds a second device, and deletes
/// it: the tombstone holds the floor 2. Returns the account's list version 2.
fn bob_deleted_alice_at_list_two(bob: &Receiver, alice: &Sender) -> Vec<u8> {
    let second = pigeon_crypto::mothers::device_auth_public_key();
    let version_two = list_of(alice, FIRST_VERSION + 1, &[(2, &second, false)]);
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &version_two)
        .unwrap();
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    assert!(bob.contact_of(alice).is_none());
    version_two
}

#[test]
fn a_first_message_whose_list_is_below_the_floor_of_the_tombstone_is_refused_and_nothing_is_written()
 {
    let bob = receiver(3);
    let alice = sender("alice");
    bob_deleted_alice_at_list_two(&bob, &alice);
    let (published, tombstone) = (bob.published_ids(), tombstone_bytes(&bob, &alice));
    // Alice attaches the list version 1 of her first device: below the floor 2.
    let first = bob.first_message_from(&alice, 0, b"I am back");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(
        matches!(&refused, Err(ReceiveError::Records(SdkError::Store(StoreCause(error))))
            if *error == StoreError::Contact(ContactError::ContactNotNewer)),
        "{refused:?}"
    );
    assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
    assert!(bob.contact_of(&alice).is_none());
    assert_eq!(session_rows(&bob), 0);
    assert_eq!(tombstone_bytes(&bob, &alice), tombstone);
}

#[test]
fn a_first_message_at_the_floor_of_the_tombstone_is_stored_as_a_new_contact_and_removes_it() {
    let bob = receiver(3);
    let alice = sender("alice");
    let version_two = bob_deleted_alice_at_list_two(&bob, &alice);
    let published = bob.published_ids();
    let alice = attaching(alice, version_two);
    let first = bob.first_message_from(&alice, 0, b"I am back");

    let opened = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    assert_eq!(opened.as_slice(), b"I am back");
    let contact = bob.contact_of(&alice).expect("stored with the message");
    assert_eq!(contact.device_list_crypto().version(), FIRST_VERSION + 1);
    assert_eq!(tombstone_bytes(&bob, &alice), None);
    assert_eq!(
        bob.held_ids().len(),
        published.len() - 1,
        "one prekey spent"
    );
}

/// The lines about the devices of `alice` that `bob` lists: each kind with its count.
fn device_changes(bob: &Receiver, alice: &Sender) -> Vec<(ContactDeviceChangeKind, u32)> {
    let account = crate::identifiers::AccountId::from_crypto(alice.account_id());
    bob.profile
        .contact_device_changes(account)
        .unwrap()
        .iter()
        .map(|change| (change.kind(), change.count()))
        .collect()
}

#[test]
fn a_request_that_returns_brings_its_devices_as_the_baseline_and_a_held_one_counts_them() {
    let bob = receiver(3);
    let alice = sender("alice");
    let first = bob.first_message_from(&alice, 0, b"may I write to you?");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();
    let [second, third] = [(); 2].map(|()| pigeon_crypto::mothers::device_auth_public_key());

    // Control: the request is held, so the device that its next first message lists is counted
    // when the message is handed out.
    let list = list_of(&alice, FIRST_VERSION + 1, &[(2, &second, false)]);
    let alice = attaching(alice, list);
    let next = bob.first_message_from(&alice, 1, b"from two devices");
    let opened = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &next)
        .unwrap();
    assert_eq!(opened.as_slice(), b"from two devices");
    assert_eq!(
        device_changes(&bob, &alice),
        [(ContactDeviceChangeKind::Added, 1)]
    );

    bob.profile
        .delete_message_request(&alice.account_id())
        .unwrap();
    assert_eq!(device_changes(&bob, &alice), []);
    let others = [(2, &second, false), (3, &third, false)];
    let list = list_of(&alice, FIRST_VERSION + 2, &others);
    let alice = attaching(alice, list);
    let returned = bob.first_message_from(&alice, 2, b"it is me again");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &returned)
        .unwrap();

    let contact = bob.contact_of(&alice).expect("a new request");
    assert_eq!(contact.device_list_crypto().version(), FIRST_VERSION + 2);
    assert_eq!(device_changes(&bob, &alice), [], "nothing to compare with");
}

#[test]
fn a_first_message_bound_to_a_key_the_tombstone_holds_as_revoked_is_refused_and_nothing_is_written()
{
    let bob = receiver(3);
    let alice = sender("alice");
    // Bob held the list version 2, which revokes the key of alice, and deleted her.
    let new_key = DeviceAuthKey::generate_for_tests().unwrap();
    bob.profile
        .accept_contact_crypto(
            &alice.account_id(),
            &alice.device.doc_bytes,
            &list_after_the_id_was_reused(&alice, &new_key),
        )
        .unwrap();
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    let revoked = load_tombstone(&bob.profile.database, &alice.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(revoked.revoked_keys().len(), 1);
    // A list of the account that lists the revoked key as active again, above the floor.
    let attached = list_of(&alice, FIRST_VERSION + 2, &[]);
    let alice = attaching(alice, attached);
    let (published, tombstone) = (bob.published_ids(), tombstone_bytes(&bob, &alice));
    let first = bob.first_message_from(&alice, 0, b"from the revoked key");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
    assert!(bob.contact_of(&alice).is_none());
    assert_eq!(session_rows(&bob), 0);
    assert_eq!(tombstone_bytes(&bob, &alice), tombstone);
}

#[tokio::test]
async fn an_account_that_returns_brings_none_of_the_state_the_delete_removed() {
    let mut alice = party("alice", 3).await;
    let mut bob = party("bob", 3).await;
    hold_everything_of(&alice, &mut bob).await;
    alice.profile.delete_contact(&bob.account_id()).unwrap();
    // The same account on a fresh install: another device key, a fresh list at version 1.
    let returned = party("bob", 3).await;
    let first = send(&returned, &mut alice, b"back again").await.unwrap();

    let opened = open(&alice, &first).unwrap();

    assert_eq!(opened.as_slice(), b"back again");
    assert!(
        alice
            .profile
            .contact_crypto(&bob.account_id())
            .unwrap()
            .is_some()
    );
    let names: Vec<String> = rows_of(&alice, &bob.account_id())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let families: Vec<&str> = [
        "contact.tombstone.v1.",
        "contact.profile.v1.",
        "contact.device_notices.v1.",
        "correspondent.v1.",
        "heard-from.v1.",
        "trust.v1.",
        "local-name.v1.",
        "kept-nodes.v1.",
        "grant.v1.",
        "linking.fanout.v1.",
        "history.v1.",
        "outbox.q.v1.",
        "outbox.s.v1.",
    ]
    .into_iter()
    .filter(|family| names.iter().any(|name| name.starts_with(family)))
    .collect();
    assert_eq!(families, Vec::<&str>::new(), "{names:?}");
}

#[tokio::test]
async fn a_message_on_a_session_the_delete_removed_cannot_be_opened_and_leaves_no_trace() {
    let (mut alice, mut bob) = bob_bound_alices_first_message().await;
    let reply = send(&bob, &mut alice, b"hello alice").await.unwrap();
    assert_eq!(open(&alice, &reply).unwrap().as_slice(), b"hello alice");
    let established = send(&alice, &mut bob, b"second").await.unwrap();
    assert!(!starts_session(&established), "a ratchet message");
    bob.profile.delete_contact(&alice.account_id()).unwrap();
    let before = rows_of(&bob, &alice.account_id());

    let refused = open(&bob, &established);

    assert!(
        matches!(refused, Err(ReceiveError::NoActiveHolder)),
        "{refused:?}"
    );
    assert_eq!(rows_of(&bob, &alice.account_id()), before);
    assert!(
        bob.profile
            .contact_crypto(&alice.account_id())
            .unwrap()
            .is_none()
    );
}
