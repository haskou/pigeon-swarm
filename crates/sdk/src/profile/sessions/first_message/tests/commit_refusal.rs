// SPDX-License-Identifier: AGPL-3.0-only
//! A bound first message whose commit is refused (ADR 0011 section 2.6, step
//! 6; merge list, point 6.8): the revocation its attached list taught is
//! stored although the plaintext is not handed out, and a refusal that taught
//! nothing stores nothing.
//!
//! The refusal is reached through a race inside the open: the inbox is built
//! while a one-time prekey is held, and another handle spends that prekey in the
//! gap before the commit (the `before_commit` hook). A prekey that was already
//! spent when the inbox was built fails earlier, in libsignal, before any record
//! is read.

use pigeon_crypto::session::record::SessionRecordAddress;
use pigeon_store::sessions::row_name;

use super::{attached_records::signed_by, *};
use pigeon_store::error::ContactError;

use crate::error::{CoreCause, StoreCause};

/// The device list of `first` and `second` at `version`, the second device
/// revoked when `second_revoked`.
fn pair_list(first: &Sender, second: &Sender, version: u64, second_revoked: bool) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices
        .add(
            first.device.account.device_id(),
            first.key.public_key().unwrap(),
        )
        .unwrap();
    devices
        .add(
            second.device.account.device_id(),
            second.key.public_key().unwrap(),
        )
        .unwrap();
    if second_revoked {
        devices.revoke(&second.key.public_key().unwrap()).unwrap();
    }
    signed_by(first, |signer| {
        crate::test_support::signing::device_list(signer, version, &devices).unwrap()
    })
}

/// Whether the contact holds the key of `device` as revoked.
fn is_revoked_in(contact: &StoredContact, device: &Sender) -> bool {
    contact
        .device_list_crypto()
        .active_device(device.device.account.device_id())
        .is_none()
        && contact
            .device_list_crypto()
            .devices()
            .status(&device.key.public_key().unwrap())
            .is_some()
}

/// Whether the profile of `bob` holds a session row for `device` as the
/// contact lists it.
fn holds_a_session_row_for(bob: &Receiver, contact: &StoredContact, device: &Sender) -> bool {
    let remote = contact
        .device_list_crypto()
        .active_device(device.device.account.device_id())
        .unwrap();
    let name = row_name(&SessionRecordAddress::of(&remote).unwrap());
    bob.profile
        .database
        .names_with_prefix("session.v1.")
        .unwrap()
        .contains(&name)
}

/// A hook that makes another handle of the profile of `bob` open a first message
/// of `spender` at index 0 in the gap before the commit of the open that is
/// running, once: that handle spends the prekey this open is about to spend.
fn another_handle_spends_before_the_commit(bob: &Receiver, spender: &Sender) -> Armed<CommitHook> {
    let from_spender = bob.first_message_from(spender, 0, b"spends the prekey");
    let other = bob.restarted();
    let other_account = other.account(&bob.seed).unwrap();
    let mut fired = false;
    set_before_commit(move |_| {
        if !std::mem::replace(&mut fired, true) {
            other
                .inbox(clock())
                .read(&other_account, &from_spender)
                .unwrap();
        }
    })
}

/// The prekeys at the `spent` indexes of the published batch are gone, the others
/// are held.
fn assert_prekeys_spent(bob: &Receiver, spent: &[usize]) {
    let published = bob.published_ids();
    let expected: Vec<u32> = published
        .iter()
        .enumerate()
        .filter(|(index, _)| !spent.contains(index))
        .map(|(_, id)| *id)
        .collect();
    assert_eq!(sorted(bob.held_ids()), sorted(expected));
}

/// Alice with a second device, bob holding their list at version 2, and the
/// blob that is refused: dev one's message at index 0 attaching version 1 of
/// the list, which revokes the second device and so teaches it.
struct Teaching {
    bob: Receiver,
    alice: Sender,
    second: Sender,
    refused_blob: Vec<u8>,
}

fn teaching() -> Teaching {
    let mut alice = sender("alice");
    let mut second = sender_as_device("alice", 2);
    second.device.doc_bytes.clone_from(&alice.device.doc_bytes);
    let version_two = pair_list(&alice, &second, FIRST_VERSION + 1, false);
    second.device.list_bytes.clone_from(&version_two);
    let bob = receiver(3);
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &version_two)
        .unwrap();
    alice.device.list_bytes = pair_list(&alice, &second, FIRST_VERSION, true);
    let refused_blob = bob.first_message_from(&alice, 0, b"from the first device");
    Teaching {
        bob,
        alice,
        second,
        refused_blob,
    }
}

#[test]
fn a_revocation_learned_by_a_message_whose_commit_is_refused_is_stored() {
    let Teaching {
        bob,
        alice,
        second,
        refused_blob,
    } = teaching();
    // The second device starts a session with the prekey at index 1.
    let from_second = bob.first_message_from(&second, 1, b"starts a session");
    bob.profile
        .inbox(clock())
        .read(&bob.device.account, &from_second)
        .unwrap();
    let _spend = another_handle_spends_before_the_commit(&bob, &second);
    let mut inbox = bob.profile.inbox(clock());
    let held = bob.contact_of(&alice).unwrap();
    assert!(
        holds_a_session_row_for(&bob, &held, &second),
        "the second device has a session row before its key is revoked"
    );

    let refused = inbox.read(&bob.device.account, &refused_blob);

    assert!(
        matches!(refused, Err(ReceiveError::PrekeyAlreadySpent)),
        "{:?}",
        refused.map(|_| ())
    );
    let contact = bob.contact_of(&alice).unwrap();
    assert!(
        is_revoked_in(&contact, &second),
        "the revocation the refused message carried is stored"
    );
    assert_eq!(
        contact.device_list_bytes(),
        held.device_list_bytes(),
        "the list itself is the held one: the older list is not kept"
    );
    assert!(
        !holds_a_session_row_for(&bob, &held, &second),
        "the session rows of the revoked key are deleted"
    );
    assert_prekeys_spent(&bob, &[0, 1]);
}

#[test]
fn the_inbox_is_rebuilt_after_a_refused_commit_that_learned_a_revocation() {
    let Teaching {
        bob,
        second,
        refused_blob,
        ..
    } = teaching();
    let _spend = another_handle_spends_before_the_commit(&bob, &second);
    let mut inbox = bob.profile.inbox(clock());
    assert!(matches!(
        inbox.read(&bob.device.account, &refused_blob),
        Err(ReceiveError::PrekeyAlreadySpent)
    ));
    let carol = sender("carol");
    let from_carol = bob.first_message_from(&carol, 0, b"names the spent prekey");

    let result = inbox.read(&bob.device.account, &from_carol);

    // The rebuilt inbox does not hold the prekey, so libsignal refuses before
    // any record is read; a kept stale inbox would reach the commit again.
    assert!(
        matches!(
            result,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(_))))
        ),
        "{:?}",
        result.map(|_| ())
    );
}

#[test]
fn a_first_sight_whose_commit_is_refused_stores_no_contact() {
    let bob = receiver(3);
    let alice = sender("alice");
    let _spend = another_handle_spends_before_the_commit(&bob, &sender("carol"));
    let mut inbox = bob.profile.inbox(clock());
    let from_alice = bob.first_message_from(&alice, 0, b"names the spent prekey");

    let refused = inbox.read(&bob.device.account, &from_alice);

    assert!(matches!(refused, Err(ReceiveError::PrekeyAlreadySpent)));
    assert!(bob.contact_of(&alice).is_none(), "nothing was learned");
    assert_prekeys_spent(&bob, &[0]);
}

#[test]
fn a_newer_list_that_the_refused_message_would_have_joined_is_not_kept() {
    let mut alice = sender("alice");
    let second = sender_as_device("alice", 2);
    let bob = receiver(3);
    bob.profile
        .accept_contact_crypto(
            &alice.account_id(),
            &alice.device.doc_bytes,
            &alice.device.list_bytes,
        )
        .unwrap();
    let held = bob.contact_of(&alice).unwrap();
    alice.device.list_bytes = pair_list(&alice, &second, FIRST_VERSION + 1, false);
    let _spend = another_handle_spends_before_the_commit(&bob, &sender("carol"));
    let mut inbox = bob.profile.inbox(clock());
    let from_alice = bob.first_message_from(&alice, 0, b"attaches a newer list");

    let refused = inbox.read(&bob.device.account, &from_alice);

    assert!(matches!(refused, Err(ReceiveError::PrekeyAlreadySpent)));
    assert_eq!(
        bob.contact_of(&alice).unwrap().device_list_bytes(),
        held.device_list_bytes(),
        "a newer list joined by a refused message teaches nothing and is not stored"
    );
}

/// The swap of a bound message that learned a revocation is lost because
/// another blob spent the same one-time prekey in the gap: the round is
/// retried and fails in libsignal, so the revocation must be kept before that.
#[test]
fn a_revocation_learned_before_a_swap_lost_to_the_same_prekey_is_stored() {
    let Teaching {
        bob,
        alice,
        second,
        refused_blob,
    } = teaching();
    let carol = sender("carol");
    let from_carol = bob.first_message_from(&carol, 0, b"spends the prekey in the gap");
    let other = bob.restarted();
    let other_account = other.account(&bob.seed).unwrap();
    let mut fired = false;
    let mut inbox = bob.profile.inbox(clock());
    let _hook = set_before_swap(move || {
        if !fired {
            fired = true;
            other
                .inbox(clock())
                .read(&other_account, &from_carol)
                .unwrap();
        }
    });

    let refused = inbox.read(&bob.device.account, &refused_blob);

    assert!(
        matches!(refused, Err(ReceiveError::Core(_))),
        "{:?}",
        refused.map(|_| ())
    );
    let contact = bob.contact_of(&alice).unwrap();
    assert!(
        is_revoked_in(&contact, &second),
        "the revocation learned before the lost swap is stored"
    );
}

/// `count` newer `IdentityDoc`s of `alice`, versions one above the first on.
fn newer_identity_docs(alice: &Sender, count: u64) -> Vec<Vec<u8>> {
    (1..=count)
        .map(|step| {
            signed_by(alice, |signer| {
                signer
                    .identity_doc(
                        FIRST_VERSION + step,
                        network_ids(&[b"public".to_vec()]).unwrap(),
                        None,
                    )
                    .unwrap()
            })
        })
        .collect()
}

/// A hook that makes another handle of the profile of `bob` store the next of
/// `docs` for `alice` each time a keep is about to store the contact, so the
/// contact record changes under every keep. Returns the guard and the number
/// of keeps that reached the hook.
fn another_handle_writes_before_each_keep(
    bob: &Receiver,
    alice: &Sender,
    docs: Vec<Vec<u8>>,
) -> (Armed<Hook>, std::rc::Rc<std::cell::Cell<usize>>) {
    let other = bob.restarted();
    let account_id = alice.account_id();
    let list = bob.contact_of(alice).unwrap().device_list_bytes().to_vec();
    let keeps = std::rc::Rc::new(std::cell::Cell::new(0));
    let counted = std::rc::Rc::clone(&keeps);
    let mut docs = docs.into_iter();
    let hook = set_before_keep(move || {
        counted.set(counted.get() + 1);
        if let Some(doc) = docs.next() {
            other
                .accept_contact_crypto(&account_id, &doc, &list)
                .unwrap();
        }
    });
    (hook, keeps)
}

#[test]
fn a_keep_that_loses_its_swap_accepts_the_attached_records_again_and_stores_the_revocation() {
    let Teaching {
        bob,
        alice,
        second,
        refused_blob,
    } = teaching();
    let _spend = another_handle_spends_before_the_commit(&bob, &second);
    let mut inbox = bob.profile.inbox(clock());
    let (_hook, keeps) =
        another_handle_writes_before_each_keep(&bob, &alice, newer_identity_docs(&alice, 1));

    let refused = inbox.read(&bob.device.account, &refused_blob);

    assert!(
        matches!(refused, Err(ReceiveError::PrekeyAlreadySpent)),
        "{:?}",
        refused.map(|_| ())
    );
    assert_eq!(keeps.get(), 2, "the lost keep is followed by one more");
    let contact = bob.contact_of(&alice).unwrap();
    assert!(
        is_revoked_in(&contact, &second),
        "the revocation is stored on top of what the other handle wrote"
    );
    assert_eq!(
        contact.identity_doc_crypto().version(),
        FIRST_VERSION + 1,
        "the document the other handle stored is kept"
    );
}

#[test]
fn a_keep_whose_swap_is_lost_on_every_attempt_is_bounded_and_returns_the_commit_error() {
    let Teaching {
        bob,
        alice,
        second,
        refused_blob,
    } = teaching();
    let _spend = another_handle_spends_before_the_commit(&bob, &second);
    let mut inbox = bob.profile.inbox(clock());
    let attempts = u64::try_from(SWAP_ROUNDS).unwrap();
    let (_hook, keeps) =
        another_handle_writes_before_each_keep(&bob, &alice, newer_identity_docs(&alice, attempts));

    let refused = inbox.read(&bob.device.account, &refused_blob);

    assert!(
        matches!(refused, Err(ReceiveError::PrekeyAlreadySpent)),
        "{:?}",
        refused.map(|_| ())
    );
    assert_eq!(keeps.get(), SWAP_ROUNDS, "no more keeps than the bound");
    assert!(
        !is_revoked_in(&bob.contact_of(&alice).unwrap(), &second),
        "a revocation whose every swap was lost is not stored"
    );
    assert_prekeys_spent(&bob, &[0]);
}

/// The commit swap is lost to the same prekey (the round would fail in
/// libsignal when retried) and then the keep swap is lost to a contact write:
/// the re-read and re-acceptance still store the revocation, so they do not
/// depend on the commit error being something other than contention.
#[test]
fn a_keep_that_loses_its_swap_after_a_contended_commit_accepts_the_attached_records_again() {
    let Teaching {
        bob,
        alice,
        second,
        refused_blob,
    } = teaching();
    let carol = sender("carol");
    let from_carol = bob.first_message_from(&carol, 0, b"spends the prekey in the gap");
    let other = bob.restarted();
    let other_account = other.account(&bob.seed).unwrap();
    let mut fired = false;
    let mut inbox = bob.profile.inbox(clock());
    let _swap_hook = set_before_swap(move || {
        if !fired {
            fired = true;
            other
                .inbox(clock())
                .read(&other_account, &from_carol)
                .unwrap();
        }
    });
    let (_keep_hook, keeps) =
        another_handle_writes_before_each_keep(&bob, &alice, newer_identity_docs(&alice, 1));

    let refused = inbox.read(&bob.device.account, &refused_blob);

    assert!(
        matches!(refused, Err(ReceiveError::Core(_))),
        "{:?}",
        refused.map(|_| ())
    );
    let contact = bob.contact_of(&alice).unwrap();
    assert!(
        is_revoked_in(&contact, &second),
        "the revocation is stored on top of what the other handle wrote"
    );
    assert_eq!(keeps.get(), 2, "the lost keep is followed by one more");
    assert_eq!(
        contact.identity_doc_crypto().version(),
        FIRST_VERSION + 1,
        "the document the other handle stored is kept"
    );
}

/// A hook for the gap before a store of the contact that makes another handle
/// of the profile of `bob` replace every stored contact by bytes that are no
/// contact, once: the compare-and-swap of that store is lost, and reading the
/// contact again fails with something other than contention.
fn another_handle_damages_the_contact_once(bob: &Receiver) -> impl FnMut() + 'static {
    let other = bob.restarted();
    let mut damaged = false;
    move || {
        if !std::mem::replace(&mut damaged, true) {
            for name in other.database.names_with_prefix("contact.v1.").unwrap() {
                pigeon_store::contacts::plant_bytes_for_a_test(
                    &other.database,
                    &name,
                    b"not a contact",
                )
                .unwrap();
            }
        }
    }
}

/// Whether `refused` is the error of the keep that read the damaged contact
/// again, and not the error of the commit or a contention.
fn is_the_error_of_the_keep<T>(refused: &Result<T, ReceiveError>) -> bool {
    matches!(
        refused,
        Err(ReceiveError::Records(SdkError::Store(StoreCause(
            StoreError::Contact(ContactError::ContactMalformed)
        ))))
    )
}

#[test]
fn a_keep_that_fails_for_another_reason_than_a_lost_swap_replaces_the_error_of_a_stale_commit() {
    let Teaching {
        bob,
        second,
        refused_blob,
        ..
    } = teaching();
    let _spend = another_handle_spends_before_the_commit(&bob, &second);
    let mut inbox = bob.profile.inbox(clock());
    let _hook = set_before_keep(another_handle_damages_the_contact_once(&bob));

    let refused = inbox.read(&bob.device.account, &refused_blob);

    assert!(
        is_the_error_of_the_keep(&refused),
        "{:?}",
        refused.map(|_| ())
    );
    // The commit failure left the held set stale: the inbox is rebuilt whatever
    // the keep returned.
    let carol = sender("carol");
    let from_carol = bob.first_message_from(&carol, 0, b"names the spent prekey");
    let next = inbox.read(&bob.device.account, &from_carol);
    assert!(
        matches!(
            next,
            Err(ReceiveError::Core(CoreCause(CoreError::Crypto(_))))
        ),
        "{next:?}"
    );
}

#[test]
fn a_keep_that_fails_for_another_reason_than_a_lost_swap_replaces_the_error_of_an_intact_commit() {
    let Teaching {
        bob,
        refused_blob: _,
        alice,
        ..
    } = teaching();
    // No one-time prekey is named, so the commit of the message is the one that
    // spends none and its refusal leaves the inbox intact.
    let without_prekey = bob.first_message_from(&alice, usize::MAX, b"names no prekey");
    let mut inbox = bob.profile.inbox(clock());
    let _hook = set_before_contact_store(another_handle_damages_the_contact_once(&bob));

    // One round, not `open`: a commit refused as contention is retried by
    // `open`, and the retry would meet the damaged contact on its own.
    let refused = inbox.open_once(&bob.device.account, &without_prekey, BlobSource::Mailbox);

    assert!(
        is_the_error_of_the_keep(&refused),
        "{:?}",
        refused.map(|_| ())
    );
    let carol = sender("carol");
    let from_carol = bob.first_message_from(&carol, 0, b"opens on the same inbox");
    let next = inbox.read(&bob.device.account, &from_carol);
    assert_eq!(next.unwrap().as_slice(), b"opens on the same inbox");
}
