// SPDX-License-Identifier: AGPL-3.0-only
//! Records the sender attaches that are older than the held ones: they are not
//! a refusal, but they are still verified before the held record stands in for
//! them (ADR 0011 section 2.6: every record of the frame runs the full order,
//! both signatures).

use pigeon_crypto::error::RecordError;

use super::*;
use crate::error::{CoreCause, RecordCause};
use crate::test_broken_records::{BOTH_PARTS, device_list_with_broken, identity_doc_with_broken};

/// Signs with the account keys of `alice`.
pub(super) fn signed_by<T>(alice: &Sender, sign: impl FnOnce(&RecordSigner<'_>) -> T) -> T {
    let identity = alice.device.account.identity().unwrap();
    let identity_pq = alice.device.account.identity_pq().unwrap();
    sign(&RecordSigner::new(&identity, &identity_pq).unwrap())
}

/// Bob holds version 2 of the `IdentityDoc` of `alice` (and her version 1 list).
fn bob_holding_a_newer_identity_doc(alice: &Sender) -> Receiver {
    let bob = receiver(3);
    let doc_two = signed_by(alice, |signer| {
        signer
            .identity_doc(
                FIRST_VERSION + 1,
                network_ids(&[b"public".to_vec()]).unwrap(),
                None,
            )
            .unwrap()
    });
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &doc_two, &alice.device.list_bytes)
        .unwrap();
    bob
}

/// Bob holds version 2 of the `DeviceList` of `alice`, which adds a second
/// device and keeps hers.
fn bob_holding_a_newer_device_list(alice: &Sender) -> Receiver {
    let bob = receiver(3);
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    devices
        .add(
            pigeon_crypto::device::DeviceId::new(2).unwrap(),
            pigeon_crypto::mothers::device_auth_public_key(),
        )
        .unwrap();
    let list_two = signed_by(alice, |signer| {
        crate::test_support::signing::device_list(signer, FIRST_VERSION + 1, &devices).unwrap()
    });
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &list_two)
        .unwrap();
    bob
}

fn assert_refused_as_a_bad_signature(result: Result<Read, ReceiveError>) {
    assert!(
        matches!(
            result,
            Err(ReceiveError::Records(SdkError::PeerRecord(RecordCause(
                RecordError::InvalidSignature
            ))))
        ),
        "{:?}",
        result.map(|_| ())
    );
}

#[test]
fn an_older_attached_identity_doc_with_valid_signatures_binds_to_the_held_holder() {
    let alice = sender("alice");
    let bob = bob_holding_a_newer_identity_doc(&alice);
    let first = bob.first_message_from(&alice, 0, b"from a stale doc");

    let plaintext = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &first)
        .unwrap();

    assert_eq!(plaintext.as_slice(), b"from a stale doc");
}

#[test]
fn an_older_attached_identity_doc_with_a_flipped_signature_is_refused_and_stores_nothing() {
    for part in BOTH_PARTS {
        let mut alice = sender("alice");
        let bob = bob_holding_a_newer_identity_doc(&alice);
        let held_before = bob.contact_of(&alice).unwrap();
        alice.device.doc_bytes = identity_doc_with_broken(&alice.device.doc_bytes, part);
        let published = bob.published_ids();
        let first = bob.first_message_from(&alice, 0, b"from a forged doc");

        let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

        assert_refused_as_a_bad_signature(refused);
        assert_eq!(sorted(bob.held_ids()), sorted(published));
        assert_eq!(
            bob.contact_of(&alice)
                .unwrap()
                .identity_doc_crypto()
                .version(),
            held_before.identity_doc_crypto().version()
        );
    }
}

#[test]
fn an_older_attached_device_list_that_teaches_nothing_is_not_verified_and_the_held_list_stands_in()
{
    for part in BOTH_PARTS {
        let mut alice = sender("alice");
        let bob = bob_holding_a_newer_device_list(&alice);
        let held_before = bob.contact_of(&alice).unwrap();
        alice.device.list_bytes = device_list_with_broken(&alice.device.list_bytes, part);
        let first = bob.first_message_from(&alice, 0, b"from a junk older list");

        let plaintext = bob
            .profile
            .inbox(clock())
            .read(&bob.device.account, &first)
            .unwrap();

        // The older list lists nothing the contact has not seen revoked: the
        // stale step reads it without a signature check and the held list
        // stands in (ADR 0011 section 2.6, merge list, point 6.2).
        assert_eq!(plaintext.as_slice(), b"from a junk older list");
        assert_eq!(
            bob.contact_of(&alice).unwrap().device_list_bytes(),
            held_before.device_list_bytes()
        );
    }
}

/// The key and id of a second device of `alice`.
fn second_device() -> (DeviceAuthKey, pigeon_crypto::device::DeviceId) {
    (
        DeviceAuthKey::generate_for_tests().unwrap(),
        pigeon_crypto::device::DeviceId::new(2).unwrap(),
    )
}

/// A list of `alice` at `version` with her device and the second device, the
/// second one revoked when `second_revoked`.
fn alices_pair_list(
    alice: &Sender,
    version: u64,
    second: &(DeviceAuthKey, pigeon_crypto::device::DeviceId),
    second_revoked: bool,
) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    devices
        .add(second.1, second.0.public_key().unwrap())
        .unwrap();
    if second_revoked {
        devices.revoke(&second.0.public_key().unwrap()).unwrap();
    }
    signed_by(alice, |signer| {
        crate::test_support::signing::device_list(signer, version, &devices).unwrap()
    })
}

fn second_is_revoked_in(
    contact: &StoredContact,
    second: &(DeviceAuthKey, pigeon_crypto::device::DeviceId),
) -> bool {
    contact
        .device_list_crypto()
        .active_device(second.1)
        .is_none()
        && contact
            .device_list_crypto()
            .devices()
            .status(&second.0.public_key().unwrap())
            .is_some()
}

#[test]
fn an_older_attached_device_list_that_teaches_with_a_flipped_signature_is_refused_and_stores_nothing()
 {
    for part in BOTH_PARTS {
        let mut alice = sender("alice");
        let second = second_device();
        let bob = receiver(3);
        bob.profile
            .accept_contact_crypto(
                &alice.account_id(),
                &alice.device.doc_bytes,
                &alices_pair_list(&alice, FIRST_VERSION + 1, &second, false),
            )
            .unwrap();
        let held_before = bob.contact_of(&alice).unwrap();
        // Version 1 revokes the second device: it teaches, so it is verified.
        alice.device.list_bytes = device_list_with_broken(
            &alices_pair_list(&alice, FIRST_VERSION, &second, true),
            part,
        );
        let published = bob.published_ids();
        let first = bob.first_message_from(&alice, 0, b"from a forged list");

        let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

        assert_refused_as_a_bad_signature(refused);
        assert_eq!(sorted(bob.held_ids()), sorted(published));
        assert_eq!(
            bob.contact_of(&alice).unwrap().device_list_bytes(),
            held_before.device_list_bytes()
        );
        assert!(!second_is_revoked_in(
            &bob.contact_of(&alice).unwrap(),
            &second
        ));
    }
}

#[test]
fn an_attached_fork_that_teaches_is_stored_then_refused_and_spends_no_prekey() {
    let mut alice = sender("alice");
    let second = second_device();
    let bob = receiver(3);
    bob.profile
        .accept_contact_crypto(
            &alice.account_id(),
            &alice.device.doc_bytes,
            &alices_pair_list(&alice, FIRST_VERSION, &second, false),
        )
        .unwrap();
    // The fork of the held version: the second device revoked.
    alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION, &second, true);
    let published = bob.published_ids();
    let mut inbox = bob.profile.inbox(clock());
    let forked = bob.first_message_from(&alice, 0, b"from a fork");

    let refused = inbox.read(&bob.device.account, &forked);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Records(SdkError::PeerEquivocation {
                kind: crate::identifiers::RecordKind::DeviceList
            }))
        ),
        "{:?}",
        refused.map(|_| ())
    );
    assert!(
        second_is_revoked_in(&bob.contact_of(&alice).unwrap(), &second),
        "what the fork taught is stored"
    );
    assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
    // The inbox is intact: a message of another sender still opens on it.
    let carol = sender("carol");
    let fine = bob.first_message_from(&carol, 1, b"from carol");
    assert_eq!(
        inbox.read(&bob.device.account, &fine).unwrap().as_slice(),
        b"from carol"
    );
}

#[test]
fn what_an_attached_older_list_taught_is_stored_when_the_message_finds_no_holder() {
    let mut alice = sender("alice");
    let second = second_device();
    let bob = receiver(3);
    // The contact holds version 2: Alice's device revoked, the second active.
    let mut held_devices = DeviceSet::new();
    held_devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    held_devices
        .revoke(&alice.key.public_key().unwrap())
        .unwrap();
    held_devices
        .add(second.1, second.0.public_key().unwrap())
        .unwrap();
    let held_two = signed_by(&alice, |signer| {
        crate::test_support::signing::device_list(signer, FIRST_VERSION + 1, &held_devices).unwrap()
    });
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &held_two)
        .unwrap();
    // Version 1, attached: Alice's device active, the second revoked. It
    // teaches the revocation of the second device and gives no holder to Alice.
    alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION, &second, true);
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"from a revoked device");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(matches!(refused, Err(ReceiveError::NoActiveHolder)));
    assert!(
        second_is_revoked_in(&bob.contact_of(&alice).unwrap(), &second),
        "the revocation the older list taught is stored although the message is refused"
    );
    assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
}

#[test]
fn what_an_attached_older_list_taught_is_stored_when_the_binding_is_refused() {
    let mut alice = sender("alice");
    let second = second_device();
    let new_holder = DeviceAuthKey::generate_for_tests().unwrap();
    let bob = receiver(3);
    // The contact holds version 2: another key holds the id of Alice's device,
    // and the second device is active.
    let mut held_devices = DeviceSet::new();
    held_devices
        .add(
            alice.device.account.device_id(),
            new_holder.public_key().unwrap(),
        )
        .unwrap();
    held_devices
        .add(second.1, second.0.public_key().unwrap())
        .unwrap();
    let held_two = signed_by(&alice, |signer| {
        crate::test_support::signing::device_list(signer, FIRST_VERSION + 1, &held_devices).unwrap()
    });
    bob.profile
        .accept_contact_crypto(&alice.account_id(), &alice.device.doc_bytes, &held_two)
        .unwrap();
    // Version 1, attached: it revokes the second device and lists Alice's key
    // at her id, but the held list decides who holds the id, so the message
    // does not bind.
    alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION, &second, true);
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"from a key that does not hold the id");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(matches!(
        refused,
        Err(ReceiveError::Core(CoreCause(CoreError::Binding(
            BindingError::Invalid
        ))))
    ));
    assert!(
        second_is_revoked_in(&bob.contact_of(&alice).unwrap(), &second),
        "the revocation the older list taught is stored although the binding is refused"
    );
    assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
}

#[test]
fn an_attached_forged_identity_doc_does_not_stop_its_list_when_the_contact_is_held() {
    for part in BOTH_PARTS {
        let mut alice = sender("alice");
        let second = second_device();
        let bob = receiver(3);
        bob.profile
            .accept_contact_crypto(
                &alice.account_id(),
                &alice.device.doc_bytes,
                &alices_pair_list(&alice, FIRST_VERSION + 1, &second, false),
            )
            .unwrap();
        alice.device.doc_bytes = identity_doc_with_broken(&alice.device.doc_bytes, part);
        alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION, &second, true);
        let published = bob.published_ids();
        let first = bob.first_message_from(&alice, 0, b"from a forged doc");

        let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

        assert_refused_as_a_bad_signature(refused);
        assert!(
            second_is_revoked_in(&bob.contact_of(&alice).unwrap(), &second),
            "the list taught under the held keys is stored"
        );
        assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
    }
}

// The mark of an identity change (spec section 3.2, "Verification"): a sender
// that holds the identity key of a held contact attaches an `IdentityDoc` with
// another post-quantum key. The message is refused and the contact is marked.

/// The conflict `IdentityDoc` (mode (a)) of `alice`'s account: her identity
/// key with the post-quantum key of another account, signed by both. Its keys
/// name another account, so the contact rules refuse it at the `AccountId`
/// step and only `IdentityConflict::prove` reads it.
fn conflicting_doc_of(alice: &Sender) -> Vec<u8> {
    RecordSigner::conflicting_identity_doc_for_tests(
        &alice.device.account.identity().unwrap(),
        alice.device.account.keys().unwrap(),
        &foreign_pq(),
        FIRST_VERSION,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap()
}

/// The post-quantum key of test account C of the shared mothers, which no party
/// of these tests is.
fn foreign_pq() -> pigeon_crypto::identity_pq::IdentityPqKey {
    Account::from_seed_bytes(
        pigeon_crypto::mothers::provisioning_c(),
        RegistrationId::generate(),
    )
    .unwrap()
    .identity_pq()
    .unwrap()
}

/// Bob holds Alice's own records.
fn bob_holding(alice: &Sender) -> Receiver {
    let bob = receiver(3);
    bob.profile
        .accept_contact_crypto(
            &alice.account_id(),
            &alice.device.doc_bytes,
            &alice.device.list_bytes,
        )
        .unwrap();
    bob
}

fn changed(bob: &Receiver, alice: &Sender) -> bool {
    bob.profile
        .contact_trust_crypto(&alice.account_id())
        .unwrap()
        .changed()
}

#[test]
fn a_conflicting_attached_doc_marks_the_contact() {
    let mut alice = sender("alice");
    let bob = bob_holding(&alice);
    let held_before = bob.contact_of(&alice).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            alice.device.account.device_id(),
            alice.key.public_key().unwrap(),
        )
        .unwrap();
    // The list only the conflicting keys verify, as a node that pinned the
    // conflicting document would serve it: the acceptance itself is refused.
    alice.device.list_bytes = RecordSigner::conflicting_device_list_for_tests(
        &alice.device.account.identity().unwrap(),
        alice.device.account.keys().unwrap(),
        &foreign_pq(),
        FIRST_VERSION + 1,
        &devices,
    )
    .unwrap();
    alice.device.doc_bytes = conflicting_doc_of(&alice);
    let published = bob.published_ids();
    let first = bob.first_message_from(&alice, 0, b"from a changed identity");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(refused.is_err());
    assert!(changed(&bob, &alice));
    let held_after = bob.contact_of(&alice).unwrap();
    assert_eq!(
        held_after.identity_doc_bytes(),
        held_before.identity_doc_bytes()
    );
    assert_eq!(sorted(bob.held_ids()), sorted(published), "no prekey spent");
}

/// Whether Bob accepted Alice, and whether she has the head of a message request.
fn accepted_and_asking(bob: &Receiver, alice: &Sender) -> (bool, bool) {
    let account = alice.account_id();
    let head = bob.profile.transact_with::<_, StoreError>(|transaction| {
        pigeon_store::message_requests::has_head_in(transaction, account.as_bytes())
    });
    (
        bob.profile.is_correspondent_crypto(&account).unwrap(),
        head.unwrap(),
    )
}

/// The refused message leaves the mark on an account that no list shows: it is neither accepted
/// nor a message request.
#[test]
fn a_conflicting_attached_doc_beside_the_held_list_marks_the_contact() {
    let mut alice = sender("alice");
    let bob = bob_holding(&alice);
    let honest = alice.device.doc_bytes.clone();
    alice.device.doc_bytes = conflicting_doc_of(&alice);
    let first = bob.first_message_from(&alice, 0, b"from a changed identity");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(
        matches!(
            refused,
            Err(ReceiveError::Records(SdkError::PeerRecord(RecordCause(
                RecordError::WrongAccount
            ))))
        ),
        "{:?}",
        refused.map(|_| ())
    );
    assert!(changed(&bob, &alice));
    assert_eq!(accepted_and_asking(&bob, &alice), (false, false));

    // An honest first message of the same marked contact opens and is a message request.
    alice.device.doc_bytes = honest;
    let honest = bob.first_message_from(&alice, 1, b"from the same account");
    let read = bob
        .profile
        .inbox(clock())
        .read(&bob.device.account, &honest);
    assert_eq!(read.unwrap().as_slice(), b"from the same account");
    assert!(changed(&bob, &alice));
    assert_eq!(accepted_and_asking(&bob, &alice), (false, true));
}

#[test]
fn a_conflicting_attached_doc_beside_a_list_that_teaches_is_marked_with_the_revocation() {
    let mut alice = sender("alice");
    let second = second_device();
    let bob = receiver(3);
    bob.profile
        .accept_contact_crypto(
            &alice.account_id(),
            &alice.device.doc_bytes,
            &alices_pair_list(&alice, FIRST_VERSION + 1, &second, false),
        )
        .unwrap();
    alice.device.doc_bytes = conflicting_doc_of(&alice);
    alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION, &second, true);
    let first = bob.first_message_from(&alice, 0, b"from a changed identity");

    let refused = bob.profile.inbox(clock()).read(&bob.device.account, &first);

    assert!(refused.is_err());
    assert!(second_is_revoked_in(
        &bob.contact_of(&alice).unwrap(),
        &second
    ));
    assert!(changed(&bob, &alice));
}

#[test]
fn a_sealed_again_first_message_whose_list_revokes_a_device_is_not_shown_and_stores_the_revocation()
{
    let mut alice = sender("alice");
    let second = second_device();
    let bob = receiver(3);
    let id = pigeon_core::outbox::MessageId::fresh();
    alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION, &second, false);
    let first = alice.seal_with_id(&mut bob.conversation(&alice, 0), b"hello", &id);
    let mut inbox = bob.profile.inbox(clock());
    assert_eq!(
        inbox.read(&bob.device.account, &first).unwrap().as_slice(),
        b"hello"
    );
    assert!(!second_is_revoked_in(
        &bob.contact_of(&alice).unwrap(),
        &second
    ));
    // The copy sealed again carries a newer list that revokes the second device.
    alice.device.list_bytes = alices_pair_list(&alice, FIRST_VERSION + 1, &second, true);
    let again = alice.seal_with_id(&mut bob.conversation(&alice, 1), b"hello", &id);

    let opened = inbox.read(&bob.device.account, &again);

    assert!(matches!(opened, Err(ReceiveError::AlreadyShown)));
    assert!(
        second_is_revoked_in(&bob.contact_of(&alice).unwrap(), &second),
        "the revocation the duplicate carried is stored although its text is not shown"
    );
}
