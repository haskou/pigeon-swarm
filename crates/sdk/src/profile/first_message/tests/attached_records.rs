// SPDX-License-Identifier: AGPL-3.0-only
//! Records the sender attaches that are older than the held ones: they are not
//! a refusal, but they are still verified before the held record stands in for
//! them (ADR 0011 section 2.6: every record of the frame runs the full order,
//! both signatures).

use pigeon_crypto::error::RecordError;
use pigeon_proto::identity_records::{DeviceList, IdentityDoc, RecordSignature, Signed};

use super::*;

/// Which of the two signatures of a record a test breaks.
#[derive(Clone, Copy)]
enum Part {
    Classical,
    PostQuantum,
}

const BOTH_PARTS: [Part; 2] = [Part::Classical, Part::PostQuantum];

fn broken(signature: &RecordSignature, part: Part) -> RecordSignature {
    let mut classical = *signature.classical();
    let mut post_quantum = Box::new(*signature.post_quantum());
    match part {
        Part::Classical => classical[0] ^= 1,
        Part::PostQuantum => post_quantum[0] ^= 1,
    }
    RecordSignature::new(classical, post_quantum)
}

/// `record` with one bit of one signature flipped.
fn identity_doc_with_broken(record: &[u8], part: Part) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(record).unwrap();
    signed.signature = broken(&signed.signature, part);
    signed.encode().unwrap()
}

/// `record` with one bit of one signature flipped.
fn device_list_with_broken(record: &[u8], part: Part) -> Vec<u8> {
    let mut signed = Signed::<DeviceList>::decode(record).unwrap();
    signed.signature = broken(&signed.signature, part);
    signed.encode().unwrap()
}

/// Signs with the account keys of `alice`.
fn signed_by<T>(alice: &Sender, sign: impl FnOnce(&RecordSigner<'_>) -> T) -> T {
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
            )
            .unwrap()
    });
    bob.profile
        .accept_contact(&alice.account_id(), &doc_two, &alice.device.list_bytes)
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
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap();
    let list_two = signed_by(alice, |signer| {
        crate::test_signing::device_list(signer, FIRST_VERSION + 1, &devices).unwrap()
    });
    bob.profile
        .accept_contact(&alice.account_id(), &alice.device.doc_bytes, &list_two)
        .unwrap();
    bob
}

fn assert_refused_as_a_bad_signature(result: Result<Zeroizing<Vec<u8>>, ReceiveError>) {
    assert!(
        matches!(
            result,
            Err(ReceiveError::Records(SdkError::PeerRecord(
                RecordError::InvalidSignature
            )))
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
        .open(&bob.device.account, &first)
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

        let refused = bob.profile.inbox(clock()).open(&bob.device.account, &first);

        assert_refused_as_a_bad_signature(refused);
        assert_eq!(sorted(bob.held_ids()), sorted(published));
        assert_eq!(
            bob.contact_of(&alice).unwrap().identity_doc().version(),
            held_before.identity_doc().version()
        );
    }
}

#[test]
fn an_older_attached_device_list_with_a_flipped_signature_is_refused_and_stores_nothing() {
    for part in BOTH_PARTS {
        let mut alice = sender("alice");
        let bob = bob_holding_a_newer_device_list(&alice);
        let held_before = bob.contact_of(&alice).unwrap();
        alice.device.list_bytes = device_list_with_broken(&alice.device.list_bytes, part);
        let published = bob.published_ids();
        let first = bob.first_message_from(&alice, 0, b"from a forged list");

        let refused = bob.profile.inbox(clock()).open(&bob.device.account, &first);

        assert_refused_as_a_bad_signature(refused);
        assert_eq!(sorted(bob.held_ids()), sorted(published));
        assert_eq!(
            bob.contact_of(&alice).unwrap().device_list().version(),
            held_before.device_list().version()
        );
    }
}
