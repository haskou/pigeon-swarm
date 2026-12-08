// SPDX-License-Identifier: AGPL-3.0-only
//! The send gate of an identity change (ADR 0025 section 10,
//! "Verification"): a verified
//! contact marked changed gets no send, an unverified one gets the send and a
//! warning. Real profiles, real sessions, real records; the mark is written by
//! the contact rules from a conflict `IdentityDoc` (mode (a): the contact's
//! account and identity key with a foreign post-quantum key) really signed by
//! the contact's identity key (the test-only signer of `pigeon-crypto`). An
//! honest node refuses such a record (spec section 3.13.7), so the directory
//! that serves it on the send path is the double of a hostile node.

use crate::identifiers::DeviceId as SdkDeviceId;
use crate::identifiers::NetworkId as SdkNetworkId;
use crate::size_class::SizeClass as SdkSizeClass;
use pigeon_core::contacts::trust::SendGate;
use pigeon_crypto::{
    error::RecordError, identity_pq::IdentityPqKey, mothers, safety_number::SafetyNumber,
    work_count,
};

use crate::error::RecordCause;

use super::grants::{grant_only, may_grant};
use super::send_conflict::OtherHandle;
use super::*;
use crate::profile::sessions::device_send::test_hook;

/// The post-quantum key of test account C of the shared mothers, which no party
/// of these tests is: the key an identity change carries.
fn foreign_pq() -> IdentityPqKey {
    Account::from_seed_bytes(mothers::provisioning_c(), RegistrationId::generate())
        .unwrap()
        .identity_pq()
        .unwrap()
}

/// The conflict `IdentityDoc` (mode (a)) of `of`'s account at version
/// `FIRST_VERSION`: its account id and identity key, signed by that key, with
/// [`foreign_pq`]: an identity change of `of`.
pub(super) fn conflicting_doc(of: &Party) -> Vec<u8> {
    RecordSigner::conflicting_identity_doc_for_tests(
        &of.account.identity().unwrap(),
        of.account.keys().unwrap(),
        &foreign_pq(),
        FIRST_VERSION,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap()
}

/// `viewer` is served the identity change of `peer` beside `peer`'s own list
/// and marks it; the records stay refused.
pub(super) fn marks_a_change_of(viewer: &Profile, peer: &Party) {
    let refused = viewer.accept_contact_crypto(
        &peer.account_id(),
        &conflicting_doc(peer),
        &peer.device_list,
    );
    assert!(
        matches!(
            refused,
            Err(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
        ),
        "{refused:?}"
    );
    assert!(
        viewer
            .contact_trust_crypto(&peer.account_id())
            .unwrap()
            .changed()
    );
}

/// `from` verifies `peer` with the number both show.
pub(super) fn verifies(from: &Party, peer: &Party) {
    let number =
        SafetyNumber::between(from.account.keys().unwrap(), peer.account.keys().unwrap()).unwrap();
    from.profile
        .verify_contact_crypto(
            &from.profile.device_account().unwrap(),
            &peer.account_id(),
            number.digits(),
        )
        .unwrap();
}

/// The party of `viewer` holds the party of `peer` as a contact, with no
/// session yet.
async fn holding(viewer: &str, peer: &str) -> (Party, Party) {
    let viewer = party(viewer, 3).await;
    let peer = party(peer, 3).await;
    viewer
        .profile
        .accept_contact_crypto(&peer.account_id(), &peer.identity_doc, &peer.device_list)
        .unwrap();
    (viewer, peer)
}

/// Alice holds Bob as a contact, with no session yet.
async fn alice_holds_bob() -> (Party, Party) {
    holding("alice", "bob").await
}

#[tokio::test]
async fn a_verified_changed_contact_is_blocked_and_an_unverified_one_warns_and_sends() {
    let (alice, mut bob) = alice_holds_bob().await;
    let (carol, mut dave) = holding("carol", "dave").await;
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);
    marks_a_change_of(&carol.profile, &dave);

    let blocked = send(&alice, &mut bob, b"to a verified changed contact").await;
    let warned = send(&carol, &mut dave, b"to an unverified changed contact").await;

    assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
    assert_eq!(
        carol.profile.send_gate(&dave.account_id()),
        Ok(SendGate::Warn)
    );
    assert_eq!(
        open(&dave, &warned.unwrap()).unwrap().as_slice(),
        b"to an unverified changed contact"
    );
}

#[tokio::test]
async fn a_marked_verified_contact_stays_blocked() {
    let (mut alice, mut bob) = alice_holds_bob().await;
    send(&alice, &mut bob, b"before").await.unwrap();
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);
    let trust = alice
        .profile
        .contact_trust_crypto(&bob.account_id())
        .unwrap();
    assert!(
        trust.verified(),
        "an identity change keeps the Verified bit"
    );

    let blocked = send(&alice, &mut bob, b"after the change").await;
    alice.restart();
    let after_restart = send(&alice, &mut bob, b"after a restart").await;

    assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
    assert_eq!(after_restart, Err(SdkError::VerifiedIdentityChanged));
}

#[tokio::test]
async fn a_blocked_send_asks_the_directory_nothing() {
    let (alice, mut bob) = alice_holds_bob().await;
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);
    let requests_before = requests_made(&bob.served);

    let blocked = send(&alice, &mut bob, b"never sealed").await;

    assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
    assert_eq!(
        requests_made(&bob.served),
        requests_before,
        "no record, bundle or one-time prekey was asked for"
    );
    assert_eq!(alice.session_row_count(), 0);
}

#[tokio::test]
async fn a_mark_stored_during_the_seal_drops_the_blob() {
    let (alice, mut bob) = alice_holds_bob().await;
    send(&alice, &mut bob, b"first").await.unwrap();
    verifies(&alice, &bob);
    let row_before = alice.row_for(&bob).unwrap();
    let other = OtherHandle::of(&alice, &bob);
    let (doc, list, peer) = (
        conflicting_doc(&bob),
        bob.device_list.clone(),
        bob.account_id(),
    );
    // Another handle marks Bob between the seal and the commit of this send:
    // the early gate has passed, the one in the commit transaction must hold.
    let _hook = test_hook::set(move || {
        let _ = other.profile.accept_contact_crypto(&peer, &doc, &list);
    });

    let blocked = send(&alice, &mut bob, b"sealed while marked").await;

    assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
    assert!(
        alice.row_for(&bob).unwrap() == row_before,
        "the session step of the dropped blob was not stored"
    );
}

#[tokio::test]
async fn the_gate_hashes_no_byte() {
    let (alice, mut bob) = alice_holds_bob().await;
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);

    let (peer, device_id) = (bob.account_id(), bob.account.device_id());
    let handle = alice.profile.device_account().unwrap();

    for class in [SdkSizeClass::MailboxPut, SdkSizeClass::IntroQueue] {
        work_count::reset();
        let blocked = alice
            .profile
            .seal_for_device(
                &handle,
                &mut bob.served,
                &peer,
                SdkDeviceId::from_crypto(device_id),
                b"never sealed",
                crate::test_network::SENT_MS,
                &SdkNetworkId::from_proto(public()),
                class,
                clock(),
                None,
            )
            .await;
        let counts = work_count::take();

        assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
        // The one canonical-key check is the removal check that precedes the gate.
        assert_eq!(counts.hashed_bytes, 0, "{counts:?}");
        assert_eq!(counts.classical_signature_checks, 0);
        assert_eq!(counts.post_quantum_signature_checks, 0);
    }
}

#[tokio::test]
async fn a_grant_only_seal_to_a_verified_changed_contact_is_blocked() {
    let (alice, mut bob) = alice_holds_bob().await;
    may_grant(&alice, &bob);
    verifies(&alice, &bob);
    marks_a_change_of(&alice.profile, &bob);
    let requests_before = requests_made(&bob.served);

    let blocked = grant_only(&alice, &mut bob).await;

    assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
    assert_eq!(requests_made(&bob.served), requests_before);
}

#[tokio::test]
async fn a_conflicting_served_doc_marks_and_leaves_the_contact_as_it_was() {
    let (alice, bob) = alice_holds_bob().await;
    let held_before = alice
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();

    marks_a_change_of(&alice.profile, &bob);

    let held_after = alice
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(
        held_after.identity_doc_bytes(),
        held_before.identity_doc_bytes()
    );
    assert_eq!(
        held_after.identity_pq_crypto(),
        held_before.identity_pq_crypto()
    );
    assert!(
        !alice
            .profile
            .contact_trust_crypto(&bob.account_id())
            .unwrap()
            .verified()
    );
}

/// The `DeviceList` (mode (a)) of `of`'s account and device at
/// `FIRST_VERSION + 1` that only its identity key and [`foreign_pq`] verify:
/// the answer of a hostile node that serves [`conflicting_doc`] (finding F1).
fn conflicting_list(of: &Party) -> Vec<u8> {
    let mut devices = DeviceSet::new();
    devices
        .add(
            of.account.device_id(),
            of.profile.signer().public_key().unwrap(),
        )
        .unwrap();
    RecordSigner::conflicting_device_list_for_tests(
        &of.account.identity().unwrap(),
        of.account.keys().unwrap(),
        &foreign_pq(),
        FIRST_VERSION + 1,
        &devices,
    )
    .unwrap()
}

#[tokio::test]
async fn a_conflicting_doc_with_its_own_list_marks_on_the_refused_answer() {
    let (alice, bob) = alice_holds_bob().await;
    let list = conflicting_list(&bob);

    let refused =
        alice
            .profile
            .accept_contact_crypto(&bob.account_id(), &conflicting_doc(&bob), &list);

    assert!(refused.is_err());
    assert!(
        alice
            .profile
            .contact_trust_crypto(&bob.account_id())
            .unwrap()
            .changed()
    );
}

#[tokio::test]
async fn a_first_sight_of_an_honest_and_a_conflicting_answer_stores_the_contact_marked() {
    let alice = party("alice", 3).await;
    let bob = party("bob", 3).await;
    let (doc, list) = (conflicting_doc(&bob), conflicting_list(&bob));
    let answers: Vec<(&[u8], &[u8])> = vec![(&bob.identity_doc, &bob.device_list), (&doc, &list)];

    let stored = alice
        .profile
        .accept_contact_answers(&bob.account_id(), &answers);

    // The honest answer sorts first (its list is older) and is the contact
    // stored; the conflicting one is refused and marks it in the same write.
    let stored = stored.unwrap();
    assert_eq!(stored.identity_doc_bytes(), bob.identity_doc.as_slice());
    let held = alice
        .profile
        .contact_crypto(&bob.account_id())
        .unwrap()
        .unwrap();
    assert_eq!(held.identity_doc_bytes(), bob.identity_doc.as_slice());
    let trust = alice
        .profile
        .contact_trust_crypto(&bob.account_id())
        .unwrap();
    assert!(trust.changed() && !trust.verified(), "{trust:?}");
}

#[tokio::test]
async fn one_conflicting_answer_beside_an_honest_one_marks_the_held_contact() {
    let (alice, bob) = alice_holds_bob().await;
    let doc = conflicting_doc(&bob);
    let answers: Vec<(&[u8], &[u8])> = vec![
        (&bob.identity_doc, &bob.device_list),
        (&doc, &bob.device_list),
    ];

    let settled = alice
        .profile
        .accept_contact_answers(&bob.account_id(), &answers);

    assert!(settled.is_ok(), "{:?}", settled.map(|_| ()));
    assert!(
        alice
            .profile
            .contact_trust_crypto(&bob.account_id())
            .unwrap()
            .changed(),
        "the fold taught nothing, the change is still marked"
    );
}

/// `peer.served` now serves `identity_doc` and `device_list` for `peer`, in
/// place of what it served before.
async fn serves(peer: &mut Party, identity_doc: Vec<u8>, device_list: Vec<u8>) {
    for (kind, record) in [
        (RecordKind::IdentityDoc, identity_doc),
        (RecordKind::DeviceList, device_list),
    ] {
        peer.served
            .publish_record_proto(kind, record, crate::port::SendPermit::for_test())
            .await
            .unwrap();
    }
}

/// `peer.served` serves the identity change of `peer`, as a hostile node does.
async fn serves_the_conflict_of(peer: &mut Party) {
    let (doc, list) = (conflicting_doc(peer), conflicting_list(peer));
    serves(peer, doc, list).await;
}

#[tokio::test]
async fn a_send_served_the_conflict_records_marks_and_blocks_a_verified_contact_after_a_restart() {
    let (mut alice, mut bob) = alice_holds_bob().await;
    verifies(&alice, &bob);
    serves_the_conflict_of(&mut bob).await;

    let marking = send(&alice, &mut bob, b"never sealed").await;
    let blocked = send(&alice, &mut bob, b"after the change").await;
    alice.restart();
    let after_restart = send(&alice, &mut bob, b"after a restart").await;

    assert!(
        matches!(marking, Err(SdkError::PeerRecord(_))),
        "the profile refuses the records that showed the change: {marking:?}"
    );
    assert_eq!(blocked, Err(SdkError::VerifiedIdentityChanged));
    let trust = alice
        .profile
        .contact_trust_crypto(&bob.account_id())
        .unwrap();
    assert!(trust.verified() && trust.changed(), "{trust:?}");
    assert_eq!(after_restart, Err(SdkError::VerifiedIdentityChanged));
    assert_eq!(bundle_fetches(&bob.served), 0, "no one-time prekey spent");
    assert_eq!(alice.session_row_count(), 0);
}

#[tokio::test]
async fn a_send_served_the_conflict_records_marks_an_unverified_contact_and_the_next_send_warns() {
    let (carol, mut dave) = holding("carol", "dave").await;
    let honest = (dave.identity_doc.clone(), dave.device_list.clone());
    serves_the_conflict_of(&mut dave).await;

    let marking = send(&carol, &mut dave, b"never sealed").await;
    serves(&mut dave, honest.0, honest.1).await;
    let warned = send(&carol, &mut dave, b"after the change").await;

    assert!(
        matches!(marking, Err(SdkError::PeerRecord(_))),
        "an unverified contact keeps the refusal of the records: {marking:?}"
    );
    assert_eq!(
        carol.profile.send_gate(&dave.account_id()),
        Ok(SendGate::Warn)
    );
    assert_eq!(
        open(&dave, &warned.unwrap()).unwrap().as_slice(),
        b"after the change"
    );
}
