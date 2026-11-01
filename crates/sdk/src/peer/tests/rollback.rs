// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of a stored contact: a node that serves an older record
//! than the one held, or another record for the held version, is refused,
//! and the same record again resolves. Every record is really signed. A
//! refusal at a record asks for no bundle, so no one-time prekey is spent.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::{DirectoryError, RecordError},
    identity_records::{
        AccountKeys,
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_net::directory::RecordKind;

use super::fixture::{ALICE_SEED, Part, Person, device_list_with_broken, identity_doc_with_broken};
use crate::{
    error::SdkError,
    peer::{HeldDeviceList, HeldIdentityDoc, PeerPins},
};

const PUBLIC: &[u8] = b"public";
const OTHER: &[u8] = b"other";

fn not_newer(received: u64, known: u64) -> SdkError {
    SdkError::PeerRecord(RecordError::NotNewer { received, known })
}

fn equivocation(kind: RecordKind) -> SdkError {
    SdkError::PeerEquivocation { kind }
}

fn keys_of(person: &Person) -> AccountKeys {
    let doc = person.identity_doc(1, &[PUBLIC]);
    VerifiedIdentityDoc::verify(&doc, &person.account_id(), None, None)
        .unwrap()
        .keys()
        .clone()
}

fn verified_list(person: &Person, bytes: &[u8]) -> VerifiedDeviceList {
    VerifiedDeviceList::verify(bytes, &keys_of(person), None).unwrap()
}

/// Alice with a second device, whose key is the last element.
fn alice_with_a_second_device() -> (Person, DeviceAuthKey) {
    (
        Person::new(ALICE_SEED),
        DeviceAuthKey::generate_for_tests().unwrap(),
    )
}

/// The set of the two devices, with the second one revoked.
fn second_device_revoked(alice: &Person, second: &DeviceAuthKey) -> DeviceSet {
    let mut devices = alice.two_devices(second);
    devices.revoke(&second.public_key().unwrap()).unwrap();
    devices
}

fn held_pins<'held>(
    identity_doc: Option<HeldIdentityDoc<'held>>,
    device_list: Option<HeldDeviceList<'held>>,
) -> PeerPins<'held> {
    PeerPins {
        identity_doc,
        device_list,
        ..PeerPins::default()
    }
}

// IdentityDoc

#[tokio::test]
async fn an_identity_doc_older_than_the_held_one_is_refused() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(3, &[PUBLIC]);
    let mut served = alice.served();
    served.identity_doc = alice.identity_doc(2, &[PUBLIC]);
    let pins = held_pins(Some(HeldIdentityDoc::new(3, &held)), None);
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(outcome.error(), Some(&not_newer(2, 3)));
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn the_oldest_identity_doc_is_refused_after_many_versions() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(40, &[PUBLIC]);
    let served = alice.served();
    let pins = held_pins(Some(HeldIdentityDoc::new(40, &held)), None);
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(outcome.error(), Some(&not_newer(1, 40)));
}

#[tokio::test]
async fn the_same_identity_doc_again_resolves() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.identity_doc = alice.identity_doc(2, &[PUBLIC]);
    let held = served.identity_doc.clone();
    let pins = held_pins(Some(HeldIdentityDoc::new(2, &held)), None);
    let peer = served
        .resolve_with(&alice.account_id(), 1, &pins)
        .await
        .result
        .unwrap();
    assert_eq!(peer.identity_doc().version(), 2);
}

#[tokio::test]
async fn the_same_identity_doc_again_is_still_checked_against_the_pinned_pq_key() {
    let (alice, bob) = (
        Person::new(ALICE_SEED),
        Person::new(super::fixture::BOB_SEED),
    );
    let served = alice.served();
    let held = served.identity_doc.clone();
    let bobs_pq_key = bob.identity_pq();
    let pins = PeerPins {
        identity_pq: Some(&bobs_pq_key),
        identity_doc: Some(HeldIdentityDoc::new(1, &held)),
        device_list: None,
    };
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerRecord(RecordError::PinnedKeyChanged))
    );
}

#[tokio::test]
async fn a_newer_identity_doc_resolves() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(1, &[PUBLIC]);
    let mut served = alice.served();
    served.identity_doc = alice.identity_doc(2, &[PUBLIC, OTHER]);
    let pins = held_pins(Some(HeldIdentityDoc::new(1, &held)), None);
    let peer = served
        .resolve_with(&alice.account_id(), 1, &pins)
        .await
        .result
        .unwrap();
    assert_eq!(peer.identity_doc().version(), 2);
}

#[tokio::test]
async fn another_identity_doc_signed_for_the_held_version_is_an_equivocation() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(2, &[PUBLIC]);
    let mut served = alice.served();
    served.identity_doc = alice.identity_doc(2, &[PUBLIC, OTHER]);
    let pins = held_pins(Some(HeldIdentityDoc::new(2, &held)), None);
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(
        outcome.error(),
        Some(&equivocation(RecordKind::IdentityDoc))
    );
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn an_unsigned_identity_doc_at_the_held_version_is_a_bad_signature_not_an_equivocation() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(2, &[PUBLIC]);
    let mut served = alice.served();
    served.identity_doc = identity_doc_with_broken(&held, Part::PostQuantum);
    let pins = held_pins(Some(HeldIdentityDoc::new(2, &held)), None);
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerRecord(RecordError::InvalidSignature))
    );
}

// DeviceList

#[tokio::test]
async fn a_device_list_older_than_the_held_one_is_refused() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(3, &second_device_revoked(&alice, &second));
    let held = verified_list(&alice, &held_bytes);
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.two_devices(&second));
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(outcome.error(), Some(&not_newer(2, 3)));
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn a_list_from_before_a_revocation_does_not_bring_the_revoked_device_back() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(3, &second_device_revoked(&alice, &second));
    let held = verified_list(&alice, &held_bytes);
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.two_devices(&second));
    served.bundle = alice.bundle_of(2, &second);
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = served.resolve_with(&alice.account_id(), 2, &pins).await;
    assert_eq!(outcome.error(), Some(&not_newer(2, 3)));
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn the_first_device_list_is_refused_after_many_versions() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.served();
    let held_bytes = alice.device_list(40, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(outcome.error(), Some(&not_newer(1, 40)));
}

#[tokio::test]
async fn the_same_device_list_again_resolves_to_the_held_list() {
    let alice = Person::new(ALICE_SEED);
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.first_devices());
    let held = verified_list(&alice, &served.device_list);
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &served.device_list)));
    let peer = served
        .resolve_with(&alice.account_id(), 1, &pins)
        .await
        .result
        .unwrap();
    assert_eq!(peer.device_list(), &held);
}

#[tokio::test]
async fn the_same_device_list_again_keeps_the_revocations_learned_from_a_stale_list() {
    let (alice, second) = alice_with_a_second_device();
    let current = alice.device_list(2, &alice.two_devices(&second));
    let stale = alice.device_list(1, &second_device_revoked(&alice, &second));
    let learned = match VerifiedDeviceList::learn_from_stale(
        &stale,
        &keys_of(&alice),
        &verified_list(&alice, &current),
    )
    .unwrap()
    {
        pigeon_crypto::identity_records::device_list::StaleListOutcome::Learned(list) => list,
        other => panic!("expected a learned revocation, got {other:?}"),
    };
    let mut served = alice.served();
    served.device_list = current.clone();
    served.bundle = alice.bundle_of(2, &second);
    let pins = held_pins(None, Some(HeldDeviceList::new(&learned, &current)));
    let outcome = served.resolve_with(&alice.account_id(), 2, &pins).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerBundle(DirectoryError::DeviceNotActive))
    );
}

#[tokio::test]
async fn a_newer_unmerged_device_list_is_joined_to_the_held_revocations() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(3, &second_device_revoked(&alice, &second));
    let held = verified_list(&alice, &held_bytes);
    let mut served = alice.served();
    served.device_list = alice.device_list(4, &alice.two_devices(&second));
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = served.resolve_with(&alice.account_id(), 2, &pins).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerBundle(DirectoryError::DeviceNotActive))
    );
}

#[tokio::test]
async fn a_newer_device_list_resolves_at_its_version() {
    let alice = Person::new(ALICE_SEED);
    let held_bytes = alice.device_list(1, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.first_devices());
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let peer = served
        .resolve_with(&alice.account_id(), 1, &pins)
        .await
        .result
        .unwrap();
    assert_eq!(peer.device_list().version(), 2);
}

#[tokio::test]
async fn another_device_list_signed_for_the_held_version_is_an_equivocation() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(2, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let mut served = alice.served();
    served.device_list = alice.device_list(2, &alice.two_devices(&second));
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(outcome.error(), Some(&equivocation(RecordKind::DeviceList)));
    assert!(!outcome.asked_for_the_bundle());
}

#[tokio::test]
async fn an_unsigned_device_list_at_the_held_version_is_a_bad_signature_not_an_equivocation() {
    let alice = Person::new(ALICE_SEED);
    let held_bytes = alice.device_list(2, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let mut served = alice.served();
    served.device_list = device_list_with_broken(&held_bytes, Part::Classical);
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = served.resolve_with(&alice.account_id(), 1, &pins).await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerRecord(RecordError::InvalidSignature))
    );
}

#[tokio::test]
async fn a_held_device_list_of_another_account_is_refused() {
    let (alice, bob) = (
        Person::new(ALICE_SEED),
        Person::new(super::fixture::BOB_SEED),
    );
    let held_bytes = bob.device_list(1, &bob.first_devices());
    let held = verified_list(&bob, &held_bytes);
    let pins = held_pins(None, Some(HeldDeviceList::new(&held, &held_bytes)));
    let outcome = alice
        .served()
        .resolve_with(&alice.account_id(), 1, &pins)
        .await;
    assert_eq!(
        outcome.error(),
        Some(&SdkError::PeerRecord(RecordError::WrongAccount))
    );
}

// Both records held

#[tokio::test]
async fn a_contact_refetched_with_no_change_resolves_with_both_records_held() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.served();
    let doc =
        VerifiedIdentityDoc::verify(&served.identity_doc, &alice.account_id(), None, None).unwrap();
    let list = verified_list(&alice, &served.device_list);
    let pins = held_pins(
        Some(HeldIdentityDoc::new(doc.version(), &served.identity_doc)),
        Some(HeldDeviceList::new(&list, &served.device_list)),
    );
    let peer = served
        .resolve_with(&alice.account_id(), 1, &pins)
        .await
        .result
        .unwrap();
    assert_eq!(peer.identity_doc(), &doc);
    assert_eq!(peer.device_list(), &list);
}
