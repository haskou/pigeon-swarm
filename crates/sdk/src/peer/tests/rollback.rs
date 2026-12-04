// SPDX-License-Identifier: AGPL-3.0-only
//! The version floor of a stored contact, in two layers.
//!
//! `resolve_peer` takes no held records any more (a public caller cannot hold
//! the records of a contact, ADR 0011 section 2.6, merge list, point 6.1; the
//! contact rules decide, `contacts::accept_from`). So the floor is tested where
//! it lives:
//!
//! - the **version rules** of `verify_identity_doc` and `verify_device_list`,
//!   the functions the contact rules (the first) and the linking wait (the
//!   second) still call: older refused, the same bytes again accepted, other
//!   bytes at the held version an equivocation or a bad signature;
//! - the **routing** of every received record through the join or the stale
//!   step (`contacts::accept_from`, cases C1 to C4 and C12 of the card), with
//!   the exact count of signature checks, because a record that teaches
//!   nothing must cost none.
//!
//! Every record is really signed.

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity::IdentityPrivateKey,
    identity_pq::{IdentityPqKey, IdentityPqPublicKey},
    identity_records::{
        AccountKeys, RecordSigner,
        device_list::{DeviceSet, StaleListOutcome, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    work_count::{self, WorkCounts},
};
use pigeon_proto::directory::RecordKind;

use super::fixture::{
    ALICE_SEED, BOB_SEED, MALLORY_SEED, Part, Person, device, device_list_with_broken,
    identity_doc_with_broken,
};
use crate::{
    contacts::{Acceptance, KnownTrust, Source, StoredContact, accept_from},
    error::{RecordCause, SdkError},
    peer::{HeldDeviceList, HeldIdentityDoc, verify_device_list, verify_identity_doc},
};

const PUBLIC: &[u8] = b"public";
const OTHER: &[u8] = b"other";

fn not_newer(received: u64, known: u64) -> SdkError {
    SdkError::PeerRecord(RecordCause(RecordError::NotNewer { received, known }))
}

fn equivocation(kind: RecordKind) -> SdkError {
    SdkError::PeerEquivocation {
        kind: crate::identifiers::RecordKind::from_proto(kind),
    }
}

fn bad_signature() -> SdkError {
    SdkError::PeerRecord(RecordCause(RecordError::InvalidSignature))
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

fn check_doc(
    alice: &Person,
    served: &[u8],
    pinned_pq: Option<&IdentityPqPublicKey>,
    held: Option<HeldIdentityDoc<'_>>,
) -> Result<VerifiedIdentityDoc, SdkError> {
    verify_identity_doc(served, &alice.account_id(), pinned_pq, held)
}

fn check_list(
    alice: &Person,
    served: &[u8],
    held: Option<HeldDeviceList<'_>>,
) -> Result<VerifiedDeviceList, SdkError> {
    verify_device_list(served, &keys_of(alice), held)
}

// The version rules of verify_identity_doc

/// A served identity document of a version below the held one is refused,
/// whether it is one version older or the oldest after many versions.
#[test]
fn an_identity_doc_older_than_the_held_one_is_refused() {
    let cases = [
        ("an_identity_doc_older_than_the_held_one_is_refused", 3, 2),
        (
            "the_oldest_identity_doc_is_refused_after_many_versions",
            40,
            1,
        ),
    ];
    for (case, held_version, served_version) in cases {
        let alice = Person::new(ALICE_SEED);
        let held = alice.identity_doc(held_version, &[PUBLIC]);
        let served = alice.identity_doc(served_version, &[PUBLIC]);
        let outcome = check_doc(
            &alice,
            &served,
            None,
            Some(HeldIdentityDoc::new(held_version, &held)),
        );
        assert_eq!(
            outcome.err(),
            Some(not_newer(served_version, held_version)),
            "{case}"
        );
    }
}

#[test]
fn the_same_identity_doc_again_is_accepted_by_the_version_rule() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(2, &[PUBLIC]);
    let doc = check_doc(&alice, &held, None, Some(HeldIdentityDoc::new(2, &held))).unwrap();
    assert_eq!(doc.version(), 2);
}

#[test]
fn the_same_identity_doc_again_is_still_checked_against_the_pinned_pq_key() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let held = alice.identity_doc(1, &[PUBLIC]);
    let bobs_pq_key = bob.identity_pq();
    let outcome = check_doc(
        &alice,
        &held,
        Some(&bobs_pq_key),
        Some(HeldIdentityDoc::new(1, &held)),
    );
    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordCause(
            RecordError::PinnedKeyChanged
        )))
    );
}

#[test]
fn a_newer_identity_doc_is_accepted_by_the_version_rule() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(1, &[PUBLIC]);
    let served = alice.identity_doc(2, &[PUBLIC, OTHER]);
    let doc = check_doc(&alice, &served, None, Some(HeldIdentityDoc::new(1, &held))).unwrap();
    assert_eq!(doc.version(), 2);
}

#[test]
fn another_identity_doc_signed_for_the_held_version_is_an_equivocation() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(2, &[PUBLIC]);
    let served = alice.identity_doc(2, &[PUBLIC, OTHER]);
    let outcome = check_doc(&alice, &served, None, Some(HeldIdentityDoc::new(2, &held)));
    assert_eq!(outcome.err(), Some(equivocation(RecordKind::IdentityDoc)));
}

#[test]
fn an_unsigned_identity_doc_at_the_held_version_is_a_bad_signature_not_an_equivocation() {
    let alice = Person::new(ALICE_SEED);
    let held = alice.identity_doc(2, &[PUBLIC]);
    let served = identity_doc_with_broken(&held, Part::PostQuantum);
    let outcome = check_doc(&alice, &served, None, Some(HeldIdentityDoc::new(2, &held)));
    assert_eq!(outcome.err(), Some(bad_signature()));
}

// The version rules of verify_device_list (the linking wait still calls it)

#[test]
fn a_device_list_older_than_the_held_one_is_refused() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(3, &second_device_revoked(&alice, &second));
    let held = verified_list(&alice, &held_bytes);
    let served = alice.device_list(2, &alice.two_devices(&second));
    let outcome = check_list(
        &alice,
        &served,
        Some(HeldDeviceList::new(&held, &held_bytes)),
    );
    assert_eq!(outcome.err(), Some(not_newer(2, 3)));
}

#[test]
fn the_first_device_list_is_refused_after_many_versions() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.served().device_list;
    let held_bytes = alice.device_list(40, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let outcome = check_list(
        &alice,
        &served,
        Some(HeldDeviceList::new(&held, &held_bytes)),
    );
    assert_eq!(outcome.err(), Some(not_newer(1, 40)));
}

#[test]
fn the_same_device_list_again_is_accepted_as_the_held_list() {
    let alice = Person::new(ALICE_SEED);
    let served = alice.device_list(2, &alice.first_devices());
    let held = verified_list(&alice, &served);
    let list = check_list(&alice, &served, Some(HeldDeviceList::new(&held, &served))).unwrap();
    assert_eq!(list, held);
}

#[test]
fn the_same_device_list_again_keeps_the_revocations_learned_from_a_stale_list() {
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
        StaleListOutcome::Learned(list) => list,
        other => panic!("expected a learned revocation, got {other:?}"),
    };
    let list = check_list(
        &alice,
        &current,
        Some(HeldDeviceList::new(&learned, &current)),
    )
    .unwrap();
    assert!(list.active_device(device(2)).is_none());
}

#[test]
fn a_newer_unmerged_device_list_is_joined_to_the_held_revocations() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(3, &second_device_revoked(&alice, &second));
    let held = verified_list(&alice, &held_bytes);
    let served = alice.device_list(4, &alice.two_devices(&second));
    let list = check_list(
        &alice,
        &served,
        Some(HeldDeviceList::new(&held, &held_bytes)),
    )
    .unwrap();
    assert!(list.active_device(device(2)).is_none());
    assert_eq!(list.version(), 4);
}

#[test]
fn another_device_list_signed_for_the_held_version_is_an_equivocation() {
    let (alice, second) = alice_with_a_second_device();
    let held_bytes = alice.device_list(2, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let served = alice.device_list(2, &alice.two_devices(&second));
    let outcome = check_list(
        &alice,
        &served,
        Some(HeldDeviceList::new(&held, &held_bytes)),
    );
    assert_eq!(outcome.err(), Some(equivocation(RecordKind::DeviceList)));
}

#[test]
fn an_unsigned_device_list_at_the_held_version_is_a_bad_signature_not_an_equivocation() {
    let alice = Person::new(ALICE_SEED);
    let held_bytes = alice.device_list(2, &alice.first_devices());
    let held = verified_list(&alice, &held_bytes);
    let served = device_list_with_broken(&held_bytes, Part::Classical);
    let outcome = check_list(
        &alice,
        &served,
        Some(HeldDeviceList::new(&held, &held_bytes)),
    );
    assert_eq!(outcome.err(), Some(bad_signature()));
}

#[test]
fn a_held_device_list_of_another_account_is_refused() {
    let (alice, bob) = (Person::new(ALICE_SEED), Person::new(BOB_SEED));
    let held_bytes = bob.device_list(1, &bob.first_devices());
    let held = verified_list(&bob, &held_bytes);
    let served = alice.served().device_list;
    let outcome = check_list(
        &alice,
        &served,
        Some(HeldDeviceList::new(&held, &held_bytes)),
    );
    assert_eq!(
        outcome.err(),
        Some(SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)))
    );
}

// The routing of a received record (contacts::accept_from)

/// Alice's contact: `IdentityDoc` version 2 and `DeviceList` version 3 that
/// lists her first device and a second one.
struct Scene {
    alice: Person,
    second: DeviceAuthKey,
    doc: Vec<u8>,
    list: Vec<u8>,
    held: StoredContact,
}

impl Scene {
    fn new() -> Self {
        let (alice, second) = alice_with_a_second_device();
        let doc = alice.identity_doc(2, &[PUBLIC]);
        let list = alice.device_list(3, &alice.two_devices(&second));
        let held = accept_from(
            Source::Served,
            None,
            KnownTrust::default(),
            &alice.account_id(),
            &doc,
            &list,
        )
        .result
        .ok()
        .unwrap()
        .contact;
        Self {
            alice,
            second,
            doc,
            list,
            held,
        }
    }

    /// The decision of the contact rules on the answer `(doc, list)`, with the
    /// signature checks it cost. The held contact is built before the window
    /// opens, so only the routing is counted: loading a contact verifies its
    /// stored records and storing verifies the newest list again, and neither
    /// is the routing.
    fn route(
        &self,
        source: Source,
        doc: &[u8],
        list: &[u8],
    ) -> (Result<Acceptance, SdkError>, WorkCounts) {
        work_count::reset();
        let decision = accept_from(
            source,
            Some(&self.held),
            KnownTrust::default(),
            &self.alice.account_id(),
            doc,
            list,
        )
        .result;
        (decision, work_count::take())
    }

    fn second_is_revoked_in(contact: &StoredContact) -> bool {
        contact
            .device_list_crypto()
            .active_device(device(2))
            .is_none()
    }

    /// A list of version 2 (below the held one) that revokes the second device.
    fn teaching_list(&self) -> Vec<u8> {
        self.alice
            .device_list(2, &second_device_revoked(&self.alice, &self.second))
    }
}

const NO_SIGNATURE_CHECK: (u32, u32) = (0, 0);

fn signature_checks(counts: WorkCounts) -> (u32, u32) {
    (
        counts.classical_signature_checks,
        counts.post_quantum_signature_checks,
    )
}

const BOTH_SOURCES: [Source; 2] = [Source::Served, Source::Attached];

#[test]
fn identical_records_cost_no_signature_check_not_even_the_identity_doc() {
    for source in BOTH_SOURCES {
        let scene = Scene::new();

        let (decision, counts) = scene.route(source, &scene.doc, &scene.list);

        let accepted = decision.ok().unwrap();
        assert_eq!(accepted.refusal, None);
        assert_eq!(accepted.contact.device_list_bytes(), scene.list);
        assert_eq!(accepted.contact.identity_doc_bytes(), scene.doc);
        assert_eq!(signature_checks(counts), NO_SIGNATURE_CHECK, "{source:?}");
    }
}

#[test]
fn a_lower_list_that_teaches_nothing_costs_no_signature_check() {
    for source in BOTH_SOURCES {
        let scene = Scene::new();
        let lower = scene
            .alice
            .device_list(2, &scene.alice.two_devices(&scene.second));

        let (decision, counts) = scene.route(source, &scene.doc, &lower);

        assert_eq!(signature_checks(counts), NO_SIGNATURE_CHECK, "{source:?}");
        if source == Source::Served {
            assert_eq!(decision.err(), Some(not_newer(2, 3)));
        } else {
            let accepted = decision.ok().unwrap();
            assert_eq!(accepted.contact.device_list_bytes(), scene.list);
            assert_eq!(accepted.refusal, None);
        }
    }
}

#[test]
fn a_lower_list_with_both_signatures_corrupted_that_teaches_nothing_costs_no_signature_check() {
    let scene = Scene::new();
    let lower = scene
        .alice
        .device_list(2, &scene.alice.two_devices(&scene.second));
    let junk = device_list_with_broken(
        &device_list_with_broken(&lower, Part::Classical),
        Part::PostQuantum,
    );

    let (decision, counts) = scene.route(Source::Served, &scene.doc, &junk);

    assert_eq!(decision.err(), Some(not_newer(2, 3)));
    assert_eq!(signature_checks(counts), NO_SIGNATURE_CHECK);
}

#[test]
fn an_equal_version_fork_that_teaches_nothing_is_no_equivocation_and_costs_no_signature_check() {
    for source in BOTH_SOURCES {
        let scene = Scene::new();
        let fork = scene.alice.device_list(3, &scene.alice.first_devices());
        let junk = device_list_with_broken(
            &device_list_with_broken(&fork, Part::Classical),
            Part::PostQuantum,
        );

        for served in [&fork, &junk] {
            let (decision, counts) = scene.route(source, &scene.doc, served);

            assert_eq!(decision.err(), Some(not_newer(3, 3)), "{source:?}");
            assert_eq!(signature_checks(counts), NO_SIGNATURE_CHECK, "{source:?}");
        }
    }
}

#[test]
fn a_non_canonical_re_encoding_of_the_held_list_is_refused_before_any_signature() {
    let scene = Scene::new();
    let mut padded = scene.list.clone();
    padded.push(0);

    let (decision, counts) = scene.route(Source::Served, &scene.doc, &padded);

    assert!(
        matches!(decision.err(), Some(SdkError::PeerRecord(_))),
        "a decode refusal, not an acceptance"
    );
    assert_eq!(signature_checks(counts), NO_SIGNATURE_CHECK);
}

#[test]
fn a_lower_list_that_teaches_a_revocation_is_learned_after_one_dual_verification() {
    for source in BOTH_SOURCES {
        let scene = Scene::new();

        let (decision, counts) = scene.route(source, &scene.doc, &scene.teaching_list());

        let accepted = decision.ok().unwrap();
        assert!(Scene::second_is_revoked_in(&accepted.contact), "{source:?}");
        assert_eq!(accepted.contact.device_list_bytes(), scene.list);
        assert_eq!(accepted.refusal, None);
        assert_eq!(signature_checks(counts), (1, 1), "{source:?}");
    }
}

#[test]
fn a_newer_list_is_joined_after_one_dual_verification() {
    let scene = Scene::new();
    let newer = scene
        .alice
        .device_list(4, &scene.alice.two_devices(&scene.second));

    let (decision, counts) = scene.route(Source::Served, &scene.doc, &newer);

    let accepted = decision.ok().unwrap();
    assert_eq!(accepted.contact.device_list_crypto().version(), 4);
    assert_eq!(accepted.contact.device_list_bytes(), newer);
    assert_eq!(signature_checks(counts), (1, 1));
}

#[test]
fn a_forged_newer_list_costs_one_classical_signature_check_and_no_post_quantum_one() {
    let scene = Scene::new();
    let newer = scene
        .alice
        .device_list(4, &scene.alice.two_devices(&scene.second));
    let forged = device_list_with_broken(&newer, Part::Classical);

    let (decision, counts) = scene.route(Source::Served, &scene.doc, &forged);

    assert_eq!(decision.err(), Some(bad_signature()));
    assert_eq!(signature_checks(counts), (1, 0));
}

#[test]
fn an_equal_version_fork_that_teaches_is_learned_and_reported_after_both_signatures() {
    for source in BOTH_SOURCES {
        let scene = Scene::new();
        let fork = scene
            .alice
            .device_list(3, &second_device_revoked(&scene.alice, &scene.second));

        let (decision, counts) = scene.route(source, &scene.doc, &fork);

        let accepted = decision.ok().unwrap();
        assert_eq!(
            accepted.refusal,
            Some(equivocation(RecordKind::DeviceList)),
            "{source:?}"
        );
        assert!(Scene::second_is_revoked_in(&accepted.contact), "{source:?}");
        assert_eq!(
            accepted.contact.device_list_bytes(),
            scene.list,
            "the fork is not taken as the newest list"
        );
        assert_eq!(signature_checks(counts), (1, 1), "{source:?}");
    }
}

/// The conflict `IdentityDoc` (mode (a)) of `alice`'s account: her identity key
/// with the ML-DSA-87 key of `rogue`, both signing. Its keys name another
/// account, so it is refused at the `AccountId` step, before any signature.
fn rogue_identity_doc(alice: &Person, rogue: &Person, version: u64) -> Vec<u8> {
    let (identity, identity_pq) = rogue_signing(alice, rogue);
    RecordSigner::conflicting_identity_doc_for_tests(
        &identity,
        alice.account.keys().unwrap(),
        &identity_pq,
        version,
        pigeon_core::registration::network_ids(&[PUBLIC.to_vec()]).unwrap(),
    )
    .unwrap()
}

/// `alice`'s `DeviceList` of `version` (mode (a)), `XEdDSA` signed by her
/// identity key and ML-DSA signed by the key of `rogue`.
fn rogue_device_list(alice: &Person, rogue: &Person, version: u64, devices: &DeviceSet) -> Vec<u8> {
    let (identity, identity_pq) = rogue_signing(alice, rogue);
    RecordSigner::conflicting_device_list_for_tests(
        &identity,
        alice.account.keys().unwrap(),
        &identity_pq,
        version,
        devices,
    )
    .unwrap()
}

fn rogue_signing(alice: &Person, rogue: &Person) -> (IdentityPrivateKey, IdentityPqKey) {
    (
        alice.account.identity().unwrap(),
        rogue.account.identity_pq().unwrap(),
    )
}

/// The identity docs the contact rules refuse for a contact that holds version
/// 2, each with the error it gets.
fn refused_docs(scene: &Scene) -> Vec<(&'static str, Vec<u8>, SdkError)> {
    let mallory = Person::new(MALLORY_SEED);
    vec![
        (
            "older",
            scene.alice.identity_doc(1, &[PUBLIC]),
            not_newer(1, 2),
        ),
        (
            "forged",
            identity_doc_with_broken(&scene.doc, Part::Classical),
            bad_signature(),
        ),
        (
            "equivocating",
            scene.alice.identity_doc(2, &[PUBLIC, OTHER]),
            equivocation(RecordKind::IdentityDoc),
        ),
        (
            "of another pq key",
            rogue_identity_doc(&scene.alice, &mallory, 3),
            SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)),
        ),
    ]
}

#[test]
fn a_refused_identity_doc_does_not_stop_its_list_when_the_contact_is_held() {
    for source in BOTH_SOURCES {
        let scene = Scene::new();
        for (name, doc, refusal) in refused_docs(&scene) {
            let (decision, _) = scene.route(source, &doc, &scene.teaching_list());

            let accepted = decision.ok().unwrap_or_else(|| {
                panic!("{name} doc via {source:?}: the list should still be routed")
            });
            if source == Source::Attached && name == "older" {
                // The sender's view can be older than the contact's: the held
                // doc stands in and nothing is refused.
                assert_eq!(accepted.refusal, None);
            } else {
                assert_eq!(accepted.refusal, Some(refusal), "{name} via {source:?}");
            }
            assert!(
                Scene::second_is_revoked_in(&accepted.contact),
                "{name} via {source:?}"
            );
            assert_eq!(accepted.contact.identity_doc_bytes(), scene.doc);
        }
    }
}

#[test]
fn a_refused_identity_doc_with_a_list_that_teaches_nothing_is_a_plain_refusal() {
    let scene = Scene::new();
    let (_, doc, refusal) = refused_docs(&scene).swap_remove(0);

    let (decision, _) = scene.route(Source::Served, &doc, &scene.list);

    assert_eq!(decision.err(), Some(refusal));
}

#[test]
fn a_refused_identity_doc_stores_nothing_when_no_contact_is_held() {
    let alice = Person::new(ALICE_SEED);
    let forged = identity_doc_with_broken(&alice.identity_doc(1, &[PUBLIC]), Part::PostQuantum);
    let list = alice.device_list(1, &alice.first_devices());

    let decision = accept_from(
        Source::Served,
        None,
        KnownTrust::default(),
        &alice.account_id(),
        &forged,
        &list,
    )
    .result;

    assert_eq!(decision.err(), Some(bad_signature()));
}

#[test]
fn a_list_signed_by_a_rogue_pq_key_is_not_learned_under_a_refused_identity_doc() {
    let scene = Scene::new();
    let mallory = Person::new(MALLORY_SEED);
    // The rogue document is refused at the `AccountId` step. Its list revokes
    // the second device; the classical signature is genuine and the ML-DSA one is the
    // rogue key's, which only the rogue document would verify.
    let rogue_doc = rogue_identity_doc(&scene.alice, &mallory, 3);
    let revoking = rogue_device_list(
        &scene.alice,
        &mallory,
        2,
        &second_device_revoked(&scene.alice, &scene.second),
    );

    let (decision, _) = scene.route(Source::Served, &rogue_doc, &revoking);

    assert_eq!(decision.err(), Some(bad_signature()));
    assert!(!Scene::second_is_revoked_in(&scene.held));
}
