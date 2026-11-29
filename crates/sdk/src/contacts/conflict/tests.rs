// SPDX-License-Identifier: AGPL-3.0-only
//! The mark of an identity change, decided by the contact rules (spec section 3.2, "Verification"):
//! real seeds, records really signed, the conflict records (mode (a): the victim's account and
//! classical key with a foreign post-quantum key) of the test-only signers of `pigeon-crypto`, and
//! the signature checks counted by `work_count`. Under `AccountId` v2 the contact rules refuse such
//! a record at the account step (`WrongAccount`), before any signature; only the proof reads it.

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthKey,
    error::RecordError,
    identity_pq::IdentityPqKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    registration_id::RegistrationId,
    work_count::{self, WorkCounts},
};
use pigeon_proto::identity_records::{IdentityDoc, RecordSignature, Signed};
use pigeon_store::correspondents::trust::{PqKeyBytes, TrustRecord};

use super::*;
use crate::contacts::{Acceptance, Folded, Source, accept_from, fold_answers};

const ALICE_SEED: &[u8; 64] = mothers::provisioning_a();
const BOB_SEED: &[u8; 64] = mothers::provisioning_b();
const CAROL_SEED: &[u8; 64] = mothers::provisioning_c();
const DAVE_SEED: &[u8; 64] = mothers::provisioning_d();
const ERIN_SEED: &[u8; 64] = mothers::provisioning_e();

/// The bytes of the `pq_key_hash` input of a received `IdentityDoc` (spec
/// section 3.13.7): the 30-byte prefix, the key kind byte and the 2 592-byte
/// ML-DSA-87 key.
const PQ_KEY_HASH_INPUT_BYTES: usize = 2_623;

/// The bytes of the `AccountId` input (spec section 3.13.7): the 20-byte
/// prefix, the 33-byte identity key, the key kind byte and the 32-byte
/// `pq_key_hash`.
const ACCOUNT_ID_INPUT_BYTES: usize = 86;

fn account(seed: &[u8; 64]) -> Account {
    Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap()
}

fn pq_key_of(seed: &[u8; 64]) -> PqKeyBytes {
    *account(seed)
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes()
}

/// Alice as the profile holds her: her own records, version `version` of her
/// `IdentityDoc` and version 1 of her `DeviceList`.
struct Held {
    alice: Account,
    contact: StoredContact,
    list: Vec<u8>,
    devices: DeviceSet,
}

impl Held {
    fn at_version(version: u64) -> Self {
        let alice = account(ALICE_SEED);
        let identity = alice.identity().unwrap();
        let identity_pq = alice.identity_pq().unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let doc = signer
            .identity_doc(version, network_ids(&[b"public".to_vec()]).unwrap(), None)
            .unwrap();
        let mut devices = DeviceSet::new();
        devices
            .add(
                alice.device_id(),
                DeviceAuthKey::generate_for_tests()
                    .unwrap()
                    .public_key()
                    .unwrap(),
            )
            .unwrap();
        let list = crate::test_signing::device_list(&signer, 1, &devices).unwrap();
        let contact = accept_from(
            Source::Served,
            None,
            KnownTrust::default(),
            &alice.account_id().unwrap(),
            &doc,
            &list,
        )
        .result
        .unwrap()
        .contact;
        Self {
            alice,
            contact,
            list,
            devices,
        }
    }

    fn new() -> Self {
        Self::at_version(1)
    }

    fn account_id(&self) -> AccountId {
        self.alice.account_id().unwrap()
    }

    /// The conflict `IdentityDoc` (mode (a)) of `version` of Alice's account:
    /// her account id and identity key with the post-quantum key of `seed`.
    fn conflicting_doc(&self, seed: &[u8; 64], version: u64) -> Vec<u8> {
        conflict_doc_of(&self.alice, &account(seed).identity_pq().unwrap(), version)
    }

    /// The `DeviceList` (mode (a)) of `version` of Alice's account and devices
    /// that only her identity key and the post-quantum key of `seed` verify:
    /// the list a node that pinned a conflicting document would serve.
    fn conflicting_list(&self, seed: &[u8; 64], version: u64) -> Vec<u8> {
        RecordSigner::conflicting_device_list_for_tests(
            &self.alice.identity().unwrap(),
            self.alice.keys().unwrap(),
            &account(seed).identity_pq().unwrap(),
            version,
            &self.devices,
        )
        .unwrap()
    }

    /// The acceptance of `doc` with Alice's held list, from `known`, and the
    /// work it cost.
    fn accept(
        &self,
        source: Source,
        known: KnownTrust<'_>,
        doc: &[u8],
    ) -> (
        Result<Acceptance, SdkError>,
        Option<IdentityChange>,
        WorkCounts,
    ) {
        work_count::reset();
        let accepted = accept_from(
            source,
            Some(&self.contact),
            known,
            &self.account_id(),
            doc,
            &self.list,
        );
        (accepted.result, accepted.change, work_count::take())
    }
}

/// The conflict `IdentityDoc` (mode (a)) of `version` of the account of
/// `owner`: its account id and its identity key, signed by that key, with
/// `foreign_pq` and its signature.
fn conflict_doc_of(owner: &Account, foreign_pq: &IdentityPqKey, version: u64) -> Vec<u8> {
    RecordSigner::conflicting_identity_doc_for_tests(
        &owner.identity().unwrap(),
        owner.keys().unwrap(),
        foreign_pq,
        version,
        network_ids(&[b"public".to_vec()]).unwrap(),
    )
    .unwrap()
}

/// `doc` with one bit of the `R` half of its classical signature flipped: the
/// scalar stays canonical, so the signature reaches the check and fails it.
fn with_forged_classical_signature(doc: &[u8]) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(doc).unwrap();
    let mut classical = *signed.signature.classical();
    classical[0] ^= 1;
    signed.signature = RecordSignature::new(classical, Box::new(*signed.signature.post_quantum()));
    signed.encode().unwrap()
}

/// The result of every conflicting record: refused at the account step (see the
/// module doc), whatever the mark that is decided apart from it.
const ACCOUNT_REFUSED: SdkError = SdkError::PeerRecord(RecordError::WrongAccount);

fn record(
    verified: bool,
    conflict: Option<&PqKeyBytes>,
    acknowledged: Option<&PqKeyBytes>,
) -> TrustRecord {
    TrustRecord::new(verified, conflict, acknowledged).unwrap()
}

#[test]
fn a_real_conflicting_doc_proves_and_marks() {
    let held = Held::new();
    let pin_before = held.contact.identity_pq().as_bytes().to_vec();
    let doc_before = held.contact.identity_doc_bytes().to_vec();

    let (result, change, counts) = held.accept(
        Source::Served,
        KnownTrust::default(),
        &held.conflicting_doc(BOB_SEED, 1),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::PeerRecord(RecordError::WrongAccount)),
        "the record stays refused, at the account step"
    );
    assert_eq!(
        change.as_ref().map(IdentityChange::conflicting_key),
        Some(&pq_key_of(BOB_SEED))
    );
    assert_eq!(counts.classical_signature_checks, 1);
    assert_eq!(counts.post_quantum_signature_checks, 0);
    assert_eq!(held.contact.identity_pq().as_bytes().to_vec(), pin_before);
    assert_eq!(held.contact.identity_doc_bytes(), doc_before);
}

#[test]
fn the_proof_costs_one_classical_check_and_no_hash() {
    let held = Held::new();
    let doc = held.conflicting_doc(BOB_SEED, 1);
    let marked = record(false, Some(&pq_key_of(CAROL_SEED)), None);

    let (_, _, without_proof) = held.accept(Source::Served, KnownTrust::of(Some(&marked)), &doc);
    let (_, change, with_proof) = held.accept(Source::Served, KnownTrust::default(), &doc);

    assert!(change.is_some());
    assert_eq!(
        with_proof.classical_signature_checks - without_proof.classical_signature_checks,
        1
    );
    assert_eq!(with_proof.post_quantum_signature_checks, 0);
    assert_eq!(
        without_proof.hashed_bytes,
        PQ_KEY_HASH_INPUT_BYTES + ACCOUNT_ID_INPUT_BYTES,
        "the account step of the verifier, once"
    );
    assert_eq!(
        with_proof.hashed_bytes, without_proof.hashed_bytes,
        "the proof recomputes no account"
    );
}

#[test]
fn a_forged_classical_signature_marks_nothing() {
    let held = Held::new();
    let forged = with_forged_classical_signature(&held.conflicting_doc(BOB_SEED, 1));

    let (result, change, counts) = held.accept(Source::Served, KnownTrust::default(), &forged);

    assert_eq!(result.err(), Some(ACCOUNT_REFUSED));
    assert!(change.is_none(), "no proof, no mark");
    assert_eq!(
        counts.classical_signature_checks, 1,
        "the forged signature reached the check"
    );
}

#[test]
fn another_account_with_the_same_pq_key_marks_nothing() {
    let held = Held::new();
    // Bob's account and identity key with Alice's pinned post-quantum key.
    let bobs = conflict_doc_of(&account(BOB_SEED), &held.alice.identity_pq().unwrap(), 1);

    let (result, change, counts) = held.accept(Source::Served, KnownTrust::default(), &bobs);

    assert_eq!(result.err(), Some(ACCOUNT_REFUSED));
    assert!(change.is_none());
    assert_eq!(counts.classical_signature_checks, 0);
}

#[test]
fn another_account_with_another_pq_key_marks_nothing() {
    let held = Held::new();
    let bobs = conflict_doc_of(
        &account(BOB_SEED),
        &account(CAROL_SEED).identity_pq().unwrap(),
        1,
    );

    let (result, change, counts) = held.accept(Source::Served, KnownTrust::default(), &bobs);

    assert_eq!(result.err(), Some(ACCOUNT_REFUSED));
    assert!(change.is_none());
    assert_eq!(counts.classical_signature_checks, 0);
}

#[test]
fn a_second_sight_of_a_marked_conflict_costs_no_signature_and_writes_nothing() {
    let held = Held::new();
    let marked = record(true, Some(&pq_key_of(BOB_SEED)), None);
    for seed in [BOB_SEED, CAROL_SEED] {
        let (result, change, counts) = held.accept(
            Source::Served,
            KnownTrust::of(Some(&marked)),
            &held.conflicting_doc(seed, 1),
        );

        assert_eq!(result.err(), Some(ACCOUNT_REFUSED));
        assert!(change.is_none(), "already marked: nothing to write");
        assert_eq!(counts.classical_signature_checks, 0);
        assert_eq!(counts.post_quantum_signature_checks, 0);
    }
}

#[test]
fn an_acknowledged_key_is_not_marked_again() {
    let held = Held::new();
    let reconfirmed = record(true, None, Some(&pq_key_of(BOB_SEED)));

    let (result, change, counts) = held.accept(
        Source::Served,
        KnownTrust::of(Some(&reconfirmed)),
        &held.conflicting_doc(BOB_SEED, 1),
    );

    assert_eq!(
        result.err(),
        Some(ACCOUNT_REFUSED),
        "the acknowledged key is still never adopted"
    );
    assert!(change.is_none());
    assert_eq!(counts.classical_signature_checks, 0);
}

#[test]
fn another_key_after_reconfirm_marks_again() {
    let held = Held::new();
    let reconfirmed = record(true, None, Some(&pq_key_of(BOB_SEED)));

    let (_, change, _) = held.accept(
        Source::Served,
        KnownTrust::of(Some(&reconfirmed)),
        &held.conflicting_doc(CAROL_SEED, 1),
    );

    assert_eq!(
        change.as_ref().map(IdentityChange::conflicting_key),
        Some(&pq_key_of(CAROL_SEED))
    );
}

#[test]
fn an_older_conflicting_doc_marks_the_contact() {
    let held = Held::at_version(3);

    let (result, change, _) = held.accept(
        Source::Served,
        KnownTrust::default(),
        &held.conflicting_doc(BOB_SEED, 2),
    );

    assert_eq!(
        result.err(),
        Some(SdkError::PeerRecord(RecordError::WrongAccount)),
        "the account step refuses it before the version check"
    );
    assert_eq!(
        change.as_ref().map(IdentityChange::conflicting_key),
        Some(&pq_key_of(BOB_SEED))
    );
}

#[test]
fn an_attached_conflicting_doc_marks_the_contact() {
    let held = Held::new();

    let (result, change, _) = held.accept(
        Source::Attached,
        KnownTrust::default(),
        &held.conflicting_doc(BOB_SEED, 1),
    );

    assert_eq!(result.err(), Some(ACCOUNT_REFUSED));
    assert!(change.is_some());
}

#[test]
fn a_first_sight_proves_nothing() {
    let held = Held::new();
    let forged = with_forged_classical_signature(&held.conflicting_doc(BOB_SEED, 1));

    let accepted = accept_from(
        Source::Served,
        None,
        KnownTrust::default(),
        &held.account_id(),
        &forged,
        &held.list,
    );

    assert_eq!(accepted.result.err(), Some(ACCOUNT_REFUSED));
    assert!(accepted.change.is_none(), "no pin: trust on first use");
}

#[test]
fn one_fold_of_four_conflicting_answers_proves_once() {
    let held = Held::new();
    let docs: Vec<Vec<u8>> = [BOB_SEED, CAROL_SEED, DAVE_SEED, ERIN_SEED]
        .iter()
        .map(|seed| held.conflicting_doc(seed, 1))
        .collect();
    let answers: Vec<(&[u8], &[u8])> = docs
        .iter()
        .map(|doc| (doc.as_slice(), held.list.as_slice()))
        .collect();

    work_count::reset();
    let folded = fold_answers(
        Source::Served,
        Some(&held.contact),
        KnownTrust::default(),
        &held.account_id(),
        &answers,
    );
    let counts = work_count::take();

    assert!(matches!(
        folded.result,
        Err(SdkError::PeerRecord(RecordError::WrongAccount))
    ));
    assert!(folded.change.is_some());
    assert_eq!(counts.classical_signature_checks, 1, "one proof per fold");
    assert_eq!(counts.post_quantum_signature_checks, 0);
}

#[test]
fn a_fold_with_one_honest_answer_still_carries_the_change() {
    let held = Held::new();
    let doc = held.conflicting_doc(BOB_SEED, 1);
    let honest = held.contact.identity_doc_bytes().to_vec();
    let answers: Vec<(&[u8], &[u8])> = vec![
        (honest.as_slice(), held.list.as_slice()),
        (doc.as_slice(), held.list.as_slice()),
    ];

    let folded = fold_answers(
        Source::Served,
        Some(&held.contact),
        KnownTrust::default(),
        &held.account_id(),
        &answers,
    );

    assert!(matches!(folded.result, Ok(Folded::Unchanged)));
    assert!(folded.change.is_some());
}

#[test]
fn the_gate_blocks_a_verified_changed_contact_and_warns_an_unverified_one() {
    let key = pq_key_of(BOB_SEED);

    assert_eq!(SendGate::of(None), Ok(SendGate::Clear));
    assert_eq!(
        SendGate::of(Some(&record(true, None, None))),
        Ok(SendGate::Clear)
    );
    assert_eq!(
        SendGate::of(Some(&record(true, None, Some(&key)))),
        Ok(SendGate::Clear),
        "a reconfirmed contact sends"
    );
    assert_eq!(
        SendGate::of(Some(&record(false, Some(&key), None))),
        Ok(SendGate::Warn)
    );
    assert_eq!(
        SendGate::of(Some(&record(true, Some(&key), None))),
        Err(SdkError::VerifiedIdentityChanged)
    );
}

#[test]
fn a_first_sight_fold_of_an_honest_and_a_conflicting_answer_marks_the_change() {
    let held = Held::new();
    let honest = held.contact.identity_doc_bytes().to_vec();
    let doc = held.conflicting_doc(BOB_SEED, 1);
    // The conflicting list is newer, so the honest answer sorts first and is the
    // pin the fold makes; the conflicting one is proven against it.
    let list = held.conflicting_list(BOB_SEED, 2);
    let answers: Vec<(&[u8], &[u8])> = vec![
        (honest.as_slice(), held.list.as_slice()),
        (doc.as_slice(), list.as_slice()),
    ];
    let fold = |known: KnownTrust<'_>| {
        work_count::reset();
        let folded = fold_answers(Source::Served, None, known, &held.account_id(), &answers);
        (folded, work_count::take())
    };

    let (without_proof, baseline) = fold(KnownTrust::default().marked());
    let (folded, counts) = fold(KnownTrust::default());

    assert!(without_proof.change.is_none());
    let Ok(Folded::Changed { contact, .. }) = folded.result else {
        panic!("the honest answer is stored");
    };
    assert_eq!(contact.identity_pq(), held.contact.identity_pq());
    assert_eq!(
        folded.change.as_ref().map(IdentityChange::conflicting_key),
        Some(&pq_key_of(BOB_SEED))
    );
    assert_eq!(
        counts.classical_signature_checks - baseline.classical_signature_checks,
        1
    );
    assert_eq!(
        counts.post_quantum_signature_checks,
        baseline.post_quantum_signature_checks
    );
}

#[test]
fn only_a_warning_gate_warns() {
    assert!(SendGate::Warn.warns());
    assert!(!SendGate::Clear.warns());
}

#[test]
fn a_refused_send_to_a_verified_changed_contact_returns_the_block() {
    let refused = || SdkError::PeerRecord(RecordError::WrongAccount);

    assert_eq!(
        SendGate::block_or(&Err(SdkError::VerifiedIdentityChanged), refused()),
        SdkError::VerifiedIdentityChanged
    );
    assert_eq!(
        SendGate::block_or(&Ok(SendGate::Warn), refused()),
        refused()
    );
    assert_eq!(
        SendGate::block_or(&Ok(SendGate::Clear), refused()),
        refused()
    );
    assert_eq!(
        SendGate::block_or(&Err(SdkError::OwnRecordsNotPublished), refused()),
        refused(),
        "a gate that cannot be read keeps the refusal"
    );
}

#[test]
fn the_debug_of_a_known_trust_prints_no_key_byte() {
    let key = pq_key_of(BOB_SEED);
    let reconfirmed = record(true, None, Some(&key));

    let printed = format!("{:?}", KnownTrust::of(Some(&reconfirmed)));

    assert_eq!(printed, "KnownTrust { changed: false, acknowledged: true }");
}
