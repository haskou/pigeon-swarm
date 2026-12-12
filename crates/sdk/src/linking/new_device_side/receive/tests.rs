// SPDX-License-Identifier: AGPL-3.0-only
//! The checks N1 to N6 of the new device (ADR 0025 section 2.8.3) with a real
//! seed, real records, a real temporary identity and real libsignal sessions.
//! Every refusal is asserted by the rule that fired, so a test cannot pass
//! because an earlier rule refused for another reason.

use std::sync::Arc;

use pigeon_core::{
    envelope::Envelope, linking::payload::ReceivedCarriedGrant, registration::network_ids,
};
use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    clock::Clock,
    device_auth::DeviceAuthKey,
    identity_records::{
        AccountKeys, RecordSigner, device_list::DeviceSet, identity_doc::account_of_doc,
        linking_bundle::temporary::LINKING_NONCE_BYTES,
    },
    mothers,
};
use pigeon_platform::clock::ManualClock;

use super::*;
use crate::linking::{
    LinkingError,
    payload::PayloadError,
    test_support::{
        Existing, NewDevice, bare_payload, grant, manual_clock, millis_now, provision_unchecked,
        seal_only, seal_payload_as, seal_payload_bytes, seal_payload_with_binding,
        seal_payload_with_seed_of,
    },
};
use crate::test_type_probes::assert_zeroize_on_drop;

const OTHER_SEED: &[u8; 64] = pigeon_crypto::mothers::provisioning_b();

struct Scene {
    clock: Arc<ManualClock>,
    existing: Existing,
    new: NewDevice,
    nonce: [u8; LINKING_NONCE_BYTES],
}

fn scene() -> Scene {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let nonce = new.identity.with_nonce(|nonce| *nonce);
    Scene {
        clock,
        existing,
        new,
        nonce,
    }
}

impl Scene {
    fn as_clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock) as Arc<dyn Clock>
    }

    fn judge(&self, blob: &[u8]) -> Result<AcceptedProvisioning, BlobRefusal> {
        judge_blob(&self.new.identity, &self.as_clock(), blob)
    }

    fn blob(&self) -> Vec<u8> {
        seal_only(
            &self.existing,
            &self.new,
            &self.nonce,
            vec![],
            Vec::new(),
            &self.clock,
        )
        .blob
    }

    fn payload_blob(&self, payload: &[u8]) -> Vec<u8> {
        seal_payload_bytes(&self.existing, &self.new, payload, &self.clock).0
    }

    fn refusal(&self, blob: &[u8]) -> BlobRefusal {
        match self.judge(blob) {
            Err(refusal) => refusal,
            Ok(_) => panic!("the blob was accepted"),
        }
    }
}

#[test]
fn a_provisioning_that_passes_n1_to_n5_is_accepted_with_its_seed_records_and_grants() {
    let scene = scene();
    let grants = vec![grant(1, b"public"), grant(2, b"public")];
    let sealed = seal_only(
        &scene.existing,
        &scene.new,
        &scene.nonce,
        grants,
        Vec::new(),
        &scene.clock,
    );
    let accepted = scene.judge(&sealed.blob).expect("accepted");
    assert_eq!(
        accepted.account_id_crypto(),
        &scene.existing.account.account_id().expect("account id")
    );
    assert_eq!(accepted.total_grants(), 2);
    assert_eq!(accepted.grants().len(), 2);
    assert_eq!(
        accepted.initiator_crypto().device_id(),
        scene.existing.account.device_id()
    );
    assert_eq!(
        accepted.identity_doc_bytes(),
        scene.existing.identity_doc.as_slice()
    );
    assert_eq!(
        accepted.device_list_bytes(),
        scene.existing.device_list.as_slice()
    );
}

#[test]
fn n1_a_blob_for_another_invitation_does_not_decrypt() {
    let scene = scene();
    let other = NewDevice::new(scene.clock.as_ref(), millis_now(scene.clock.as_ref()));
    let sealed = seal_only(
        &scene.existing,
        &other,
        &scene.nonce,
        vec![],
        Vec::new(),
        &scene.clock,
    );
    assert!(matches!(scene.refusal(&sealed.blob), BlobRefusal::Open(_)));
}

#[test]
fn n1_a_header_that_names_another_sender_than_the_message_does_not_decrypt() {
    let scene = scene();
    let blob = scene.blob();
    let mut envelope = Envelope::decode(&blob).expect("envelope");
    let stranger = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    envelope.sender_identity = stranger
        .account
        .identity()
        .expect("identity")
        .public_key()
        .expect("key");
    assert!(matches!(
        scene.refusal(&envelope.encode()),
        BlobRefusal::Open(_)
    ));
}

#[test]
fn n1_bytes_that_are_no_envelope_are_dropped() {
    let scene = scene();
    for junk in [vec![], vec![0; 10], vec![1; 4000]] {
        assert!(matches!(
            scene.refusal(&junk),
            BlobRefusal::Envelope(_) | BlobRefusal::Open(_)
        ));
    }
}

#[test]
fn n2_an_identity_doc_of_another_account_is_refused() {
    let mut scene = scene();
    let stranger = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    scene.existing.identity_doc = stranger.identity_doc.clone();
    // The product refuses to seal a record that is not its account's; a sender
    // that does is what N2 is for.
    let blob = provision_unchecked(
        &scene.existing,
        &scene.new,
        &scene.nonce,
        vec![],
        &[],
        &scene.clock,
    )
    .blob;
    assert!(matches!(scene.refusal(&blob), BlobRefusal::IdentityDoc(_)));
}

#[test]
fn n2_a_header_whose_claim_is_not_the_senders_pq_key_hash_is_refused_at_the_identity_doc() {
    let scene = scene();
    let mut envelope = Envelope::decode(&scene.blob()).expect("envelope");
    // The same identity key with the claim of another account: the claimed
    // account is not the one the frame's `IdentityDoc` names.
    let other = mothers::account_keys_b().expect("account keys");
    envelope.sender_claim = ClaimedPqKeyHash::from_bytes(*other.pq_key_hash().as_bytes());
    assert_eq!(
        scene.refusal(&envelope.encode()),
        BlobRefusal::IdentityDoc(RecordError::WrongAccount)
    );
}

#[test]
fn n2_a_device_list_that_does_not_verify_under_the_senders_keys_is_refused() {
    let mut scene = scene();
    let stranger = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    scene.existing.device_list = stranger.device_list.clone();
    let blob = scene.blob();
    assert!(matches!(scene.refusal(&blob), BlobRefusal::DeviceList(_)));
}

#[test]
fn n2_a_device_list_that_revokes_the_sender_key_is_refused() {
    let mut scene = scene();
    scene.existing.device_list = scene.existing.device_list_revoking_this_device(2);
    let blob = scene.blob();
    assert_eq!(scene.refusal(&blob), BlobRefusal::SenderNotActive);
}

#[test]
fn n2_a_device_list_that_gives_the_senders_id_to_another_key_is_refused() {
    let mut scene = scene();
    let other_key = DeviceAuthKey::generate_for_tests().expect("device key");
    scene.existing.device_list = scene.existing.device_list_listing(&other_key, 2);
    let blob = scene.blob();
    assert!(matches!(scene.refusal(&blob), BlobRefusal::Open(_)));
}

#[test]
fn n3_a_payload_that_breaks_the_strict_reader_is_refused() {
    let scene = scene();
    let mut trailing = bare_payload(&scene.nonce, 0);
    trailing.push(0);
    let mut wrong_version = bare_payload(&scene.nonce, 0);
    wrong_version[0] = 2;
    let mut count_above_total = bare_payload(&scene.nonce, 0);
    // The last byte of the grant count: the empty correspondent count follows it.
    let length = count_above_total.len();
    count_above_total[length - 1 - 2] = 1;
    let truncated = bare_payload(&scene.nonce, 0)[..20].to_vec();
    for (payload, expected) in [
        (trailing, PayloadError::TrailingBytes),
        (wrong_version, PayloadError::UnknownVersion),
        (count_above_total, PayloadError::CountAboveTotal),
        (truncated, PayloadError::Truncated),
    ] {
        let blob = scene.payload_blob(&payload);
        assert_eq!(scene.refusal(&blob), BlobRefusal::Payload(expected));
    }
}

#[test]
fn an_accepted_provisioning_carries_the_accepted_correspondents_of_its_payload() {
    let scene = scene();
    let set = vec![[0x70; 32], [0x20; 32]];
    let sealed = seal_only(
        &scene.existing,
        &scene.new,
        &scene.nonce,
        vec![grant(1, b"public")],
        set,
        &scene.clock,
    );
    let accepted = scene.judge(&sealed.blob).expect("accepted");
    // Written in ascending order by the plan, read in the same order.
    assert_eq!(
        accepted.correspondents(),
        [[0x20; 32], [0x70; 32]].as_slice()
    );
}

#[test]
fn n3_a_correspondent_set_that_breaks_the_strict_reader_is_refused_before_the_seed_is_read() {
    let scene = scene();
    let own = *scene
        .existing
        .account
        .account_id()
        .expect("account id")
        .as_bytes();
    let with_section = |section: &[u8]| {
        let mut payload = bare_payload(&scene.nonce, 0);
        payload.truncate(payload.len() - 2);
        payload.extend_from_slice(section);
        payload
    };
    let section = |accounts: &[[u8; 32]]| {
        let mut bytes = u16::try_from(accounts.len())
            .expect("a count")
            .to_be_bytes()
            .to_vec();
        for account in accounts {
            bytes.extend_from_slice(account);
        }
        bytes
    };
    for (payload, expected) in [
        (
            with_section(&section(&[[2; 32], [1; 32]])),
            PayloadError::CorrespondentsNotAscending,
        ),
        (
            with_section(&section(&[own])),
            PayloadError::CorrespondentIsSender,
        ),
        (
            with_section(&u16::MAX.to_be_bytes()),
            PayloadError::TooManyCorrespondents,
        ),
    ] {
        let blob = scene.payload_blob(&payload);
        assert_eq!(scene.refusal(&blob), BlobRefusal::Payload(expected));
    }
}

#[test]
fn n4_a_provisioning_with_another_nonce_than_the_invitation_is_refused() {
    let scene = scene();
    let mut nonce = scene.nonce;
    nonce[LINKING_NONCE_BYTES - 1] ^= 1;
    let sealed = seal_only(
        &scene.existing,
        &scene.new,
        &nonce,
        vec![],
        Vec::new(),
        &scene.clock,
    );
    assert_eq!(scene.refusal(&sealed.blob), BlobRefusal::Nonce);
}

#[test]
fn n5_a_seed_of_another_account_than_the_sender_is_refused() {
    let scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let blob = seal_payload_with_seed_of(
        &scene.existing,
        &scene.new,
        &bare_payload(&scene.nonce, 0),
        &other.account,
        &scene.clock,
    );
    assert_eq!(scene.refusal(&blob), BlobRefusal::SeedNotTheSenders);
}

/// Gives `existing` the records of the account of its identity key with the
/// PQ key of another seed (the conflicting signer's mode (b), ADR 0012 section
/// 2.8): self-consistent, verified under its own account, which is not the
/// account of `existing`'s seed. Returns the verified keys of those records.
fn with_shared_classical_key_records(existing: &mut Existing) -> AccountKeys {
    let identity = existing.account.identity().expect("identity");
    let foreign_pq = mothers::seed_b()
        .expect("seed")
        .identity_pq()
        .expect("PQ key");
    let networks = network_ids(&[b"public".to_vec()]).expect("networks");
    let doc = RecordSigner::shared_classical_key_identity_doc_for_tests(
        &identity,
        &foreign_pq,
        1,
        networks,
    )
    .expect("doc");
    let account = account_of_doc(&doc).expect("the doc names an account");
    let verified = VerifiedIdentityDoc::verify(&doc, &account, None, None).expect("doc verifies");
    let mut devices = DeviceSet::new();
    let device_key = existing.device_public_key();
    devices
        .add(existing.account.device_id(), device_key)
        .expect("added");
    let list = RecordSigner::shared_classical_key_device_list_for_tests(
        &identity,
        &foreign_pq,
        1,
        &devices,
    )
    .expect("list");
    existing.verified_list =
        VerifiedDeviceList::verify(&list, verified.keys(), None).expect("list verifies");
    existing.identity_doc = doc;
    existing.device_list = list;
    let keys = verified.keys().clone();
    existing.doc = verified;
    keys
}

#[test]
fn a_provisioning_whose_envelope_claim_is_not_the_seeds_pq_key_hash_is_refused_with_seed_not_the_senders()
 {
    let mut scene = scene();
    let shared_key_account = with_shared_classical_key_records(&mut scene.existing);
    let seed_account = scene.existing.account.account_id().expect("account id");
    assert_ne!(shared_key_account.account_id(), &seed_account);
    // The frame, the binding and the header claim are those of the
    // shared-key account, so N1 to N4 pass; the payload carries the seed
    // whose identity key the sender holds, but whose PQ key is another one.
    let blob = seal_payload_as(
        &scene.existing,
        &shared_key_account,
        &scene.new,
        &bare_payload(&scene.nonce, 0),
        &scene.clock,
    );
    let envelope = Envelope::decode(&blob).expect("envelope");
    assert_eq!(
        envelope
            .sender_claim
            .claimed_account(&envelope.sender_identity),
        *shared_key_account.account_id()
    );
    assert_eq!(scene.refusal(&blob), BlobRefusal::SeedNotTheSenders);
}

/// `pigeon-crypto` checks the seed slot (its own tests write a slot that is
/// not a canonical seed); this crate maps each answer to its refusal.
#[test]
fn n5_each_answer_of_the_seed_slot_has_its_refusal() {
    assert_eq!(
        seed_refusal(ProvisioningError::SeedNotCanonical),
        BlobRefusal::Seed
    );
    assert_eq!(
        seed_refusal(ProvisioningError::SeedNotTheSenders),
        BlobRefusal::SeedNotTheSenders
    );
    assert_eq!(
        seed_refusal(ProvisioningError::Crypto(CryptoError::Internal)),
        BlobRefusal::Derivation(DerivationFailed)
    );
    assert_eq!(
        seed_refusal(ProvisioningError::SeedAlreadyWritten),
        BlobRefusal::Open(ProvisioningError::SeedAlreadyWritten)
    );
}

/// One complete read round (the answer was not full) on a fresh accumulator.
fn one_round(scene: &Scene, blobs: &[Vec<u8>]) -> Result<RoundOutcome, LinkingError> {
    ProvisioningRounds::default().add_round(&scene.new.identity, &scene.as_clock(), blobs, false)
}

fn accepted(outcome: Result<RoundOutcome, LinkingError>) -> AcceptedProvisioning {
    match outcome {
        Ok(RoundOutcome::Accepted(accepted)) => *accepted,
        Ok(RoundOutcome::Waiting) => panic!("the round kept waiting"),
        Ok(RoundOutcome::AnotherDeviceAnswered) => panic!("another device answered"),
        Err(error) => panic!("the round failed: {error}"),
    }
}

impl Scene {
    fn blob_of(&self, existing: &Existing) -> Vec<u8> {
        seal_only(
            existing,
            &self.new,
            &self.nonce,
            vec![],
            Vec::new(),
            &self.clock,
        )
        .blob
    }
}

#[test]
fn n2_a_grant_for_a_network_outside_the_frames_identity_doc_is_refused() {
    let scene = scene();
    let outside = vec![grant(1, b"elsewhere")];
    // The product filters this grant out; a sender that does not is
    // what N2 is for.
    let sealed = provision_unchecked(
        &scene.existing,
        &scene.new,
        &scene.nonce,
        outside,
        &[
            pigeon_proto::identity_records::NetworkId::new(b"elsewhere".to_vec())
                .expect("network id"),
        ],
        &scene.clock,
    );
    assert_eq!(
        scene.refusal(&sealed.blob),
        BlobRefusal::GrantNetworkNotInIdentityDoc
    );
}

#[test]
fn n2_a_binding_that_does_not_verify_for_the_temporary_responder_is_refused() {
    let scene = scene();
    let payload = bare_payload(&scene.nonce, 0);
    let (blob, _) = seal_payload_with_binding(
        &scene.existing,
        &scene.new,
        &payload,
        &scene.clock,
        |binding| binding[0] ^= 1,
    );
    assert!(matches!(
        scene.refusal(&blob),
        BlobRefusal::Open(ProvisioningError::Binding(_))
    ));
}

#[test]
fn n6_blobs_of_two_accounts_that_pass_n1_to_n5_end_the_invitation_and_accept_nothing() {
    let scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let blobs = [scene.blob(), scene.blob_of(&other)];
    assert!(matches!(
        one_round(&scene, &blobs),
        Ok(RoundOutcome::AnotherDeviceAnswered)
    ));
}

#[test]
fn n6_the_order_of_the_blobs_does_not_decide_which_account_counts() {
    let scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let blobs = [scene.blob_of(&other), scene.blob()];
    assert!(matches!(
        one_round(&scene, &blobs),
        Ok(RoundOutcome::AnotherDeviceAnswered)
    ));
}

#[test]
fn n6_several_blobs_of_one_account_count_as_one_and_the_first_is_used() {
    let scene = scene();
    let blobs = [scene.blob(), scene.blob()];
    let taken = accepted(one_round(&scene, &blobs));
    assert_eq!(
        taken.account_id_crypto(),
        &scene.existing.account.account_id().expect("id")
    );
}

#[test]
fn n6_blobs_that_fail_n1_to_n5_do_not_count_and_do_not_block_a_valid_one() {
    let scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let mut wrong_nonce = scene.nonce;
    wrong_nonce[0] ^= 0xFF;
    let junk = seal_only(
        &other,
        &scene.new,
        &wrong_nonce,
        vec![],
        Vec::new(),
        &scene.clock,
    )
    .blob;
    let blobs = [vec![0; 3], junk, scene.blob()];
    assert!(matches!(
        one_round(&scene, &blobs),
        Ok(RoundOutcome::Accepted(_))
    ));
}

#[test]
fn n6_a_round_without_a_valid_blob_keeps_waiting() {
    let scene = scene();
    assert!(matches!(
        one_round(&scene, &[vec![0; 3]]),
        Ok(RoundOutcome::Waiting)
    ));
    assert!(matches!(one_round(&scene, &[]), Ok(RoundOutcome::Waiting)));
}

#[test]
fn n6_two_accounts_read_in_two_rounds_end_the_invitation_and_accept_nothing() {
    let scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let mut rounds = ProvisioningRounds::default();
    let identity = &scene.new.identity;
    let clock = scene.as_clock();
    let first = rounds.add_round(identity, &clock, &[scene.blob()], true);
    assert!(
        matches!(first, Ok(RoundOutcome::Waiting)),
        "a full answer is not the end"
    );
    let second = rounds.add_round(identity, &clock, &[scene.blob_of(&other)], false);
    assert!(matches!(second, Ok(RoundOutcome::AnotherDeviceAnswered)));
    let after = rounds.add_round(identity, &clock, &[scene.blob()], false);
    assert!(
        matches!(after, Err(LinkingError::Ended)),
        "nothing is accepted afterwards"
    );
}

#[test]
fn n6_the_account_of_an_earlier_round_counts_whichever_account_came_later() {
    let scene = scene();
    let other = Existing::with_seed(OTHER_SEED, scene.clock.as_ref());
    let mut rounds = ProvisioningRounds::default();
    let identity = &scene.new.identity;
    let clock = scene.as_clock();
    let first = rounds.add_round(identity, &clock, &[scene.blob_of(&other)], true);
    assert!(matches!(first, Ok(RoundOutcome::Waiting)));
    let second = rounds.add_round(identity, &clock, &[scene.blob()], false);
    assert!(matches!(second, Ok(RoundOutcome::AnotherDeviceAnswered)));
}

#[test]
fn n6_a_provisioning_is_accepted_only_when_the_last_answer_was_not_full() {
    let scene = scene();
    let mut rounds = ProvisioningRounds::default();
    let identity = &scene.new.identity;
    let clock = scene.as_clock();
    let full = rounds.add_round(identity, &clock, &[scene.blob()], true);
    assert!(matches!(full, Ok(RoundOutcome::Waiting)));
    let next = rounds.add_round(identity, &clock, &[], false);
    assert!(matches!(next, Ok(RoundOutcome::Accepted(_))));
}

#[test]
fn n6_a_replay_of_the_same_account_in_a_later_round_is_not_a_second_account() {
    let scene = scene();
    let mut rounds = ProvisioningRounds::default();
    let identity = &scene.new.identity;
    let clock = scene.as_clock();
    let first = rounds.add_round(identity, &clock, &[scene.blob()], true);
    assert!(matches!(first, Ok(RoundOutcome::Waiting)));
    let second = rounds.add_round(identity, &clock, &[scene.blob()], false);
    assert!(matches!(second, Ok(RoundOutcome::Accepted(_))));
}

/// A node serves the same bytes again in the next round (the mailbox still
/// holds them). The second open of that provisioning is refused as a replay and
/// skipped; the account the first round kept is the one accepted, and the
/// refusal never ends the invitation.
#[test]
fn n6_the_same_blob_served_again_in_a_later_round_keeps_the_first() {
    let scene = scene();
    let mut rounds = ProvisioningRounds::default();
    let identity = &scene.new.identity;
    let clock = scene.as_clock();
    let blob = scene.blob();
    let first = rounds.add_round(identity, &clock, std::slice::from_ref(&blob), true);
    assert!(matches!(first, Ok(RoundOutcome::Waiting)));

    let second = rounds.add_round(identity, &clock, &[blob], false);

    assert_eq!(
        accepted(second).account_id_crypto(),
        &scene.existing.account.account_id().expect("account id")
    );
}

/// The marker on `AcceptedProvisioning` is its own wipe: the seed and the
/// grants are wiped holders and the plaintext is the session's `Zeroizing`
/// buffer. The destructuring names every field and has no `..`, so a field
/// added later must be classified here.
#[test]
fn the_secret_fields_of_an_accepted_provisioning_are_wiped_holders() {
    /// The secret fields of `AcceptedProvisioning`.
    type ProvisioningSecrets = (
        Seed,
        Vec<ReceivedCarriedGrant>,
        Option<BoundProvisioning>,
        zeroize::Zeroizing<Vec<[u8; 32]>>,
    );
    const _: fn(AcceptedProvisioning) -> ProvisioningSecrets =
        |AcceptedProvisioning {
             bound,
             initiator: _,
             account_id: _,
             seed,
             grants,
             correspondents,
             total_grants: _,
             identity_doc_bytes: _,
             device_list_bytes: _,
             identity_doc: _,
             device_list: _,
         }| (seed, grants, bound, correspondents);
    assert_zeroize_on_drop::<Seed>();
    assert_zeroize_on_drop::<pigeon_crypto::write_grant::ReceivedWriteGrant>();
    assert_zeroize_on_drop::<zeroize::Zeroizing<Vec<[u8; 32]>>>();
}

#[test]
fn a_provisioning_record_that_does_not_verify_names_itself_and_leaves_its_cause_to_the_source() {
    use std::error::Error as _;

    let cause = pigeon_crypto::error::RecordError::InvalidKey;
    let cases = [
        (
            BlobRefusal::IdentityDoc(cause),
            "the identity document of the provisioning does not verify",
        ),
        (
            BlobRefusal::DeviceList(cause),
            "the device list of the provisioning does not verify",
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
        assert_eq!(
            error.source().map(ToString::to_string),
            Some(cause.to_string()),
            "{text}"
        );
    }
}
