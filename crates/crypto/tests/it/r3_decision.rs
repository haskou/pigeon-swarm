// SPDX-License-Identifier: AGPL-3.0-only
//! Rule R3 (ADR 0011 section 2.6.5): `SendReadyConfirmation::decide` confirms
//! the remote device of a bound session only from the list a node served for
//! this send, and `Session::confirm_send_ready` spends the confirmation. Real
//! keys, real signatures, real sessions. The cases R3-01 to R3-12 of rule R3
//! are named in the test names.
//!
//! From R3-15 on, the rule over every answer of one rotation
//! (`SendReadyConfirmation::decide_answers` on a `FetchedAnswers`, ADR 0025
//! section 9.7): a fork in any answer blocks the confirmation, a revocation in
//! any answer names another holder, junk blocks nothing, and the one-answer
//! form is the same rule on a set of one.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::device_list::reload::StoredReloadState;
use pigeon_crypto::identity_records::device_list::{DeviceSet, VerifiedDeviceList};
use pigeon_crypto::identity_records::fetched::{AskedNodes, FetchedAnswers, FetchedDeviceList};
use pigeon_crypto::mothers::Account;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::peer::SessionPeer;
use pigeon_crypto::session::provenance::SessionProvenance;
use pigeon_crypto::session::record::SessionRecordError;
use pigeon_crypto::session::send_ready::{R3Outcome, SendReadyConfirmation};
use pigeon_crypto::work_count::{self, NO_WORK};
use pigeon_directory_charter::DirectoryCharter;
use pigeon_proto::identity_records::RecordEncodingError;

use crate::support::{self, Peer, SEED_V1, SEED_V2};

/// One entry of a list: the id, the key and whether it is revoked.
type Entry = (u8, DeviceAuthPublicKey, bool);

/// Alice's account (the signer of every list) with her device 1, which every
/// list lists as active, and what the cases need around it.
struct Scene {
    signer: Account,
    alice: Peer,
}

impl Scene {
    fn new() -> Self {
        Self {
            signer: Account::of(SEED_V1),
            alice: Peer::of(SEED_V1, 1),
        }
    }

    /// The device of `alice` as an entry of every list.
    fn alice_entry(&self) -> Entry {
        (1, self.alice.device_key.public_key().unwrap(), false)
    }

    /// The signed list of `version` with the device of `alice` and `others`.
    fn list(&self, version: u64, others: &[Entry]) -> Vec<u8> {
        let mut entries = vec![self.alice_entry()];
        entries.extend_from_slice(others);
        self.list_of(version, &entries)
    }

    /// The signed list of `version` with exactly `entries`.
    fn list_of(&self, version: u64, entries: &[Entry]) -> Vec<u8> {
        self.signer
            .signer()
            .device_list_for_tests(version, &support::set_of(entries))
            .unwrap()
    }

    fn verified(&self, bytes: &[u8]) -> VerifiedDeviceList {
        VerifiedDeviceList::verify(bytes, self.signer.keys(), None).unwrap()
    }

    /// Decides for `record` with `fetched` against the list `held_bytes`, the
    /// state made from it.
    fn decide(
        &self,
        fetched_bytes: &[u8],
        held_bytes: &[u8],
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        let held = self.verified(held_bytes);
        let state = held.reload_state(&held).unwrap();
        self.decide_with(fetched_bytes, &held, held_bytes, &state, record)
    }

    fn decide_with(
        &self,
        fetched_bytes: &[u8],
        held: &VerifiedDeviceList,
        held_bytes: &[u8],
        state: &StoredReloadState,
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        let fetched = fetched_from(self.signer.keys().account_id(), fetched_bytes);
        SendReadyConfirmation::decide(
            &fetched,
            held,
            held_bytes,
            state,
            self.signer.keys(),
            record,
        )
    }

    /// The answers `lists` of one rotation for this account, in the order
    /// asked.
    fn answers(&self, lists: &[&[u8]], asked: AskedNodes) -> FetchedAnswers {
        let account = self.signer.keys().account_id();
        let fetched = lists
            .iter()
            .map(|bytes| fetched_from(account, bytes))
            .collect();
        FetchedAnswers::from_node(account, fetched, asked, &DirectoryCharter::mint())
            .expect("one account")
    }

    /// Decides over every answer of `lists` (every node asked) for `record`
    /// against the list `held_bytes`, the state made from it.
    fn decide_set(
        &self,
        lists: &[&[u8]],
        held_bytes: &[u8],
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        self.decide_answers(&self.answers(lists, AskedNodes::Every), held_bytes, record)
    }

    fn decide_answers(
        &self,
        answers: &FetchedAnswers,
        held_bytes: &[u8],
        record: &SessionPeer,
    ) -> Result<R3Outcome, RecordError> {
        let held = self.verified(held_bytes);
        let state = held.reload_state(&held).unwrap();
        SendReadyConfirmation::decide_answers(
            answers,
            &held,
            held_bytes,
            &state,
            self.signer.keys(),
            record,
        )
    }
}

/// What an outcome says, without the confirmation it may carry: the two
/// forms of the rule are compared on it.
fn verdict(outcome: &Result<R3Outcome, RecordError>) -> String {
    match outcome {
        Ok(R3Outcome::Confirmed(_)) => "confirmed".to_owned(),
        Ok(R3Outcome::AnotherHolder) => "another holder".to_owned(),
        Ok(R3Outcome::NotConfirmed) => "not confirmed".to_owned(),
        Err(error) => format!("error {error:?}"),
    }
}

/// `bytes` with one byte inside the signature flipped: the record stays
/// readable and its signature breaks (the tail of a list is its format field).
fn with_a_broken_signature(bytes: &[u8]) -> Vec<u8> {
    let mut forged = bytes.to_vec();
    let inside_signature = forged.len() - 8;
    forged[inside_signature] ^= 1;
    forged
}

fn fetched_from(account: &AccountId, bytes: &[u8]) -> FetchedDeviceList {
    FetchedDeviceList::from_node(account, bytes.to_vec(), &DirectoryCharter::mint())
}

fn a_new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// The device 1 of `scene.alice` as the peer of a session.
fn alice_peer(scene: &Scene) -> SessionPeer {
    scene.alice.peer()
}

fn confirmed(outcome: Result<R3Outcome, RecordError>) -> SendReadyConfirmation {
    match outcome.expect("decides") {
        R3Outcome::Confirmed(confirmation) => confirmation,
        other => panic!("expected a confirmation, got {other:?}"),
    }
}

/// Bob holds the session `bind` made from the first message of the device 1 of
/// Alice's account (`0x01`); the scene is that device's account.
fn bob_bound_to_alice() -> (Scene, Session) {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let (_, at_bob, _) = alice.first_exchange(&bob, &published, b"hello");
    let scene = Scene {
        signer: Account::of(SEED_V1),
        alice,
    };
    (scene, at_bob)
}

#[test]
fn r3_01_a_newer_fetched_list_with_the_record_as_active_holder_confirms() {
    let (scene, mut at_bob) = bob_bound_to_alice();
    let held = scene.list(1, &[]);
    let fetched = scene.list(2, &[(2, a_new_key(), false)]);
    let confirmation = confirmed(scene.decide(&fetched, &held, &alice_peer(&scene)));

    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
    at_bob.confirm_send_ready(confirmation).expect("confirms");
    assert_eq!(at_bob.provenance(), SessionProvenance::SendReady);
}

#[test]
fn r3_02_fetched_bytes_equal_to_the_held_bytes_confirm() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let outcome = scene.decide(&held, &held, &alice_peer(&scene));
    assert!(
        matches!(outcome, Ok(R3Outcome::Confirmed(_))),
        "{outcome:?}"
    );
}

#[test]
fn r3_03_another_list_of_the_held_version_does_not_confirm() {
    let scene = Scene::new();
    let key = a_new_key();
    let held = scene.list(1, &[(2, key, false)]);
    // A fork that teaches nothing, and a fork that revokes the held device 2:
    // neither became the newest the verifier holds.
    let quiet_fork = scene.list(1, &[(3, a_new_key(), false)]);
    let revoking = scene.list(1, &[(2, key, true)]);
    for fork in [quiet_fork, revoking] {
        assert_ne!(fork, held);
        assert!(matches!(
            scene.decide(&fork, &held, &alice_peer(&scene)),
            Ok(R3Outcome::NotConfirmed)
        ));
    }
}

#[test]
fn r3_04_an_older_fetched_list_does_not_confirm() {
    let scene = Scene::new();
    let older = scene.list(1, &[]);
    let held = scene.list(2, &[(2, a_new_key(), false)]);
    assert!(matches!(
        scene.decide(&older, &held, &alice_peer(&scene)),
        Ok(R3Outcome::NotConfirmed)
    ));
}

#[test]
fn r3_05_a_fetched_list_that_revokes_the_record_key_names_another_holder() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let (_, key, _) = scene.alice_entry();
    let fetched = scene.list_of(2, &[(1, key, true), (2, a_new_key(), false)]);
    assert!(matches!(
        scene.decide(&fetched, &held, &alice_peer(&scene)),
        Ok(R3Outcome::AnotherHolder)
    ));
}

#[test]
fn r3_06_an_id_held_by_another_key_names_another_holder() {
    let scene = Scene::new();
    let device_two = Peer::of(SEED_V1, 2);
    // The list gives the id 2 to a key that is not the record's.
    let held = scene.list(1, &[(2, a_new_key(), false)]);
    assert!(matches!(
        scene.decide(&held, &held, &device_two.peer()),
        Ok(R3Outcome::AnotherHolder)
    ));
    // The control: the key the record names, listed under its id, confirms.
    let own = scene.list(
        1,
        &[(2, device_two.device_key.public_key().unwrap(), false)],
    );
    assert!(matches!(
        scene.decide(&own, &own, &device_two.peer()),
        Ok(R3Outcome::Confirmed(_))
    ));
}

#[test]
fn r3_07_fetched_bytes_that_do_not_verify_make_no_confirmation() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let mut forged = scene.list(2, &[(2, a_new_key(), false)]);
    // The tail of the record is its format field: a byte inside the signature
    // that precedes it keeps the record readable and breaks the signature.
    let inside_signature = forged.len() - 8;
    forged[inside_signature] ^= 1;
    assert_eq!(
        scene.decide(&forged, &held, &alice_peer(&scene)).err(),
        Some(RecordError::InvalidSignature),
        "a flipped signature byte"
    );
    assert_eq!(
        scene.decide(&[], &held, &alice_peer(&scene)).err(),
        Some(RecordError::Encoding(RecordEncodingError::UnknownFormat(0))),
        "no bytes"
    );
    // The control: the unforged list of the same shape decides.
    let honest = scene.list(2, &[(2, a_new_key(), false)]);
    assert!(scene.decide(&honest, &held, &alice_peer(&scene)).is_ok());
}

/// The held bytes of a caller are the fetched bytes, not the bytes `held` was
/// made from: the list of the first message must not confirm itself.
#[test]
fn r3_13_fetched_bytes_passed_as_the_held_bytes_do_not_confirm_a_revoked_device() {
    let scene = Scene::new();
    let held_bytes = scene.list(1, &[]);
    let held = scene.verified(&held_bytes);
    let state = held.reload_state(&held).unwrap();
    let (_, key, _) = scene.alice_entry();
    let revoking = scene.list_of(2, &[(1, key, true), (2, a_new_key(), false)]);

    let misuse = scene.decide_with(&revoking, &held, &revoking, &state, &alice_peer(&scene));
    assert!(
        matches!(misuse, Ok(R3Outcome::NotConfirmed)),
        "the list at another version than held is no confirmation: {misuse:?}"
    );
    // The control: the honest call names the revoked key as another holder.
    assert!(matches!(
        scene.decide_with(&revoking, &held, &held_bytes, &state, &alice_peer(&scene)),
        Ok(R3Outcome::AnotherHolder)
    ));
}

#[test]
fn r3_14_a_flipped_byte_in_fetched_bytes_that_equal_the_held_bytes_is_refused() {
    let scene = Scene::new();
    let held_bytes = scene.list(1, &[]);
    let held = scene.verified(&held_bytes);
    let state = held.reload_state(&held).unwrap();
    let mut flipped = held_bytes.clone();
    let inside_signature = flipped.len() - 8;
    flipped[inside_signature] ^= 1;

    assert_eq!(
        scene
            .decide_with(&flipped, &held, &flipped, &state, &alice_peer(&scene))
            .err(),
        Some(RecordError::InvalidSignature)
    );
}

#[test]
fn r3_08_a_state_of_another_account_is_refused_before_any_work() {
    let scene = Scene::new();
    let held_bytes = scene.list(1, &[]);
    let held = scene.verified(&held_bytes);
    let bob = Account::of(SEED_V2);
    let other_bytes = bob
        .signer()
        .device_list_for_tests(1, &support::set_of(&[(1, a_new_key(), false)]))
        .unwrap();
    let other = VerifiedDeviceList::verify(&other_bytes, bob.keys(), None).unwrap();
    let foreign_state = other.reload_state(&other).unwrap();
    let fetched = scene.list(2, &[]);

    work_count::reset();
    let refused = scene.decide_with(
        &fetched,
        &held,
        &held_bytes,
        &foreign_state,
        &alice_peer(&scene),
    );
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
}

#[test]
fn r3_09_a_held_list_the_state_was_not_made_from_is_refused_before_any_work() {
    let scene = Scene::new();
    // The state holds the revoked device 2 of the version 2 list; the held
    // list passed in is the older one that has no such entry.
    let newer = scene.list_of(2, &[scene.alice_entry(), (2, a_new_key(), true)]);
    let state = {
        let newer = scene.verified(&newer);
        newer.reload_state(&newer).unwrap()
    };
    let older_bytes = scene.list(1, &[]);
    let older = scene.verified(&older_bytes);
    let fetched = scene.list(3, &[]);

    work_count::reset();
    let refused = scene.decide_with(&fetched, &older, &older_bytes, &state, &alice_peer(&scene));
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    assert_eq!(refused.err(), Some(RecordError::InvalidJoinState));
    // The control: the same state with the list it was made from decides.
    let held = scene.verified(&newer);
    assert!(
        scene
            .decide_with(&fetched, &held, &newer, &state, &alice_peer(&scene))
            .is_ok()
    );
}

#[test]
fn r3_10_a_fetched_list_of_another_account_is_refused_before_any_work() {
    let scene = Scene::new();
    let held_bytes = scene.list(1, &[]);
    let held = scene.verified(&held_bytes);
    let state = held.reload_state(&held).unwrap();
    let bob = Account::of(SEED_V2);
    let bobs = bob
        .signer()
        .device_list_for_tests(2, &support::set_of(&[(1, a_new_key(), false)]))
        .unwrap();
    let fetched = fetched_from(bob.keys().account_id(), &bobs);

    work_count::reset();
    let refused = SendReadyConfirmation::decide(
        &fetched,
        &held,
        &held_bytes,
        &state,
        scene.signer.keys(),
        &alice_peer(&scene),
    );
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
}

#[test]
fn r3_10b_keys_of_another_account_are_refused_before_any_work() {
    let scene = Scene::new();
    let held_bytes = scene.list(1, &[]);
    let held = scene.verified(&held_bytes);
    let state = held.reload_state(&held).unwrap();
    let fetched = fetched_from(scene.signer.keys().account_id(), &scene.list(2, &[]));
    let bob = Account::of(SEED_V2);

    work_count::reset();
    let refused = SendReadyConfirmation::decide(
        &fetched,
        &held,
        &held_bytes,
        &state,
        bob.keys(),
        &alice_peer(&scene),
    );
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
}

#[test]
fn r3_10c_a_record_of_another_account_is_refused_before_any_work() {
    let scene = Scene::new();
    let held_bytes = scene.list(1, &[]);
    let held = scene.verified(&held_bytes);
    let state = held.reload_state(&held).unwrap();
    let stranger = Peer::of(SEED_V2, 1);
    let fetched = scene.list(2, &[]);

    work_count::reset();
    let refused = scene.decide_with(&fetched, &held, &held_bytes, &state, &stranger.peer());
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
}

#[test]
fn r3_11_a_key_in_the_stored_revocations_is_never_active_again() {
    let scene = Scene::new();
    let second = Peer::of(SEED_V1, 2);
    let second_key = second.device_key.public_key().unwrap();
    // Held and fetched list the device 2 as active, but the stored state
    // revokes its key: the revocation wins over every list.
    let held_bytes = scene.list(1, &[(2, second_key, false)]);
    let held = scene.verified(&held_bytes);
    let state = support::stored_state(&held, &[], &[], &[(second.device_id, second_key)]).unwrap();
    let newer = scene.list(2, &[(2, second_key, false)]);
    for fetched in [&held_bytes, &newer] {
        let outcome = scene.decide_with(fetched, &held, &held_bytes, &state, &second.peer());
        assert!(
            matches!(outcome, Ok(R3Outcome::AnotherHolder)),
            "{outcome:?}"
        );
    }
    // The control: the key without that revocation confirms.
    let plain = held.reload_state(&held).unwrap();
    assert!(matches!(
        scene.decide_with(&newer, &held, &held_bytes, &plain, &second.peer()),
        Ok(R3Outcome::Confirmed(_))
    ));
}

#[test]
fn r3_12_the_confirmation_of_another_device_does_not_promote_the_session() {
    let (_, mut at_bob) = bob_bound_to_alice();
    let other_device = Peer::of(SEED_V1, 2);

    let refused = at_bob.confirm_send_ready(other_device.confirmation());

    assert_eq!(refused, Err(SessionRecordError::DeviceMismatch));
    assert_eq!(at_bob.provenance(), SessionProvenance::BoundNotConfirmed);
}

#[test]
fn a_set_the_helpers_build_lists_every_entry_it_is_given() {
    // Guards the scene itself: a helper that dropped an entry would turn the
    // refusals above into passes for the wrong reason.
    let scene = Scene::new();
    let key = a_new_key();
    let list = scene.verified(&scene.list(1, &[(2, key, false)]));
    let set: &DeviceSet = list.devices();
    assert_eq!(set.active().len(), 2);
    assert_eq!(set.active_key(Peer::of(SEED_V1, 2).device_id), Some(key));
}

#[test]
fn r3_15_a_list_not_newer_than_the_held_one_that_revokes_the_record_key_names_another_holder() {
    // A tombstone is final whatever the version that carries it (ADR 0011
    // section 2.6, merge list point 6): the stale step learns it, and the
    // record's key is then no active holder, whichever answer taught it.
    let scene = Scene::new();
    let (_, alice_key, _) = scene.alice_entry();
    let second = a_new_key();
    let held = scene.list(2, &[(2, second, false)]);
    let older_revoking = scene.list_of(1, &[(1, alice_key, true)]);
    let equal_revoking = scene.list_of(2, &[(1, alice_key, true), (2, second, false)]);
    for revoking in [&older_revoking, &equal_revoking] {
        let one_answer = scene.decide(revoking, &held, &alice_peer(&scene));
        assert!(
            matches!(one_answer, Ok(R3Outcome::AnotherHolder)),
            "one answer: {one_answer:?}"
        );
        let set = scene.decide_set(&[revoking], &held, &alice_peer(&scene));
        assert!(
            matches!(set, Ok(R3Outcome::AnotherHolder)),
            "a set of one: {set:?}"
        );
    }
    // The control: an older list that revokes another key confirms nothing
    // and names no other holder.
    let older_quiet = scene.list_of(1, &[scene.alice_entry(), (2, second, true)]);
    assert!(matches!(
        scene.decide(&older_quiet, &held, &alice_peer(&scene)),
        Ok(R3Outcome::NotConfirmed)
    ));
}

#[test]
fn r3_16_a_fork_of_the_held_list_in_any_answer_blocks_the_confirmation() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let fork = scene.list(1, &[(3, a_new_key(), false)]);
    assert_ne!(fork, held);
    for lists in [[&held, &fork], [&fork, &held]] {
        let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
        let outcome = scene.decide_set(&lists, &held, &alice_peer(&scene));
        assert!(
            matches!(outcome, Ok(R3Outcome::NotConfirmed)),
            "{outcome:?}"
        );
    }
    // The control: the held list served by every node confirms.
    assert!(matches!(
        scene.decide_set(&[&held, &held], &held, &alice_peer(&scene)),
        Ok(R3Outcome::Confirmed(_))
    ));
}

#[test]
fn r3_17_two_newer_answers_of_one_version_with_different_bytes_are_a_fork() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let newer = scene.list(2, &[(2, a_new_key(), false)]);
    let other_newer = scene.list(2, &[(3, a_new_key(), false)]);
    for lists in [[&newer, &other_newer], [&other_newer, &newer]] {
        let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
        let outcome = scene.decide_set(&lists, &held, &alice_peer(&scene));
        assert!(
            matches!(outcome, Ok(R3Outcome::NotConfirmed)),
            "{outcome:?}"
        );
    }
    // The control: one of them alone confirms.
    assert!(matches!(
        scene.decide_set(&[&newer], &held, &alice_peer(&scene)),
        Ok(R3Outcome::Confirmed(_))
    ));
}

#[test]
fn r3_18_an_older_answer_beside_the_held_or_a_newer_list_still_confirms() {
    let scene = Scene::new();
    let older = scene.list(1, &[]);
    let held = scene.list(2, &[(2, a_new_key(), false)]);
    let newer = scene.list(3, &[(3, a_new_key(), false)]);
    for lists in [
        [&older, &held],
        [&held, &older],
        [&older, &newer],
        [&newer, &older],
    ] {
        let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
        let outcome = scene.decide_set(&lists, &held, &alice_peer(&scene));
        assert!(
            matches!(outcome, Ok(R3Outcome::Confirmed(_))),
            "{outcome:?}"
        );
    }
    // The control: the older list alone confirms nothing.
    assert!(matches!(
        scene.decide_set(&[&older], &held, &alice_peer(&scene)),
        Ok(R3Outcome::NotConfirmed)
    ));
}

#[test]
fn r3_19_a_revocation_in_any_answer_names_another_holder_whatever_else_answered() {
    let scene = Scene::new();
    let (_, alice_key, _) = scene.alice_entry();
    let held = scene.list(1, &[]);
    let fork = scene.list(1, &[(3, a_new_key(), false)]);
    let revoking = scene.list_of(2, &[(1, alice_key, true), (2, a_new_key(), false)]);
    for lists in [
        [&held, &revoking],
        [&revoking, &held],
        [&fork, &revoking],
        [&revoking, &fork],
    ] {
        let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
        let outcome = scene.decide_set(&lists, &held, &alice_peer(&scene));
        assert!(
            matches!(outcome, Ok(R3Outcome::AnotherHolder)),
            "{outcome:?}"
        );
    }
}

#[test]
fn r3_20_an_empty_set_does_not_confirm() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let answers = scene.answers(&[], AskedNodes::Every);
    assert!(answers.is_empty());
    assert_eq!(answers.len(), 0);
    assert!(matches!(
        scene.decide_answers(&answers, &held, &alice_peer(&scene)),
        Ok(R3Outcome::NotConfirmed)
    ));
}

#[test]
fn r3_21_a_rotation_stopped_early_never_confirms() {
    let scene = Scene::new();
    let (_, alice_key, _) = scene.alice_entry();
    let held = scene.list(1, &[]);
    let stopped = scene.answers(&[&held], AskedNodes::StoppedEarly);
    assert_eq!(stopped.asked(), AskedNodes::StoppedEarly);
    assert!(matches!(
        scene.decide_answers(&stopped, &held, &alice_peer(&scene)),
        Ok(R3Outcome::NotConfirmed)
    ));
    // A revocation an early stop already read is still another holder.
    let revoking = scene.list_of(2, &[(1, alice_key, true), (2, a_new_key(), false)]);
    let stopped_revoking = scene.answers(&[&revoking], AskedNodes::StoppedEarly);
    assert!(matches!(
        scene.decide_answers(&stopped_revoking, &held, &alice_peer(&scene)),
        Ok(R3Outcome::AnotherHolder)
    ));
    // The control: the same answer with every node asked confirms.
    let every = scene.answers(&[&held], AskedNodes::Every);
    assert_eq!(every.asked(), AskedNodes::Every);
    assert!(matches!(
        scene.decide_answers(&every, &held, &alice_peer(&scene)),
        Ok(R3Outcome::Confirmed(_))
    ));
}

#[test]
fn r3_22_a_list_fetched_for_another_account_is_refused_when_the_set_is_made() {
    let scene = Scene::new();
    let alice_account = scene.signer.keys().account_id();
    let bob = Account::of(SEED_V2);
    let bobs = bob
        .signer()
        .device_list_for_tests(1, &support::set_of(&[(1, a_new_key(), false)]))
        .unwrap();
    let mixed = vec![
        fetched_from(alice_account, &scene.list(1, &[])),
        fetched_from(bob.keys().account_id(), &bobs),
    ];

    let refused = FetchedAnswers::from_node(
        alice_account,
        mixed,
        AskedNodes::Every,
        &DirectoryCharter::mint(),
    );
    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
    // The control: two lists of the one account make a set of two.
    let one_account = vec![
        fetched_from(alice_account, &scene.list(1, &[])),
        fetched_from(alice_account, &scene.list(2, &[])),
    ];
    let answers = FetchedAnswers::from_node(
        alice_account,
        one_account,
        AskedNodes::Every,
        &DirectoryCharter::mint(),
    )
    .expect("one account");
    assert_eq!(answers.len(), 2);
    assert_eq!(answers.account_id(), alice_account);
}

#[test]
fn r3_23_a_set_of_another_account_is_refused_before_any_work() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let bob = Account::of(SEED_V2);
    let bobs = bob
        .signer()
        .device_list_for_tests(2, &support::set_of(&[(1, a_new_key(), false)]))
        .unwrap();
    let bob_account = bob.keys().account_id();
    let answers = FetchedAnswers::from_node(
        bob_account,
        vec![fetched_from(bob_account, &bobs)],
        AskedNodes::Every,
        &DirectoryCharter::mint(),
    )
    .expect("one account");
    // The held list and its state are the caller's inputs, made before the
    // count: only the decision itself is counted.
    let verified = scene.verified(&held);
    let state = verified.reload_state(&verified).unwrap();
    let record = alice_peer(&scene);

    work_count::reset();
    let refused = SendReadyConfirmation::decide_answers(
        &answers,
        &verified,
        &held,
        &state,
        scene.signer.keys(),
        &record,
    );
    assert_eq!(work_count::take(), NO_WORK, "work before the refusal");
    assert_eq!(refused.err(), Some(RecordError::WrongAccount));
}

#[test]
fn r3_24_an_answer_that_fails_its_step_is_skipped_and_fails_the_set_only_when_alone() {
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let forged = with_a_broken_signature(&scene.list(2, &[(2, a_new_key(), false)]));
    for lists in [[&forged, &held], [&held, &forged]] {
        let lists: Vec<&[u8]> = lists.iter().map(|bytes| bytes.as_slice()).collect();
        let outcome = scene.decide_set(&lists, &held, &alice_peer(&scene));
        assert!(
            matches!(outcome, Ok(R3Outcome::Confirmed(_))),
            "junk beside the held list: {outcome:?}"
        );
    }
    // Every answer failed: the error of the first, as the one-answer form says.
    assert_eq!(
        scene
            .decide_set(&[&forged, &[]], &held, &alice_peer(&scene))
            .err(),
        Some(RecordError::InvalidSignature)
    );
}

#[test]
fn r3_25_a_list_of_the_held_version_whose_signature_fails_is_no_fork() {
    // The stale step reads a list that teaches nothing without checking a
    // signature; a fork blocks only once both its signatures verified, so a
    // node cannot block the reply with bytes the account never signed.
    let scene = Scene::new();
    let held = scene.list(1, &[]);
    let fork = scene.list(1, &[(3, a_new_key(), false)]);
    let unsigned_fork = with_a_broken_signature(&fork);
    let outcome = scene.decide_set(&[&unsigned_fork, &held], &held, &alice_peer(&scene));
    assert!(
        matches!(outcome, Ok(R3Outcome::Confirmed(_))),
        "{outcome:?}"
    );
    // The control: the signed fork blocks.
    assert!(matches!(
        scene.decide_set(&[&fork, &held], &held, &alice_peer(&scene)),
        Ok(R3Outcome::NotConfirmed)
    ));
}

#[test]
fn r3_26_the_one_answer_form_is_the_rule_on_a_set_of_one() {
    let scene = Scene::new();
    let (_, alice_key, _) = scene.alice_entry();
    let held = scene.list(2, &[(2, a_new_key(), false)]);
    let cases = [
        held.clone(),
        scene.list(3, &[(3, a_new_key(), false)]),
        scene.list(1, &[]),
        scene.list(2, &[(3, a_new_key(), false)]),
        scene.list_of(3, &[(1, alice_key, true), (2, a_new_key(), false)]),
        scene.list_of(1, &[(1, alice_key, true)]),
        with_a_broken_signature(&scene.list(3, &[])),
        Vec::new(),
    ];
    for answer in &cases {
        let one_answer = scene.decide(answer, &held, &alice_peer(&scene));
        let set_of_one = scene.decide_set(&[answer], &held, &alice_peer(&scene));
        assert_eq!(verdict(&one_answer), verdict(&set_of_one));
    }
}
