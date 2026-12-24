// SPDX-License-Identifier: AGPL-3.0-only
//! The seen-base-key rule on real libsignal sessions (ADR 0011 section 2.6,
//! "Replay and delivery order"): which replays the held record catches, which
//! only the port catches, that the port is asked exactly when libsignal starts
//! a new state, and that a port that cannot answer fails the open. Real seeds,
//! prekeys, bindings and PQXDH; the ports are lists the test fills, as the
//! sdk's store answers after its commits.

use super::*;
use crate::framing;
use crate::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use crate::identity_records::linking_bundle::temporary::{TemporaryIdentity, sign_linking_bundle};
use crate::mothers::doubles::MemorySeen;
use crate::random::AbortingRng;
use crate::registration_id::RegistrationId;
use crate::session::Session;
use crate::session::binding::{BindingError, SessionBinding};
use crate::session::first_message::{BoundFirstMessage, ReceiverDevice, UnboundFirstMessage};
use crate::session::fixture::{
    Party, Published, SEED_A, SEED_B, binding_of, clock, receive_first, record_bytes,
};
use crate::session::linking::error::ProvisioningError;
use crate::session::linking::initiator::ProvisioningSession;
use crate::session::linking::plaintext::ProvisioningPlaintext;
use crate::session::linking::responder::UnboundProvisioning;
use pigeon_keys::error::PublicKeyError;
use pigeon_keys::message::SignalPreKeyMessage;
use pigeon_keys::test_support::real_curve_public_key;

/// States a libsignal session record keeps besides the current one
/// (`ARCHIVED_STATES_MAX_LENGTH`, `rust/protocol/src/consts.rs` of the pinned
/// libsignal b2a5c30): the 41st newer state pushes the oldest one out.
const ARCHIVED_STATES: usize = 40;

/// A port that cannot be read: every lookup fails with `error`.
struct UnreadableSeenSet {
    error: CryptoError,
}

impl SeenBaseKeys for UnreadableSeenSet {
    fn contains(&self, _base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        Err(self.error)
    }
}

/// Bob's published prekeys with no one-time prekey handed out: the first
/// messages of these tests name none (ADR 0014 section 2.6, "Without a
/// one-time prekey"), the case only the seen set protects.
fn published_without_one_time_prekey(bob: &Party) -> Published {
    let mut published = bob.publish();
    published.one_time = None;
    published
}

/// Bob accepted Alice's first message `first` (its base key committed to his
/// seen set, its session held) and then `newer` more states of Alice's device,
/// each bound on his held record and committed the same way.
struct Accepted {
    alice: Party,
    bob: Party,
    published: Published,
    first: Vec<u8>,
    first_state: SeenBaseKey,
    held: Vec<Session>,
}

fn accepted_then(newer: usize) -> Accepted {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let published = published_without_one_time_prekey(&bob);
    let mut start = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut start, b"once");
    let bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    let first_state = commit(&bob, &bound);
    let mut held = vec![bound.session];
    for _ in 0..newer {
        let mut newer_start = alice.initiate(&bob, &published, clock());
        let message = alice.send_first(&mut newer_start, b"newer");
        let bound = receive_first(&bob, &published.private, &alice, &held, &message).unwrap();
        commit(&bob, &bound);
        held = vec![bound.session];
    }
    Accepted {
        alice,
        bob,
        published,
        first,
        first_state,
        held,
    }
}

/// What the caller's commit stores for a bound first message: its fresh state.
fn commit(receiver: &Party, bound: &BoundFirstMessage) -> SeenBaseKey {
    let fresh = bound.fresh_state.expect("the message started a new state");
    receiver.seen.commit(fresh);
    fresh
}

/// Bob opens `ciphertext` from Alice on his held record, asking `seen`.
fn open_at_bob<'a>(
    accepted: &'a Accepted,
    seen: &'a dyn SeenBaseKeys,
    ciphertext: &[u8],
) -> Result<UnboundFirstMessage<'a>, CryptoError> {
    let receiver = ReceiverDevice::new(
        &accepted.bob.identity,
        &accepted.bob.keys,
        accepted.bob.device_key.public_key().unwrap(),
        &accepted.published.private,
        seen,
    )
    .unwrap();
    UnboundFirstMessage::open(
        receiver,
        &accepted.alice.held_sender(),
        &accepted.held,
        ciphertext,
        clock(),
    )
}

/// The base key a framed first message carries, in its 33-byte encoding.
fn wire_base_key(ciphertext: &[u8]) -> Vec<u8> {
    SignalPreKeyMessage::of(framing::unframe(ciphertext).unwrap())
        .expect("a first message")
        .wire_base_key()
}

// What a bound first message reports.

#[test]
fn a_new_state_reports_its_base_key_with_the_prekey_pair_it_used() {
    let accepted = accepted_then(0);
    let fresh = accepted.first_state;
    let private = &accepted.published.private;
    assert_eq!(fresh.signed_prekey_id(), u32::from(private.signed.id()));
    assert_eq!(fresh.kyber_prekey_id(), u32::from(private.kyber.id()));
    assert_eq!(fresh.base_key().to_vec(), wire_base_key(&accepted.first));
    assert_eq!(accepted.bob.seen.asks(), 1, "one new state, one lookup");
}

// T1 is `first_message::tests::a_replayed_first_message_changes_no_stored_record`
// (the held state refuses the replay); the boundary of that refusal is next.

#[test]
fn a_replay_while_its_state_is_still_archived_is_refused_without_asking_the_port() {
    let accepted = accepted_then(ARCHIVED_STATES);
    let nothing_seen = MemorySeen::default();
    let record_before = record_bytes(&accepted.held[0]);
    let refused = open_at_bob(&accepted, &nothing_seen, &accepted.first);
    assert_eq!(refused.err(), Some(CryptoError::DuplicateMessage));
    assert_eq!(nothing_seen.asks(), 0, "the held record refused it");
    assert_eq!(record_bytes(&accepted.held[0]), record_before);
}

#[test]
fn a_replay_after_its_state_left_the_archived_states_is_refused_by_the_seen_set() {
    let accepted = accepted_then(ARCHIVED_STATES + 1);
    let record_before = record_bytes(&accepted.held[0]);
    let prekeys_before = accepted.published.private.one_time_prekey_ids();
    let asks_before = accepted.bob.seen.asks();
    let refused = open_at_bob(&accepted, &accepted.bob.seen, &accepted.first);
    assert_eq!(refused.err(), Some(CryptoError::DuplicateMessage));
    assert_eq!(
        accepted.bob.seen.asks(),
        asks_before + 1,
        "the port refused it"
    );
    assert_eq!(record_bytes(&accepted.held[0]), record_before);
    assert_eq!(
        accepted.published.private.one_time_prekey_ids(),
        prekeys_before
    );
}

/// The negative control of the test above: the state really left the record,
/// so without the seen set the replay opens, binds and starts a new state.
#[test]
fn the_same_replay_opens_when_the_port_has_not_seen_it_and_reports_a_fresh_state() {
    let accepted = accepted_then(ARCHIVED_STATES + 1);
    let nothing_seen = MemorySeen::default();
    let unbound = open_at_bob(&accepted, &nothing_seen, &accepted.first).unwrap();
    let binding = binding_of(&unbound);
    let bound = unbound.bind(&accepted.alice.peer(), &binding).unwrap();
    assert_eq!(&bound.plaintext[64..], b"once");
    assert_eq!(bound.fresh_state, Some(accepted.first_state));
    assert_eq!(nothing_seen.asks(), 1);
}

#[test]
fn a_replay_after_its_record_was_lost_is_refused_by_the_seen_set() {
    let accepted = accepted_then(0);
    let no_record = Vec::new();
    let refused = UnboundFirstMessage::open(
        accepted.bob.receiver(&accepted.published.private),
        &accepted.alice.held_sender(),
        &no_record,
        &accepted.first,
        clock(),
    );
    assert_eq!(refused.err(), Some(CryptoError::DuplicateMessage));
}

/// The key a session names is that of the state it seals on: the seal does not change it, the
/// receiver of the first message finds the same key, and a new state has another one.
#[test]
fn the_current_base_key_is_the_one_the_receiver_of_the_first_message_finds() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let published = published_without_one_time_prekey(&bob);
    let mut start = alice.initiate(&bob, &published, clock());
    let before = start.current_base_key().unwrap();

    let first = alice.send_first(&mut start, b"first");

    assert_eq!(start.current_base_key().unwrap(), before);
    let bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    let fresh = bound.fresh_state.expect("the message started a new state");
    assert_eq!(fresh.base_key(), &before);
    start
        .start_new_state(
            &alice.identity,
            &alice.keys,
            alice.device_id,
            &bob.contact,
            &published.bundle,
            None,
        )
        .unwrap();
    assert_ne!(start.current_base_key().unwrap(), before);
}

// When the port is asked.

#[test]
fn a_continuation_first_message_reports_no_fresh_state_and_never_asks_the_port() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let published = published_without_one_time_prekey(&bob);
    let mut start = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut start, b"one");
    // Sent before any reply: the same state and base key, a second message.
    let second = alice.send_first(&mut start, b"two");
    let bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first).unwrap();
    commit(&bob, &bound);
    let held = vec![bound.session];

    // A port that fails every lookup: the open succeeds only if it never asks.
    let unreadable = UnreadableSeenSet {
        error: CryptoError::SessionStoreFailed,
    };
    let receiver = ReceiverDevice::new(
        &bob.identity,
        &bob.keys,
        bob.device_key.public_key().unwrap(),
        &published.private,
        &unreadable,
    )
    .unwrap();
    let unbound =
        UnboundFirstMessage::open(receiver, &alice.held_sender(), &held, &second, clock()).unwrap();
    let binding = binding_of(&unbound);
    let continued = unbound.bind(&alice.peer(), &binding).unwrap();
    assert_eq!(&continued.plaintext[64..], b"two");
    assert_eq!(continued.fresh_state, None);
}

#[test]
fn a_seen_lookup_that_fails_fails_the_open() {
    let (alice, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let published = bob.publish();
    let mut start = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut start, b"one");
    let prekeys_before = published.private.one_time_prekey_ids();
    let unreadable = UnreadableSeenSet {
        error: CryptoError::SessionStoreFailed,
    };
    let receiver = ReceiverDevice::new(
        &bob.identity,
        &bob.keys,
        bob.device_key.public_key().unwrap(),
        &published.private,
        &unreadable,
    )
    .unwrap();
    let held = Vec::new();
    let refused = UnboundFirstMessage::open(receiver, &alice.held_sender(), &held, &first, clock());
    assert_eq!(refused.err(), Some(CryptoError::SessionStoreFailed));
    assert_eq!(published.private.one_time_prekey_ids(), prekeys_before);
}

/// The second open of `bind` (the attached list changed the holder) asks the
/// port again: a copy of the same message committed between `open` and `bind`
/// makes it a replay.
#[test]
fn the_bind_reopen_also_refuses_a_seen_base_key() {
    let (old_holder, bob) = (Party::of(SEED_A, 1), Party::of(SEED_B, 2));
    let new_holder = Party::of(SEED_A, 1);
    let published = published_without_one_time_prekey(&bob);
    let mut old_state = old_holder.initiate(&bob, &published, clock());
    let first = old_holder.send_first(&mut old_state, b"one");
    let held = vec![
        receive_first(&bob, &published.private, &old_holder, &Vec::new(), &first)
            .unwrap()
            .session,
    ];
    let mut new_state = new_holder.initiate(&bob, &published, clock());
    let second = new_holder.send_first(&mut new_state, b"two");

    let unbound = UnboundFirstMessage::open(
        bob.receiver(&published.private),
        &old_holder.held_sender(),
        &held,
        &second,
        clock(),
    )
    .unwrap();
    assert_eq!(bob.seen.asks(), 2, "the first message and this open asked");
    // Another copy of `second` is bound and committed in the meantime.
    let other_copy =
        receive_first(&bob, &published.private, &new_holder, &Vec::new(), &second).unwrap();
    commit(&bob, &other_copy);
    let binding = binding_of(&unbound);
    assert_eq!(
        unbound.bind(&new_holder.peer(), &binding).err(),
        Some(BindingError::Crypto(CryptoError::DuplicateMessage))
    );
}

// The check of the `mark` call itself.

/// A fresh check over `seen`, holding the one prekey pair (3, 4).
fn check_over(seen: &dyn SeenBaseKeys) -> SeenCheck<'_> {
    SeenCheck {
        seen,
        held_pairs: vec![(3, 4)],
        marked: None,
        refusal: None,
    }
}

#[test]
fn the_check_accepts_and_keeps_a_key_the_port_has_not_seen() {
    let seen = MemorySeen::default();
    let mut check = check_over(&seen);
    let base_key = real_curve_public_key(&mut AbortingRng).expect("a real key");
    assert!(check.accept(3, 4, Ok(base_key)));
    assert_eq!(
        check.marked(),
        Some(SeenBaseKey::of_marked(3, 4, &base_key))
    );
    assert_eq!(check.take_refusal(), None);
    assert_eq!(seen.asks(), 1);
}

#[test]
fn the_check_refuses_a_seen_key_and_reports_it_once() {
    let seen = MemorySeen::default();
    let base_key = real_curve_public_key(&mut AbortingRng).expect("a real key");
    seen.commit(SeenBaseKey::of_marked(3, 4, &base_key));
    let mut check = check_over(&seen);
    assert!(!check.accept(3, 4, Ok(base_key)));
    assert_eq!(check.marked(), None);
    assert_eq!(check.take_refusal(), Some(CryptoError::DuplicateMessage));
    assert_eq!(check.take_refusal(), None);
}

#[test]
fn the_same_base_key_with_another_prekey_pair_is_not_seen() {
    let seen = MemorySeen::default();
    let base_key = real_curve_public_key(&mut AbortingRng).expect("a real key");
    seen.commit(SeenBaseKey::of_marked(3 ^ 1, 4, &base_key));
    seen.commit(SeenBaseKey::of_marked(3, 4 ^ 1, &base_key));
    let mut check = check_over(&seen);
    assert!(check.accept(3, 4, Ok(base_key)));
}

#[test]
fn the_check_refuses_a_base_key_that_is_not_canonical_before_the_lookup() {
    let seen = MemorySeen::default();
    let mut check = check_over(&seen);
    assert!(!check.accept(3, 4, Err(PublicKeyError::NotCanonical)));
    assert_eq!(check.take_refusal(), Some(CryptoError::MalformedMessage));
    assert_eq!(seen.asks(), 0);
}

#[test]
fn the_check_fails_with_the_error_of_a_port_that_cannot_answer() {
    let unreadable = UnreadableSeenSet {
        error: CryptoError::SessionStoreFailed,
    };
    let mut check = check_over(&unreadable);
    assert!(!check.accept(
        3,
        4,
        Ok(real_curve_public_key(&mut AbortingRng).expect("a real key"))
    ));
    assert_eq!(check.marked(), None);
    assert_eq!(check.take_refusal(), Some(CryptoError::SessionStoreFailed));
}

// The temporary linking identity's own set (ADR 0025 section 2.8.1).

#[test]
fn a_provisioning_bound_once_is_refused_when_it_is_opened_again() {
    let existing = Party::of(SEED_A, 1);
    let temporary = TemporaryIdentity::generate(clock().as_ref()).unwrap();
    let bundle = sign_linking_bundle(&temporary, 1_700_000_000_000).unwrap();
    let target = VerifiedLinkingTarget::from_verified_bundle(&bundle).unwrap();
    let mut session = ProvisioningSession::start(
        &existing.identity,
        &existing.keys,
        existing.device_id,
        RegistrationId::generate(),
        &target,
        clock(),
    )
    .unwrap();
    let pending = session.bind(&existing.device_key, &existing.list).unwrap();
    let mut plaintext = ProvisioningPlaintext::new(64).unwrap();
    plaintext
        .extend_from_slice(pending.binding().as_bytes())
        .unwrap();
    let ciphertext = pending.seal(plaintext).unwrap();

    let unbound = open_provisioning(&temporary, &existing, &ciphertext).unwrap();
    let binding = SessionBinding::from_bytes(&unbound.untrusted_frame()[..64]).unwrap();
    // Opened twice before a bind: nothing was bound yet, both open.
    assert!(open_provisioning(&temporary, &existing, &ciphertext).is_ok());
    assert!(unbound.bind(&existing.peer(), &binding).is_ok());
    assert!(matches!(
        open_provisioning(&temporary, &existing, &ciphertext).err(),
        Some(ProvisioningError::Crypto(CryptoError::DuplicateMessage))
    ));
}

fn open_provisioning<'a>(
    temporary: &'a TemporaryIdentity,
    existing: &Party,
    ciphertext: &[u8],
) -> Result<UnboundProvisioning<'a>, ProvisioningError> {
    UnboundProvisioning::open(
        temporary,
        &existing.public(),
        &existing.claim(),
        existing.device_id,
        ciphertext,
        clock(),
    )
}

#[test]
fn the_test_key_of_a_number_is_reproducible_and_keeps_the_two_ids() {
    let first = SeenBaseKey::for_tests(7, 9, 5).unwrap();
    assert_eq!(first, SeenBaseKey::for_tests(7, 9, 5).unwrap());
    assert_eq!((first.signed_prekey_id(), first.kyber_prekey_id()), (7, 9));
    let other_pair = SeenBaseKey::for_tests(8, 10, 5).unwrap();
    assert_eq!(first.base_key(), other_pair.base_key());
    assert_eq!(
        (other_pair.signed_prekey_id(), other_pair.kyber_prekey_id()),
        (8, 10)
    );
}

#[test]
fn the_test_keys_of_the_numbers_0_to_1023_are_distinct_and_canonical() {
    let mut seen = std::collections::HashSet::new();
    for number in 0..1_024 {
        let key = SeenBaseKey::for_tests(1, 2, number).unwrap();
        assert!(
            CurvePublicKey::from_serialized(key.base_key()).is_ok(),
            "number {number} is canonical"
        );
        assert!(seen.insert(*key.base_key()), "number {number} is new");
    }
    assert_eq!(seen.len(), 1_024);
}
