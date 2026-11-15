// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-481: decrypt-then-bind of a first message with the CB1 session
//! binding (ADR 0011 section 2.6), through the public API only. Real PQXDH
//! sessions, real device keys and signed device lists, no doubles. The rules
//! V1 to V5 and I1 to I4 are pinned one by one in the unit tests under
//! `src/session/`; this file proves that the public types are enough to do the
//! whole flow, and nothing else is.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::{BindingError, SessionBinding};
use pigeon_crypto::session::first_message::{ProvisionalSender, UnboundFirstMessage};
use support::{Peer, SEED_V1, SEED_V2, clock};

/// Length of the binding field at the start of core's frame.
const BINDING_BYTES: usize = 64;
/// The framing tag of a `SignalMessage` (`framing.rs`).
const TAG_SIGNAL_MESSAGE: u8 = 2;

/// Alice starts a session with Bob and seals the first message with its
/// binding, the way core builds the frame: binding field, then the payload.
fn first_message(alice: &Peer, session: &mut Session, payload: &[u8]) -> Vec<u8> {
    let pending = session
        .session_binding(&alice.device_key, &alice.list)
        .expect("a session started here binds");
    let mut frame = pending.binding().as_bytes().to_vec();
    frame.extend_from_slice(payload);
    pending.seal(&frame).expect("seals")
}

#[test]
fn the_whole_flow_through_the_public_api_ends_in_a_two_way_session() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let first = first_message(&alice, &mut at_alice, b"hello bob");

    let held: Vec<Session> = Vec::new();
    let receiver = pigeon_crypto::session::first_message::ReceiverDevice::new(
        &bob.identity,
        bob.device_key.public_key().expect("public key"),
        &published.private,
        &bob.seen,
    );
    let unbound = UnboundFirstMessage::open(
        receiver,
        &ProvisionalSender::held(&alice.contact),
        &held,
        &first,
        clock(),
    )
    .expect("opens on copies");
    // Core unpads and parses the frame from the lent bytes; this test's frame is
    // the binding field and the payload.
    let (field, payload) = unbound.untrusted_plaintext().split_at(BINDING_BYTES);
    assert_eq!(payload, b"hello bob");
    let binding = SessionBinding::from_bytes(field).expect("64 bytes");
    let bound = unbound.bind(&alice.contact, &binding).expect("binds");
    assert_eq!(&bound.plaintext[BINDING_BYTES..], b"hello bob");

    let mut at_bob = bound.session;
    let reply = at_bob
        .encrypt(b"hi alice")
        .expect("the bound session answers");
    assert_eq!(&**at_alice.decrypt(&reply).expect("decrypts"), b"hi alice");
    let next = at_alice.encrypt(b"second").expect("encrypts");
    assert_eq!(next[0], TAG_SIGNAL_MESSAGE);
    assert_eq!(&**at_bob.decrypt(&next).expect("decrypts"), b"second");
}

#[test]
fn an_initiator_without_a_reply_seals_every_message_session_starting_with_a_binding() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(false);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    for round in 0_u8..3 {
        let sealed = first_message(&alice, &mut at_alice, &[round; 8]);
        assert_ne!(sealed[0], TAG_SIGNAL_MESSAGE, "still session-starting");
    }
}

#[test]
fn a_session_the_responder_prepared_cannot_make_a_binding() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(false);
    let mut at_bob = bob.accept_from(&alice, &published.private).expect("accept");
    assert_eq!(
        at_bob.session_binding(&bob.device_key, &bob.list).err(),
        Some(BindingError::NotSessionStarting)
    );
}

#[test]
fn the_debug_form_of_a_binding_hides_its_bytes() {
    let binding = SessionBinding::from_bytes(&[0xCD; 64]).expect("64 bytes");
    let printed = format!("{binding:?}");
    assert!(!printed.to_lowercase().contains("cd"), "{printed}");
    assert!(!printed.contains("205"), "{printed}");
}

/// ADR 0011 section 2.6, "Replay and delivery order": the public types are
/// enough to commit what a bound first message reports and to have its replay
/// refused once the record that held its state is gone.
#[test]
fn a_committed_fresh_state_refuses_the_replay_of_its_first_message_through_the_public_api() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(false);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let first = first_message(&alice, &mut at_alice, b"once");
    let bound = bob
        .open_first(&alice, &published.private, &Vec::new(), &first)
        .expect("binds");
    let fresh = bound.fresh_state.expect("a new state");
    bob.seen.commit(fresh);

    let lost: Vec<Session> = Vec::new();
    let replayed = bob.open_first(&alice, &published.private, &lost, &first);
    assert_eq!(
        replayed.err(),
        Some(BindingError::Crypto(CryptoError::DuplicateMessage))
    );
    assert_eq!(bob.seen.asks(), 2);
}
