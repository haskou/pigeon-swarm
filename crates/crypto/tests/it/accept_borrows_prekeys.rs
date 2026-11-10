// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-163: opening a first message borrows the held prekeys. A first message that
//! does not open (garbled, truncated, bit-flipped) must leave the same held set
//! able to open the legitimate first message afterwards. Real PQXDH sessions and
//! real libsignal parsing through the public API; no mocks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_crypto::session::binding::BindingError;
use pigeon_crypto::session::first_message::BoundFirstMessage;
use pigeon_crypto::session::first_message_one_time_prekey_id;
use support::{Peer, SEED_V1, SEED_V2, payload_of};

/// Bob's held prekeys and the first message Alice sends to the bundle they
/// belong to.
struct Fixture {
    alice: Peer,
    bob: Peer,
    held: PrivatePrekeys,
    first: Vec<u8>,
}

fn fixture() -> Fixture {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut alice_session = alice.initiate_to(&bob, &published).expect("initiate");
    let first = alice.seal_first(&mut alice_session, b"hello bob");
    Fixture {
        alice,
        bob,
        held: published.private,
        first,
    }
}

impl Fixture {
    /// Opens and binds `ciphertext` over the one held set, as the inbox does.
    fn open(&self, ciphertext: &[u8]) -> Result<BoundFirstMessage, BindingError> {
        self.bob
            .open_first(&self.alice, &self.held, &Vec::new(), ciphertext)
    }
}

/// Framing tag of a session-starting message (`framing.rs`).
const TAG_SESSION_STARTING_MESSAGE: u8 = 3;

fn garbled(len: usize) -> Vec<u8> {
    let mut blob = vec![TAG_SESSION_STARTING_MESSAGE];
    blob.extend((0..len).map(|i| u8::try_from(i % 251).expect("below 251") ^ 0xa5));
    blob
}

fn truncated(first: &[u8]) -> Vec<u8> {
    first[..first.len() / 2].to_vec()
}

fn bit_flipped(first: &[u8], at: usize) -> Vec<u8> {
    let mut flipped = first.to_vec();
    flipped[at] ^= 0x01;
    flipped
}

#[test]
fn the_held_set_still_opens_the_first_message_after_a_garbled_truncated_and_bit_flipped_one() {
    let fixture = fixture();
    let ids_before = fixture.held.one_time_prekey_ids();
    let spent = first_message_one_time_prekey_id(&fixture.first).unwrap();
    assert!(spent.is_some_and(|id| ids_before.contains(&id)));
    let last = fixture.first.len() - 1;
    let attempts = [
        ("garbled", garbled(fixture.first.len() - 1)),
        ("truncated", truncated(&fixture.first)),
        ("flipped in the body", bit_flipped(&fixture.first, last / 2)),
        ("flipped in the MAC", bit_flipped(&fixture.first, last)),
    ];

    for (name, attempt) in &attempts {
        assert!(fixture.open(attempt).is_err(), "{name} must not open");
        assert_eq!(fixture.held.one_time_prekey_ids(), ids_before, "{name}");
    }

    let opened = fixture.open(&fixture.first).unwrap();
    assert_eq!(payload_of(&opened), b"hello bob");
}

#[test]
fn accepting_does_not_consume_the_set_even_when_the_first_message_opens() {
    let fixture = fixture();
    let ids_before = fixture.held.one_time_prekey_ids();

    let opened = fixture.open(&fixture.first).unwrap();

    assert_eq!(payload_of(&opened), b"hello bob");
    assert_eq!(fixture.held.one_time_prekey_ids(), ids_before);
}
