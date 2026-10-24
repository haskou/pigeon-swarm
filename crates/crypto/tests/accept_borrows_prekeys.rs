// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-163: `Session::accept` borrows the held prekeys. A first message that
//! does not open (garbled, truncated, bit-flipped) must leave the same held set
//! able to open the legitimate first message afterwards. Real PQXDH sessions and
//! real libsignal parsing through the public API; no mocks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::prekeys::{PrivatePrekeys, generate_prekeys_with_registration_id};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::{Session, first_message_one_time_prekey_id};
use support::{SEED_V1, SEED_V2, clock, identity_of};

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

fn account_of(identity: &IdentityPrivateKey) -> AccountId {
    AccountId::of(&identity.public_key().expect("public key"))
}

/// Bob's held prekeys and the first message Alice sends to the bundle they
/// belong to.
struct Fixture {
    bob_identity: IdentityPrivateKey,
    alice_account: AccountId,
    held: PrivatePrekeys,
    first: Vec<u8>,
}

fn fixture() -> Fixture {
    let alice_identity = identity_of(SEED_V1);
    let bob_identity = identity_of(SEED_V2);
    let (bundle, held) = generate_prekeys_with_registration_id(
        &bob_identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let mut alice = Session::initiate_with_registration_id(
        &alice_identity,
        device(1),
        RegistrationId::generate(),
        &account_of(&bob_identity),
        &bundle,
        clock(),
    )
    .expect("initiate");
    let first = alice.encrypt(b"hello bob").expect("encrypts");
    Fixture {
        alice_account: account_of(&alice_identity),
        bob_identity,
        held,
        first,
    }
}

impl Fixture {
    /// A fresh responder session over the one held set, as the inbox builds it.
    fn accept(&self) -> Session {
        Session::accept(
            &self.bob_identity,
            &self.held,
            &self.alice_account,
            device(1),
            clock(),
        )
        .expect("accept")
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
        assert!(
            fixture.accept().decrypt(attempt).is_err(),
            "{name} must not open"
        );
        assert_eq!(fixture.held.one_time_prekey_ids(), ids_before, "{name}");
    }

    let opened = fixture.accept().decrypt(&fixture.first).unwrap();
    assert_eq!(opened.as_slice(), b"hello bob");
}

#[test]
fn accepting_does_not_consume_the_set_even_when_the_first_message_opens() {
    let fixture = fixture();
    let ids_before = fixture.held.one_time_prekey_ids();

    let opened = fixture.accept().decrypt(&fixture.first).unwrap();

    assert_eq!(opened.as_slice(), b"hello bob");
    assert_eq!(fixture.held.one_time_prekey_ids(), ids_before);
}
