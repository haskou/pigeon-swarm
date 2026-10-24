// SPDX-License-Identifier: AGPL-3.0-only
//! The cases `wasm_node.rs` and `wasm_browser.rs` both run: real libsignal
//! cryptography on `wasm32-unknown-unknown`, through the public API only, no
//! mocks (ADR 0005 section 2.2 gate G1, card PS-068). The bodies repeat what
//! `session.rs` and `identity_vectors.rs` assert natively, so a difference between
//! the targets is a wasm problem. On a native target `wasm_bindgen_test` leaves
//! the cases out, which is why these files are harmless in `cargo test`.
//!
//! One case is not cryptography: it asserts the platform capability the key
//! protection reads on the web build (ADR 0008 section 2.9 rule 1, card PS-307),
//! which only a real `wasm32` build can show.
//!
//! This directory has a `mod.rs`, so cargo does not build it as a test target of
//! its own; the two files above include it with `mod wasm_cases;`.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_registration::{MailboxRegistration, RegistrationOutcome, VersionFloor};
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::prekeys::generate_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_platform::capability::{NoPasswordCapability, PlatformClass};
use wasm_bindgen_test::wasm_bindgen_test;

use crate::support::{Peer, SEED_V1, SEED_V2, clock, hex, identity_of};

/// ADR 0001 section 2.4 vector 1: the identity public key of `SEED_V1`.
const V1_IDENTITY_PUBLIC_KEY: &str =
    "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662";

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

#[wasm_bindgen_test]
fn a_seed_derives_the_adr_identity_public_key() {
    let public = identity_of(SEED_V1).public_key().expect("public key");
    assert_eq!(hex(&public.serialize()), V1_IDENTITY_PUBLIC_KEY);
}

#[wasm_bindgen_test]
fn alice_and_bob_exchange_messages_over_a_pqxdh_session() {
    let alice_peer = Peer::of(SEED_V1, 1);
    let bob_peer = Peer::of(SEED_V2, 2);
    let published = bob_peer.publish(true);

    let mut alice = alice_peer
        .initiate_to(&bob_peer, &published)
        .expect("initiate");
    let mut bob = bob_peer
        .accept_from(&alice_peer, &published.private)
        .expect("accept");

    let to_bob = alice
        .encrypt(b"hello bob, from wasm")
        .expect("alice encrypts");
    assert_eq!(
        &*bob.decrypt(&to_bob).expect("bob decrypts"),
        b"hello bob, from wasm"
    );
    let to_alice = bob
        .encrypt(b"hello alice, from wasm")
        .expect("bob encrypts");
    assert_eq!(
        &*alice.decrypt(&to_alice).expect("alice decrypts"),
        b"hello alice, from wasm"
    );
}

#[wasm_bindgen_test]
fn two_prekey_bundles_of_one_device_differ_because_the_random_source_works() {
    let identity = identity_of(SEED_V1);
    let (first, _) = generate_prekeys_with_registration_id(
        &identity,
        device(1),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("first");
    let (second, _) = generate_prekeys_with_registration_id(
        &identity,
        device(1),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("second");
    assert_ne!(
        first.to_bytes().expect("bytes"),
        second.to_bytes().expect("bytes"),
        "a constant random source would repeat the one-time keys"
    );
}

/// ADR 0008 section 2.9 rule 1: the web build has no no-password mode, so the
/// writer and the reader of the key protection refuse it whatever the caller says.
#[wasm_bindgen_test]
fn the_web_build_has_no_no_password_mode() {
    assert_eq!(PlatformClass::CURRENT, PlatformClass::Web);
    assert_eq!(
        NoPasswordCapability::CURRENT,
        NoPasswordCapability::Unavailable
    );
}

/// Card PS-493: a mailbox registration record is signed and verified with real
/// `XEdDSA` on wasm, and a changed version breaks it (ADR 0021 section 2.3).
#[wasm_bindgen_test]
fn a_mailbox_registration_signs_and_verifies_and_a_changed_version_is_refused() {
    let mailbox_key = MailboxKey::generate(None, clock().as_ref()).expect("mailbox key");
    let write_public = MailboxWriteKey::generate(None, clock().as_ref())
        .expect("write key")
        .public_key()
        .expect("public key");
    let record = MailboxRegistration::sign(&mailbox_key, 1, &write_public).expect("record");
    assert_eq!(
        record.verify(&VersionFloor::Unset),
        Ok(RegistrationOutcome::Newer)
    );
    let changed = MailboxRegistration::from_parts(
        &record.mailbox_public_key().serialize(),
        2,
        &record.write_public_key().serialize(),
        record.signature().as_bytes(),
    )
    .expect("well-formed");
    assert!(changed.verify(&VersionFloor::Unset).is_err());
}
