// SPDX-License-Identifier: AGPL-3.0-only
//! The cases `wasm_node.rs` and `wasm_browser.rs` both run: real libsignal
//! cryptography on `wasm32-unknown-unknown`, through the public API only, no
//! mocks (ADR 0005 section 2.2 gate G1, card PS-068). The bodies repeat what
//! `session.rs` and `identity_vectors.rs` assert natively, so a difference between
//! the targets is a wasm problem. On a native target `wasm_bindgen_test` leaves
//! the cases out, which is why these files are harmless in `cargo test`.
//!
//! Three cases are not cryptography: they assert the platform capability and
//! the password rule the key protection reads on the web build (ADR 0008
//! section 2.9 rule 1, cards PS-307 and PS-233) and the browser readings of
//! the suspend-counting monotonic clock (PS-233), which only a real `wasm32`
//! build can show.
//!
//! This directory has a `mod.rs`, so cargo does not build it as a test target of
//! its own; the two files above include it with `mod wasm_cases;`.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::dual_signature::{dual_sign, dual_verify};
use pigeon_crypto::local_protection::{MonotonicClock, PasswordRule};
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_registration::{MailboxRegistration, RegistrationOutcome, VersionFloor};
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::prekeys::generate_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_platform::capability::{NoPasswordCapability, PlatformClass};
use pigeon_platform::monotonic::{SuspendCountingClock, UNREADABLE_READING_STEP};
use pigeon_proto::identity_records::{IdentityDoc, IdentityRecordFields};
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

    let (mut alice, mut bob, read) =
        alice_peer.first_exchange(&bob_peer, &published, b"hello bob, from wasm");
    assert_eq!(read, b"hello bob, from wasm");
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

/// Card PS-233: the web build requires the password (ADR 0008 section 2.5 D3),
/// read through the re-export of the key protection.
#[wasm_bindgen_test]
fn the_web_build_requires_the_password() {
    assert_eq!(PasswordRule::CURRENT, PasswordRule::Mandatory);
}

/// Card PS-233: the production monotonic clock reads `performance.now()` in
/// the browser and in Node (a failed reading would report at least
/// `UNREADABLE_READING_STEP`) and advances.
#[wasm_bindgen_test]
fn the_web_suspend_counting_clock_reads_the_platform_and_advances() {
    let clock = SuspendCountingClock::start();
    let first = clock.now();
    assert!(
        first < UNREADABLE_READING_STEP,
        "a reading failed: {first:?}"
    );
    // `Instant` panics on this target: the bound is a number of reads, far
    // more than a coarsened `performance.now()` (100 microseconds) needs.
    let advanced = (0..50_000_000_u32).any(|_| clock.now() > first);
    assert!(advanced, "the clock did not advance");
    assert!(clock.now() < UNREADABLE_READING_STEP);
}

/// Card PS-493: a mailbox registration record is signed and verified with real
/// `XEdDSA` on wasm, and a changed version breaks it (ADR 0021 section 2.3).
#[wasm_bindgen_test]
fn a_mailbox_registration_signs_and_verifies_and_a_changed_version_is_refused() {
    let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
    let write_public = MailboxWriteKey::generate_for_tests()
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

/// The ML-DSA-87 identity key signs and verifies on wasm32 (SL-HOLD-PS1177
/// T10): its expanded signing key lives on the stack for one call, and the
/// 1 MiB default wasm32 linker stack (in linear memory, the same in the
/// browser and in Node) holds it; `pigeon-crypto` builds at opt-level 1 in the
/// dev profile for this reason (root `Cargo.toml`). A changed field is refused.
#[wasm_bindgen_test]
fn an_ml_dsa_87_sign_and_verify_fits_the_wasm32_stack() {
    let seed = pigeon_crypto::mothers::seed_a().expect("seed");
    let identity = seed.identity().expect("identity");
    let identity_pq = seed.identity_pq().expect("identity pq");
    let public = identity.public_key().expect("public");
    let public_pq = identity_pq.public_key().expect("public pq");
    let signature =
        dual_sign(&identity, &identity_pq, IdentityDoc::DOMAIN, b"fields").expect("sign");
    assert_eq!(
        dual_verify(
            &public,
            &public_pq,
            None,
            IdentityDoc::DOMAIN,
            b"fields",
            &signature
        ),
        Ok(())
    );
    assert!(
        dual_verify(
            &public,
            &public_pq,
            None,
            IdentityDoc::DOMAIN,
            b"fielde",
            &signature
        )
        .is_err()
    );
}
