// SPDX-License-Identifier: AGPL-3.0-only
//! Measures what ADR 0001 asks the implementing card to measure (rule 3 and
//! section 2.9 point 3): the cost of re-deriving the identity on each use and of
//! the extra scalar multiplication of the canonical check. It prints numbers
//! and asserts nothing; run it on demand:
//!
//! `./dev cargo test -p pigeon-crypto --test cost -- --ignored --nocapture`

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::registration_id::RegistrationId;
use std::time::{Duration, Instant};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity::IdentityPublicKey;
use pigeon_crypto::prekeys::generate_prekeys_with_registration_id;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::Session;
use support::{SEED_V1, SEED_V2, clock, identity_of};

const RUNS: u32 = 20;

fn average(mut work: impl FnMut()) -> Duration {
    let start = Instant::now();
    for _ in 0..RUNS {
        work();
    }
    start.elapsed() / RUNS
}

#[test]
#[ignore = "prints timings; run on demand"]
fn identity_derivation_and_session_costs_are_reported() {
    let seed = Seed::from_provisioning(SEED_V1).expect("seed");
    let derive = average(|| {
        let _ = seed.identity().expect("derive");
    });
    let identity = identity_of(SEED_V1);
    let public_key = average(|| {
        let _ = identity.public_key().expect("public key");
    });
    let bytes = identity.public_key().expect("public key").serialize();
    let validate = average(|| {
        let _ = IdentityPublicKey::from_serialized(&bytes).expect("canonical");
    });
    let bob = identity_of(SEED_V2);
    let bundle = average(|| {
        let _ = generate_prekeys_with_registration_id(
            &bob,
            support_device(2),
            RegistrationId::generate(),
            clock().as_ref(),
        )
        .expect("bundle");
    });
    let bob_account = AccountId::of(&bob.public_key().expect("public key"));
    let (public, _) = generate_prekeys_with_registration_id(
        &bob,
        support_device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("b");
    let initiate = average(|| {
        let _ = Session::initiate_with_registration_id(
            &identity,
            support_device(1),
            RegistrationId::generate(),
            &bob_account,
            &public,
            clock(),
        )
        .expect("session");
    });
    println!("Seed::identity (HKDF)                         {derive:?}");
    println!("IdentityPrivateKey::public_key (scalar mult + canonical check) {public_key:?}");
    println!("IdentityPublicKey::from_serialized (canonical check)           {validate:?}");
    println!("generate_prekeys_with_registration_id (Kyber1024 + 2 signatures) {bundle:?}");
    println!("Session::initiate_with_registration_id (PQXDH, initiator)     {initiate:?}");
}

fn support_device(id: u8) -> pigeon_crypto::device::DeviceId {
    pigeon_crypto::device::DeviceId::new(id).expect("valid device id")
}
