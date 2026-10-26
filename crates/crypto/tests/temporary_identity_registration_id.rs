// SPDX-License-Identifier: AGPL-3.0-only
//! PS-611: the test-only constructor of `TemporaryIdentity` carries a chosen
//! registration id into a real signed linking bundle. The bundle is reparsed
//! from its bytes and verified through the production verifier, at both ends
//! of the accepted range; ids outside `1..=0x3FFC` stay refused.
//!
//! Built only with the `test-support` feature (`[[test]]` above in
//! `Cargo.toml`), so a product build never compiles this target.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity_records::linking_bundle::bundle::LinkingBundle;
use pigeon_crypto::identity_records::linking_bundle::temporary::{
    TemporaryIdentity, sign_linking_bundle,
};
use pigeon_crypto::identity_records::linking_bundle::verified::VerifiedLinkingBundle;
use pigeon_crypto::registration_id::RegistrationId;

/// The bundle creation time; it is independent of the clock that stamps the
/// prekey records.
const CREATED_AT_MS: u64 = 1_761_300_000_000;

/// Signs a bundle at `value` with a real temporary identity, reparses it from
/// its published bytes and verifies it with the production verifier. Asserts
/// that the chosen id is read back from the identity and from the witness.
fn verified_bundle_at(value: u32) -> VerifiedLinkingBundle {
    let chosen = RegistrationId::new(value).expect("a registration id in the accepted range");
    let clock = support::clock();
    let identity = TemporaryIdentity::generate_with_registration_id(clock.as_ref(), chosen)
        .expect("a temporary identity");
    assert_eq!(identity.registration_id(), chosen);

    let signed = sign_linking_bundle(&identity, CREATED_AT_MS).expect("a signed bundle");
    assert_eq!(signed.registration_id(), chosen);

    let parsed = LinkingBundle::parse(signed.as_bytes()).expect("the bundle parses");
    let verified = VerifiedLinkingBundle::verify(parsed).expect("the bundle verifies");
    assert_eq!(verified.registration_id(), chosen);
    verified
}

#[test]
fn a_bundle_at_registration_id_one_verifies() {
    let verified = verified_bundle_at(1);
    assert_eq!(verified.registration_id().get(), 1);
}

#[test]
fn a_bundle_at_the_maximum_registration_id_verifies() {
    let verified = verified_bundle_at(0x3FFC);
    assert_eq!(verified.registration_id().get(), 0x3FFC);
}

#[test]
fn registration_ids_outside_the_range_are_refused() {
    for value in [0, 0x3FFD] {
        assert_eq!(
            RegistrationId::new(value),
            Err(CryptoError::InvalidRegistrationId),
            "registration id {value}"
        );
    }
}
