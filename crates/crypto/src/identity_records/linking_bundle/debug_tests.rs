// SPDX-License-Identifier: AGPL-3.0-only
//! The `Debug` of the three linking bundle types and of the Kyber prekey they
//! hold prints the type name and no byte of the bundle or of its keys, so a
//! `?bundle` log field leaks nothing (handbook "Security rules"). Each print is
//! searched for every form `log_forms` knows (hex, the decimal list, the pretty
//! list) of the bytes of a real signed bundle.

use std::fmt::Debug;

use super::tests::{identity, parse, signed};
use super::verified::VerifiedLinkingBundle;
use crate::log_forms::{Watched, assert_no_leaks};

/// The `{:?}` and the `{:#?}` text of `value`: every print a log field makes of it.
fn every_debug_of(value: &impl Debug) -> String {
    format!("{value:?}\n{value:#?}")
}

/// The bundle bytes and each key the bundle holds, watched in every form.
fn bundle_and_its_keys(bundle: &VerifiedLinkingBundle) -> Vec<Watched> {
    let parts = bundle.prekey_parts();
    vec![
        Watched::bytes("bundle", bundle.as_bytes()),
        Watched::bytes("identity key", &bundle.identity_public_key().serialize()),
        Watched::bytes("device key", &bundle.device_auth_public_key().serialize()),
        Watched::bytes("signed prekey", parts.signed_prekey.as_bytes()),
        Watched::bytes("kyber prekey", parts.kyber_prekey.as_bytes()),
    ]
}

#[test]
fn the_debug_of_a_linking_bundle_prints_its_name_and_no_byte() {
    let verified = signed(&identity());
    let bundle = parse(verified.as_bytes());

    assert_eq!(format!("{bundle:?}"), "LinkingBundle { .. }");
    assert_no_leaks(&every_debug_of(&bundle), &bundle_and_its_keys(&verified));
}

#[test]
fn the_debug_of_a_canonical_linking_bundle_prints_its_name_and_no_byte() {
    let verified = signed(&identity());
    let canonical = parse(verified.as_bytes()).check_keys().expect("canonical");

    assert_eq!(format!("{canonical:?}"), "CanonicalLinkingBundle { .. }");
    assert_no_leaks(&every_debug_of(&canonical), &bundle_and_its_keys(&verified));
}

#[test]
fn the_debug_of_a_verified_linking_bundle_prints_its_name_and_no_byte() {
    let verified = signed(&identity());

    assert_eq!(format!("{verified:?}"), "VerifiedLinkingBundle { .. }");
    assert_no_leaks(&every_debug_of(&verified), &bundle_and_its_keys(&verified));
}

/// The Kyber prekey of a real bundle (an ML-KEM-1024 key libsignal generated).
#[test]
fn the_debug_of_a_kem_public_key_prints_its_name_and_no_byte() {
    let verified = signed(&identity());
    let kyber_prekey = verified.prekey_parts().kyber_prekey;

    assert_eq!(format!("{kyber_prekey:?}"), "KemPublicKey { .. }");
    assert_no_leaks(
        &every_debug_of(kyber_prekey),
        &[Watched::bytes("kyber prekey", kyber_prekey.as_bytes())],
    );
}
