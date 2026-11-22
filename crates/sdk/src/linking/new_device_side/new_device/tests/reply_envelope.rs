// SPDX-License-Identifier: AGPL-3.0-only
//! The clear header of the reply blob (ADR 0025 section 2.8.4, A1): the
//! temporary identity key as sender, the all-zero claim of a sender with no PQ
//! key, device 1, and the sealed ciphertext after the header. The blob is read
//! back with the product decoder of the existing device's inbox, so a blob that
//! does not decode, or that names another sender, fails here.

use pigeon_core::envelope::{Envelope, TEMPORARY_SENDER_CLAIM};
use pigeon_crypto::{
    identity::IdentityPublicKey, identity_records::linking_bundle::verified::LINKING_DEVICE_ID,
    mothers,
};

use super::super::ports::reply_envelope;
use crate::linking::test_support::{
    Existing, NewDevice, accepted_provisioning, manual_clock, millis_now,
};

/// The temporary identity key the reply is made for: the identity key of test
/// account A, so no random key of the scene can match it by chance.
fn temporary_key() -> IdentityPublicKey {
    *mothers::account_keys_a()
        .expect("account keys")
        .identity_public_key()
}

/// The reply blob of an accepted linking whose temporary identity key is
/// [`temporary_key`], with the real ciphertext of a refused reply sealed on its
/// provisioning, and that ciphertext.
fn blob_and_ciphertext() -> (Vec<u8>, Vec<u8>) {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), millis_now(clock.as_ref()));
    let mut provisioning = accepted_provisioning(&existing, &new, Vec::new(), &clock);
    let ciphertext = provisioning
        .seal_refused_reply()
        .expect("the first seal of the session");
    let blob = reply_envelope(&temporary_key(), ciphertext.clone()).expect("the reply blob");
    (blob, ciphertext)
}

fn decoded(blob: &[u8]) -> Envelope {
    Envelope::decode(blob).expect("the reply blob is an envelope")
}

#[test]
fn the_reply_names_the_temporary_identity_key_as_its_sender() {
    let (blob, _ciphertext) = blob_and_ciphertext();

    assert_eq!(decoded(&blob).sender_identity, temporary_key());
}

#[test]
fn the_reply_claims_the_all_zero_pq_hash_and_device_one() {
    let (blob, _ciphertext) = blob_and_ciphertext();

    let envelope = decoded(&blob);
    assert_eq!(envelope.sender_claim, TEMPORARY_SENDER_CLAIM);
    assert_eq!(envelope.sender_device.get(), LINKING_DEVICE_ID);
}

#[test]
fn the_reply_carries_the_sealed_ciphertext_unchanged() {
    let (blob, ciphertext) = blob_and_ciphertext();

    assert_eq!(decoded(&blob).ciphertext, ciphertext);
}
