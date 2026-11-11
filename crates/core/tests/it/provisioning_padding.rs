// SPDX-License-Identifier: AGPL-3.0-only
//! PS-686 (SL-PS680 INFO I1): the provisioning plaintext of `pigeon-crypto`
//! restates the session-starting layout of `pigeon-core`'s padding (padding
//! version 1, ADR 0011 section 2.6), because `crypto` cannot depend on `core`
//! (ADR 0004). This test is the pin: it fails when
//! `PROVISIONING_PADDING_HEADER_BYTES` differs from
//! `padding::SESSION_START_HEADER_BYTES`,
//! or `PROVISIONING_PLAINTEXT_BYTES` from the 256 KiB entry of
//! `PADDED_PLAINTEXT_BYTES`, and it takes a provisioning through the real
//! linking flow (real libsignal session, real signatures) and checks that its
//! frame sits in core's layout.
//!
//! The provisioning plaintext has no read-back by design (ADR 0025 section
//! 2.8.1), so the bytes that crypto wrote cannot be compared directly: the
//! responder's `frame_range` (crypto's constants) accepted the real plaintext
//! and returned its frame; core's `pad_session_start` of that frame must
//! produce the layout that the constants of crypto describe, and core's
//! `unpad_session_start` must give the frame back. The provisioning is a first
//! message, so it has no fresh bytes of the plain ratchet layout (version 2).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_core::padding::{
    BUCKET_BYTES, PADDED_PLAINTEXT_BYTES, SESSION_START_HEADER_BYTES, pad_session_start,
    unpad_session_start,
};
use pigeon_crypto::{
    account::AccountId,
    identity_records::linking_bundle::{
        target::VerifiedLinkingTarget,
        temporary::{TemporaryIdentity, sign_linking_bundle},
    },
    registration_id::RegistrationId,
    session::{
        binding::SessionBinding,
        linking::{
            initiator::ProvisioningSession,
            plaintext::{
                PROVISIONING_PADDING_HEADER_BYTES, PROVISIONING_PLAINTEXT_BYTES,
                ProvisioningPlaintext,
            },
            responder::UnboundProvisioning,
        },
    },
};
use support::{ALICE_SEED, clock, peer};

/// The creation time of the test bundle, in the year of the test clock.
const BUNDLE_CREATED_AT_MS: u64 = 1_800_000_000_000;

/// The length of the binding field that opens a first-message frame.
const BINDING_BYTES: usize = 64;

/// A frame that cannot sit in a smaller padded size than 256 KiB: core's
/// `unpad_session_start` takes the smallest size that holds the payload, so a short frame
/// would be a non-minimal encoding at 256 KiB (and the provisioning gets its
/// unpad floor from crypto's own check instead).
const FRAME_BYTES: usize = 62 * 1024;

/// The index of the 256 KiB bucket in core's tables.
fn largest_bucket_index() -> usize {
    BUCKET_BYTES
        .iter()
        .position(|bytes| *bytes == 256 * 1024)
        .expect("core has a 256 KiB bucket")
}

#[test]
fn the_padding_header_of_crypto_is_the_header_of_core() {
    assert_eq!(
        PROVISIONING_PADDING_HEADER_BYTES,
        SESSION_START_HEADER_BYTES
    );
}

#[test]
fn the_provisioning_size_of_crypto_is_the_256_kib_padded_size_of_core() {
    assert_eq!(
        PROVISIONING_PLAINTEXT_BYTES,
        PADDED_PLAINTEXT_BYTES[largest_bucket_index()]
    );
}

/// The frame of a real provisioning, sealed by an existing device and opened
/// and bound by the temporary identity of a new one.
fn real_provisioned_frame() -> Vec<u8> {
    let existing = peer(ALICE_SEED, false);
    let identity = existing.account.identity().unwrap();
    let temporary = TemporaryIdentity::generate(clock().as_ref()).unwrap();
    let bundle = sign_linking_bundle(&temporary, BUNDLE_CREATED_AT_MS).unwrap();
    let target = VerifiedLinkingTarget::from_verified_bundle(&bundle).unwrap();
    let mut session = ProvisioningSession::start(
        &identity,
        existing.account.device_id(),
        RegistrationId::generate(),
        &target,
        clock(),
    )
    .unwrap();
    let pending = session
        .bind(&existing.device_key, &existing.own_list)
        .unwrap();

    let mut plaintext = ProvisioningPlaintext::new(FRAME_BYTES).unwrap();
    plaintext
        .extend_from_slice(pending.binding().as_bytes())
        .unwrap();
    plaintext
        .extend_from_slice(&vec![0x5A; FRAME_BYTES - BINDING_BYTES])
        .unwrap();
    assert_eq!(plaintext.remaining_frame_bytes(), 0);
    let ciphertext = pending.seal(plaintext).unwrap();

    let account_id = AccountId::of(&identity.public_key().unwrap());
    let unbound = UnboundProvisioning::open(
        &temporary,
        &account_id,
        existing.account.device_id(),
        &ciphertext,
        clock(),
    )
    .unwrap();
    let binding = SessionBinding::from_bytes(&unbound.untrusted_frame()[..BINDING_BYTES]).unwrap();
    let bound = unbound.bind(&existing.remote, &binding).unwrap();
    bound.frame().to_vec()
}

#[test]
fn a_real_provisioning_frame_sits_in_the_layout_of_core() {
    let frame = real_provisioned_frame();
    assert_eq!(frame.len(), FRAME_BYTES);

    // The plaintext as crypto's constants describe it: the padding version,
    // the frame length, the frame, then zeros up to the provisioning size.
    let mut described = vec![1_u8];
    described.extend_from_slice(&u32::try_from(frame.len()).unwrap().to_be_bytes());
    assert_eq!(described.len(), PROVISIONING_PADDING_HEADER_BYTES);
    described.extend_from_slice(&frame);
    described.resize(PROVISIONING_PLAINTEXT_BYTES, 0);

    assert_eq!(unpad_session_start(&described).unwrap(), frame.as_slice());
    assert_eq!(pad_session_start(&frame).unwrap(), described);
}
