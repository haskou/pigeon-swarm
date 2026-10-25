// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the linking bundle with real keys and real signatures (no mocks of
//! cryptography). Shared helpers here; one file per behaviour group below.
//!
//! `forge` writes a bundle the honest signer would never write (a foreign
//! signer, an aliased key, a changed field) with the same libsignal signing
//! call, so the negative tests exercise the verifier, not a hand-made byte
//! pattern.

use libsignal_protocol::PrivateKey;
use pigeon_proto::mailbox_v1::LINKING_BUNDLE_DOMAIN;
use pigeon_proto::mailbox_v1::limits::LINKING_BUNDLE_BYTES;

use super::bundle::{Fields, LinkingBundle};
use super::temporary::{TemporaryIdentity, sign_linking_bundle};
use super::verified::VerifiedLinkingBundle;
use crate::clock::tests::clock_at_millis;
use crate::random::AbortingRng;

/// The creation time of the bundles of these tests.
pub(super) const CREATED_AT_MS: u64 = 1_761_300_000_000;

pub(super) fn identity() -> TemporaryIdentity {
    TemporaryIdentity::generate(&clock_at_millis(CREATED_AT_MS)).expect("a temporary identity")
}

pub(super) fn signed(identity: &TemporaryIdentity) -> VerifiedLinkingBundle {
    sign_linking_bundle(identity, CREATED_AT_MS).expect("a signed bundle")
}

/// The 1 881 bytes of a freshly signed bundle.
pub(super) fn bundle_bytes(identity: &TemporaryIdentity) -> [u8; LINKING_BUNDLE_BYTES] {
    *signed(identity).as_bytes()
}

pub(super) fn parse(bytes: &[u8]) -> LinkingBundle {
    LinkingBundle::parse(bytes).expect("a structurally valid bundle")
}

/// The unsigned fields `identity` publishes, with its creation time.
pub(super) fn fields_of(identity: &TemporaryIdentity) -> Fields {
    let mut fields = identity.template.clone();
    fields.created_at_ms = CREATED_AT_MS;
    fields
}

/// The message `signer` signs for `fields` when the verifier derives `account`
/// from the bundle's identity key (ADR 0025 §2.3).
pub(super) fn message(account: &[u8; 32], fields: &Fields) -> Vec<u8> {
    let mut message = LINKING_BUNDLE_DOMAIN.to_vec();
    message.extend_from_slice(account);
    message.extend_from_slice(&fields.signed_part());
    message
}

/// A bundle of `fields` whose bundle signature is made by `signer` over the
/// message of `account`, the way the honest signer does it.
pub(super) fn forge(
    fields: &Fields,
    account: &[u8; 32],
    signer: &TemporaryIdentity,
) -> [u8; LINKING_BUNDLE_BYTES] {
    let mut forged = fields.clone();
    forged.bundle_signature = sign_bytes(
        &signer.test_signer().expect("signer"),
        &message(account, fields),
    );
    *forged.encode().expect("encodes")
}

pub(super) fn sign_bytes(signer: &PrivateKey, message: &[u8]) -> [u8; 64] {
    let mut rng = AbortingRng;
    signer
        .calculate_signature(message, &mut rng)
        .expect("signs")
        .as_ref()
        .try_into()
        .expect("64 bytes")
}
