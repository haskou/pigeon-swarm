// SPDX-License-Identifier: AGPL-3.0-only
//! A real temporary account for the tests that open a linking queue directly
//! (PS-615, ADR 0025 §2.6.2, SL-T610 rules): a `TemporaryIdentity`, the bundle
//! it signed with `sign_linking_bundle`, and the witness that a node holds
//! after its own checks, built through `VerifiedLinkingBundle::verify` on the
//! parsed bytes exactly as `PublishLinkingBundle` builds it. There is no
//! test-only witness constructor and no stub verifier: a witness exists only
//! because three real `XEdDSA` signatures verified.
#![allow(dead_code, reason = "each test binary uses a subset")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use libp2p::PeerId;
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    identity_records::linking_bundle::{
        bundle::LinkingBundle,
        temporary::{TemporaryIdentity, sign_linking_bundle},
        verified::VerifiedLinkingBundle,
    },
};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        LinkingBundleBytes,
        limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES},
    },
};

/// The node clock the tests start at, in seconds and milliseconds.
pub const START_SECS: u64 = 1_800_000_000;
pub const START_MS: u64 = START_SECS * 1000;

/// The witness of `bytes`: parse, key forms, derived account, three
/// signatures (`VerifiedLinkingBundle::verify`). Panics on a bundle that does
/// not verify: a test of a forgery asserts the `Err` itself.
pub fn verified(bytes: &[u8; LINKING_BUNDLE_BYTES]) -> VerifiedLinkingBundle {
    VerifiedLinkingBundle::verify(LinkingBundle::parse(bytes).unwrap()).unwrap()
}

/// A temporary account with its identity (to sign reads and closes), the
/// bundle bytes it published and the witness a node derives from them.
pub struct Temporary {
    pub identity: TemporaryIdentity,
    pub bytes: [u8; LINKING_BUNDLE_BYTES],
    pub witness: VerifiedLinkingBundle,
}

impl Temporary {
    /// A fresh account whose bundle is stamped [`START_MS`].
    pub fn new() -> Self {
        Self::at(START_MS)
    }

    /// A fresh account whose bundle is stamped `created_at_ms`.
    pub fn at(created_at_ms: u64) -> Self {
        let clock = ManualClock::at_unix_secs(START_SECS);
        let identity = TemporaryIdentity::generate(&clock).unwrap();
        let bytes = *sign_linking_bundle(&identity, created_at_ms)
            .unwrap()
            .as_bytes();
        let witness = verified(&bytes);
        Self {
            identity,
            bytes,
            witness,
        }
    }

    /// The derived account id.
    pub fn id(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.identity.account_id().as_bytes()
    }

    /// The bundle as `PublishLinkingBundle` carries it.
    pub fn wire(&self) -> LinkingBundleBytes {
        LinkingBundleBytes::new(self.bytes)
    }

    /// The temporary device key the queue is bound to.
    pub fn device_key(&self) -> DeviceAuthPublicKey {
        *self.witness.device_auth_public_key()
    }

    /// The `ReadIntro` proof of the temporary device key at the node `node`.
    pub fn read_proof(&self, node: &PeerId, nonce: &ChallengeNonce) -> [u8; 64] {
        *self
            .identity
            .sign_intro_read(&node.to_bytes(), nonce)
            .unwrap()
            .as_bytes()
    }
}
