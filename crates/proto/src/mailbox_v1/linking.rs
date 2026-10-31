// SPDX-License-Identifier: AGPL-3.0-only
//! The device-linking messages of `/pigeon/mailbox/1` (ADR 0025 §2.5): the
//! linking bundle as carried bytes, the fetch request, the close request and
//! the confirm of the temporary intro queue.
//!
//! No cryptography here (ADR 0004). The bundle is 1 881 bytes whose layout,
//! key forms and signatures `pigeon-crypto` checks
//! (`LinkingBundle::parse`, `VerifiedLinkingBundle::verify`); this module
//! only fixes the length, by an array type, so a message that decodes has the
//! right size, and keeps the account id and the proof at their exact lengths.

use std::fmt;

use super::{
    IntroBlobNames, MailboxField, MailboxV1Error, exact,
    limits::{ACCOUNT_ID_BYTES, LINKING_BUNDLE_BYTES, SIGNATURE_BYTES},
};
use crate::challenge::ChallengeNonce;

/// The bytes of a linking bundle, exactly [`LINKING_BUNDLE_BYTES`] of them.
///
/// Public data, but `Debug` shows only the length: the bundle names the
/// temporary account of an invitation, and ADR 0021 §2.1 keeps account links
/// out of log lines.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkingBundleBytes(Box<[u8; LINKING_BUNDLE_BYTES]>);

impl LinkingBundleBytes {
    /// Wraps the bytes of a bundle.
    #[must_use]
    pub fn new(bytes: [u8; LINKING_BUNDLE_BYTES]) -> Self {
        Self(Box::new(bytes))
    }

    /// The bundle bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; LINKING_BUNDLE_BYTES] {
        &self.0
    }

    pub(super) fn from_wire(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        exact::<LINKING_BUNDLE_BYTES>(bytes, MailboxField::Bundle).map(Self::new)
    }
}

impl fmt::Debug for LinkingBundleBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkingBundleBytes")
            .field("len", &LINKING_BUNDLE_BYTES)
            .finish_non_exhaustive()
    }
}

/// Fetch the bundle published for a temporary account (ADR 0025 §2.6.4).
///
/// `Debug` shows no byte: the account is a temporary account, but it names an
/// invitation, and ADR 0025 §2.6.7 keeps it out of log lines.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FetchLinkingBundle {
    /// The temporary account of the code, 32 bytes.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
}

impl fmt::Debug for FetchLinkingBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchLinkingBundle").finish_non_exhaustive()
    }
}

/// Withdraw an invitation, proven by the temporary device key (ADR 0025
/// §2.6.5).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CloseLinking {
    /// The temporary account, 32 bytes.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// `XEdDSA` signature by the temporary device key over the
    /// `pigeon.linking-close.v1` message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
    /// The nonce of a `LINKING_CLOSE` challenge that `auth_proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for CloseLinking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloseLinking")
            .field("challenge_nonce", &self.challenge_nonce)
            .finish_non_exhaustive()
    }
}

/// Delete processed blobs of the temporary intro queue, proven by the
/// temporary device key (ADR 0025 §2.8.3, "The confirm"). The queue is the
/// intro queue of (temporary account, device 1).
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmLinkingIntro {
    /// The temporary account, 32 bytes.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The names of the blobs to delete, canonical by type.
    pub names: IntroBlobNames,
    /// `XEdDSA` signature by the temporary device key over the
    /// `pigeon.linking-confirm.v1` message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
    /// The nonce of an `INTRO_READ` challenge for the temporary queue, which
    /// `auth_proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for ConfirmLinkingIntro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmLinkingIntro")
            .field("names", &self.names)
            .field("challenge_nonce", &self.challenge_nonce)
            .finish_non_exhaustive()
    }
}
