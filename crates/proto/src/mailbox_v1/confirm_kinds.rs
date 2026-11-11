// SPDX-License-Identifier: AGPL-3.0-only
//! The two confirm requests of `/pigeon/mailbox/1` that delete processed
//! blobs: `ConfirmMailbox`, proven by the mailbox key (ADR 0021 §2.8, §2.11),
//! and `ConfirmIntro`, proven by the device authentication key (ADR 0021
//! §2.7), and their protobuf mapping.
//!
//! Both are additive inside version 1 (ADR 0012 V10). Every length is fixed by
//! a type and both lists are canonical by type ([`MailboxBlobDigests`],
//! [`IntroBlobNames`]), so a value of these types has one encoding. The
//! signatures are checked by the node with `pigeon-crypto` (ADR 0004).

use std::fmt;

use super::{
    IntroBlobNames, MailboxBlobDigests, MailboxField, MailboxV1Error, device_id_from_wire, exact,
    limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
    wire,
};
use crate::{challenge::ChallengeNonce, mailbox_id::MailboxId};

/// Confirm processed blobs of a mailbox, proven by its mailbox key. Not bound
/// to a node and without a challenge (ADR 0021 §2.11): the nodes of the
/// mailbox swarm apply the same confirm, and a replay only repeats it.
///
/// `Debug` shows the truncated mailbox id, the time and the number of
/// digests, never the signature.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmMailbox {
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// Milliseconds since the Unix epoch on the reader's clock, inside the
    /// signed message.
    pub confirm_ts_ms: u64,
    /// The digests of the blobs confirmed, canonical by type.
    pub digests: MailboxBlobDigests,
    /// `XEdDSA` signature by the mailbox key over the
    /// `pigeon.mailbox-confirm.v1` message.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl fmt::Debug for ConfirmMailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmMailbox")
            .field("mailbox_id", &self.mailbox_id)
            .field("confirm_ts_ms", &self.confirm_ts_ms)
            .field("digests", &self.digests)
            .finish_non_exhaustive()
    }
}

/// Confirm processed blobs of a device's intro queue, proven by the device
/// authentication key over an `INTRO_READ` challenge of this node (ADR 0021
/// §2.7).
///
/// `Debug` shows the device id and the number of names, never the account,
/// the proof or the nonce (ADR 0021 §2.1 keeps account links out of logs).
#[derive(Clone, PartialEq, Eq)]
pub struct ConfirmIntro {
    /// The queue's account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The queue's device, `1..=127`.
    pub device_id: u8,
    /// The names of the blobs confirmed, canonical by type.
    pub names: IntroBlobNames,
    /// `XEdDSA` signature by the device authentication key over the
    /// `pigeon.intro-confirm.v1` message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
    /// The nonce of an `INTRO_READ` challenge that `auth_proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for ConfirmIntro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmIntro")
            .field("device_id", &self.device_id)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

impl ConfirmMailbox {
    pub(super) fn to_wire(&self) -> wire::ConfirmMailboxRequest {
        wire::ConfirmMailboxRequest {
            mailbox_id: self.mailbox_id.as_bytes().to_vec(),
            confirm_ts: self.confirm_ts_ms,
            digests: self
                .digests
                .as_slice()
                .iter()
                .map(|digest| digest.as_bytes().to_vec())
                .collect(),
            signature: self.signature.to_vec(),
        }
    }

    /// Exact lengths first (every digest before the count), then the list
    /// rules.
    pub(super) fn from_wire(message: &wire::ConfirmMailboxRequest) -> Result<Self, MailboxV1Error> {
        Ok(Self {
            mailbox_id: exact(&message.mailbox_id, MailboxField::MailboxId).map(MailboxId::new)?,
            confirm_ts_ms: message.confirm_ts,
            digests: MailboxBlobDigests::from_wire(&message.digests)?,
            signature: exact(&message.signature, MailboxField::Signature)?,
        })
    }
}

impl ConfirmIntro {
    pub(super) fn to_wire(&self) -> wire::ConfirmIntroRequest {
        wire::ConfirmIntroRequest {
            account_id: self.account_id.to_vec(),
            device_id: u32::from(self.device_id),
            names: self
                .names
                .as_slice()
                .iter()
                .map(|name| name.as_bytes().to_vec())
                .collect(),
            auth_proof: self.auth_proof.to_vec(),
            challenge_nonce: self.challenge_nonce.as_bytes().to_vec(),
        }
    }

    /// Exact lengths first (every name before the count), the device id as
    /// received, then the list rules.
    pub(super) fn from_wire(message: &wire::ConfirmIntroRequest) -> Result<Self, MailboxV1Error> {
        Ok(Self {
            account_id: exact(&message.account_id, MailboxField::AccountId)?,
            device_id: device_id_from_wire(message.device_id)?,
            names: IntroBlobNames::from_wire(&message.names)?,
            auth_proof: exact(&message.auth_proof, MailboxField::Signature)?,
            challenge_nonce: exact(&message.challenge_nonce, MailboxField::ChallengeNonce)
                .map(ChallengeNonce::new)?,
        })
    }
}
