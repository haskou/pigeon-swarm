// SPDX-License-Identifier: AGPL-3.0-only
//! The two fixed subscribe layouts (ADR 0036 rule 3 item 2). A layout has no
//! framing and no optional field, so one value has one encoding; the signature
//! is checked by `pigeon-crypto`.

use std::fmt;

use super::{NotifyKind, NotifyWireError};
use crate::{
    mailbox_id::MailboxId,
    mailbox_v1::limits::{ACCOUNT_ID_BYTES, MAILBOX_ID_BYTES, SIGNATURE_BYTES},
};

/// Length of the subscribe of `/pigeon/mailbox-notify/1`: `mailbox_id` and
/// `auth_proof`, 96 bytes.
pub const MAILBOX_NOTIFY_SUBSCRIBE_BYTES: usize = MAILBOX_ID_BYTES + SIGNATURE_BYTES;

/// Length of the subscribe of `/pigeon/intro-notify/1`: `account_id`, one
/// `device_id` byte and `auth_proof`, 97 bytes.
pub const INTRO_NOTIFY_SUBSCRIBE_BYTES: usize = ACCOUNT_ID_BYTES + 1 + SIGNATURE_BYTES;

/// The two lengths of ADR 0036 rule 3 item 2.
const _: () = assert!(MAILBOX_NOTIFY_SUBSCRIBE_BYTES == 96 && INTRO_NOTIFY_SUBSCRIBE_BYTES == 97);

/// `mailbox_id` then `auth_proof`, the subscribe of the mailbox notify stream.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MailboxNotifySubscribe {
    /// The mailbox the stream is for.
    pub mailbox_id: MailboxId,
    /// `XEdDSA` signature by the mailbox key over the subscribe message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
}

impl MailboxNotifySubscribe {
    /// The 96 bytes of the layout.
    #[must_use]
    pub fn encode(&self) -> [u8; MAILBOX_NOTIFY_SUBSCRIBE_BYTES] {
        let mut bytes = [0; MAILBOX_NOTIFY_SUBSCRIBE_BYTES];
        let (id, proof) = bytes.split_at_mut(MAILBOX_ID_BYTES);
        id.copy_from_slice(self.mailbox_id.as_bytes());
        proof.copy_from_slice(&self.auth_proof);
        bytes
    }

    /// Reads the layout.
    ///
    /// # Errors
    /// [`NotifyWireError::SubscribeLength`] unless `bytes` is exactly 96 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, NotifyWireError> {
        let exact = bytes
            .try_into()
            .map_err(|_| length_error(NotifyKind::Mailbox, bytes.len()))?;
        Ok(Self::from_array(exact))
    }

    /// Reads the layout from exactly the bytes it has, so nothing can fail.
    #[must_use]
    pub fn from_array(bytes: &[u8; MAILBOX_NOTIFY_SUBSCRIBE_BYTES]) -> Self {
        let (id, proof) = bytes.split_at(MAILBOX_ID_BYTES);
        let mut mailbox_id = [0; MAILBOX_ID_BYTES];
        let mut auth_proof = [0; SIGNATURE_BYTES];
        mailbox_id.copy_from_slice(id);
        auth_proof.copy_from_slice(proof);
        Self {
            mailbox_id: MailboxId::new(mailbox_id),
            auth_proof,
        }
    }
}

impl fmt::Debug for MailboxNotifySubscribe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxNotifySubscribe")
            .field("mailbox_id", &self.mailbox_id)
            .finish_non_exhaustive()
    }
}

/// `account_id`, `device_id` and `auth_proof`, the subscribe of the intro notify
/// stream.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IntroNotifySubscribe {
    /// The account of the intro queue.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The device of the queue. Every byte decodes; the node accepts 1 to 127,
    /// as in the intro read, and answers 0 and 128 to 255 with status `0x01`
    /// (ADR 0036 rule 3). An id with no queue is answered like a bad proof.
    pub device_id: u8,
    /// `XEdDSA` signature by the device authentication key over the subscribe
    /// message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
}

impl IntroNotifySubscribe {
    /// The 97 bytes of the layout.
    #[must_use]
    pub fn encode(&self) -> [u8; INTRO_NOTIFY_SUBSCRIBE_BYTES] {
        let mut bytes = [0; INTRO_NOTIFY_SUBSCRIBE_BYTES];
        let (account, rest) = bytes.split_at_mut(ACCOUNT_ID_BYTES);
        account.copy_from_slice(&self.account_id);
        let (device, proof) = rest.split_at_mut(1);
        device[0] = self.device_id;
        proof.copy_from_slice(&self.auth_proof);
        bytes
    }

    /// Reads the layout.
    ///
    /// # Errors
    /// [`NotifyWireError::SubscribeLength`] unless `bytes` is exactly 97 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, NotifyWireError> {
        let exact = bytes
            .try_into()
            .map_err(|_| length_error(NotifyKind::Intro, bytes.len()))?;
        Ok(Self::from_array(exact))
    }

    /// Reads the layout from exactly the bytes it has, so nothing can fail. Every device byte
    /// decodes.
    #[must_use]
    pub fn from_array(bytes: &[u8; INTRO_NOTIFY_SUBSCRIBE_BYTES]) -> Self {
        let (account, rest) = bytes.split_at(ACCOUNT_ID_BYTES);
        let (device, proof) = rest.split_at(1);
        let mut account_id = [0; ACCOUNT_ID_BYTES];
        let mut auth_proof = [0; SIGNATURE_BYTES];
        account_id.copy_from_slice(account);
        auth_proof.copy_from_slice(proof);
        Self {
            account_id,
            device_id: device[0],
            auth_proof,
        }
    }
}

impl fmt::Debug for IntroNotifySubscribe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntroNotifySubscribe")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

/// The subscribe of either notify protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifySubscribe {
    /// A mailbox subscribe, read under `/pigeon/mailbox-notify/1`.
    Mailbox(MailboxNotifySubscribe),
    /// An intro subscribe, read under `/pigeon/intro-notify/1`.
    Intro(IntroNotifySubscribe),
}

impl NotifySubscribe {
    /// Reads the subscribe that `kind` fixes: its length comes from the
    /// protocol id and from nothing in `bytes`.
    ///
    /// # Errors
    /// [`NotifyWireError::SubscribeLength`] unless `bytes` is exactly
    /// [`NotifyKind::subscribe_bytes`] long.
    pub fn decode(kind: NotifyKind, bytes: &[u8]) -> Result<Self, NotifyWireError> {
        match kind {
            NotifyKind::Mailbox => MailboxNotifySubscribe::decode(bytes).map(Self::Mailbox),
            NotifyKind::Intro => IntroNotifySubscribe::decode(bytes).map(Self::Intro),
        }
    }

    /// The kind this subscribe belongs to.
    #[must_use]
    pub const fn kind(&self) -> NotifyKind {
        match self {
            Self::Mailbox(_) => NotifyKind::Mailbox,
            Self::Intro(_) => NotifyKind::Intro,
        }
    }

    /// The bytes of the layout.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Mailbox(subscribe) => subscribe.encode().to_vec(),
            Self::Intro(subscribe) => subscribe.encode().to_vec(),
        }
    }
}

fn length_error(kind: NotifyKind, len: usize) -> NotifyWireError {
    NotifyWireError::SubscribeLength {
        expected: kind.subscribe_bytes(),
        len,
    }
}
