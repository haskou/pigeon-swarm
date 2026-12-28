// SPDX-License-Identifier: AGPL-3.0-only
//! The identifiers and the challenge purpose that only `/pigeon/mailbox/1`
//! knows: the intro queue key, the intro ticket and what a challenge is for.

use std::fmt;

use super::{
    MailboxField, MailboxV1Error, exact,
    limits::{INTRO_QUEUE_KEY_BYTES, INTRO_TICKET_BYTES},
    wire,
};

/// The key of a device's intro queue: `SHA-256` over the registered prefix, the
/// account id and the device id (ADR 0021 §2.7). The subject of an intro read
/// challenge. `pigeon-crypto` derives it; this crate only carries it.
///
/// Not secret, but `Debug` shows only the first four bytes, like `MailboxId`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntroQueueKey([u8; INTRO_QUEUE_KEY_BYTES]);

impl IntroQueueKey {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; INTRO_QUEUE_KEY_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; INTRO_QUEUE_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for IntroQueueKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IntroQueueKey({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// A single-use intro ticket issued by `ReserveIntro` (ADR 0021 §2.7). A type
/// of its own, so a read challenge nonce cannot be passed where a ticket is
/// expected.
///
/// `Debug` shows only the first four bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntroTicket([u8; INTRO_TICKET_BYTES]);

impl IntroTicket {
    /// Wraps 32 bytes.
    #[must_use]
    pub const fn new(bytes: [u8; INTRO_TICKET_BYTES]) -> Self {
        Self(bytes)
    }

    /// The raw bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; INTRO_TICKET_BYTES] {
        &self.0
    }

    pub(super) fn from_wire(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        exact(bytes, MailboxField::Ticket).map(Self)
    }
}

impl fmt::Debug for IntroTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IntroTicket({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl IntroQueueKey {
    pub(super) fn from_wire(bytes: &[u8]) -> Result<Self, MailboxV1Error> {
        exact(bytes, MailboxField::Subject).map(Self)
    }
}

/// What a challenge entry of the node may be redeemed for (ADR 0021 §2.4). A
/// redemption must match the purpose, the subject, the nonce and the
/// authenticated peer id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChallengePurpose {
    /// Subject: the mailbox id. Issued by `Challenge`, redeemed by `Get` and
    /// the mailbox confirm.
    MailboxRead,
    /// Subject: the intro queue key. Issued by `Challenge`, redeemed by
    /// `ReadIntro` and the intro confirm.
    IntroRead,
    /// Subject: the intro queue key. Issued by `ReserveIntro` only, redeemed by
    /// `PutIntro` only. It is never a valid `Challenge` request.
    IntroTicket,
    /// Subject: the intro queue key of (temporary account, device 1). Issued
    /// by `Challenge`, redeemed by `CloseLinking` only (ADR 0025 §2.5).
    LinkingClose,
    /// Subject: the account id. Issued by `Challenge`, redeemed by `ProveAccess`
    /// of the directory protocol only (ADR 0039 section 2.1).
    NetworkAccess,
}

impl ChallengePurpose {
    /// Whether a `Challenge` request may name this purpose. `IntroTicket` is
    /// not requestable: an intro ticket can never be had without passing the
    /// intro limiter (ADR 0021 §2.4).
    #[must_use]
    pub const fn is_requestable(self) -> bool {
        !matches!(self, Self::IntroTicket)
    }

    pub(super) fn from_wire(value: i32) -> Result<Self, MailboxV1Error> {
        match wire::ChallengePurpose::try_from(value) {
            Ok(wire::ChallengePurpose::MailboxRead) => Ok(Self::MailboxRead),
            Ok(wire::ChallengePurpose::IntroRead) => Ok(Self::IntroRead),
            Ok(wire::ChallengePurpose::IntroTicket) => Ok(Self::IntroTicket),
            Ok(wire::ChallengePurpose::LinkingClose) => Ok(Self::LinkingClose),
            Ok(wire::ChallengePurpose::NetworkAccess) => Ok(Self::NetworkAccess),
            Ok(wire::ChallengePurpose::Unspecified) | Err(_) => {
                Err(MailboxV1Error::UnknownPurpose(value))
            }
        }
    }

    pub(super) const fn to_wire(self) -> wire::ChallengePurpose {
        match self {
            Self::MailboxRead => wire::ChallengePurpose::MailboxRead,
            Self::IntroRead => wire::ChallengePurpose::IntroRead,
            Self::IntroTicket => wire::ChallengePurpose::IntroTicket,
            Self::LinkingClose => wire::ChallengePurpose::LinkingClose,
            Self::NetworkAccess => wire::ChallengePurpose::NetworkAccess,
        }
    }
}
