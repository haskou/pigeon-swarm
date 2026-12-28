// SPDX-License-Identifier: AGPL-3.0-only
//! The validated application types of `/pigeon/mailbox/1` and their `Debug`
//! forms, which never show blob, signature or key bytes.
//!
//! Every length is fixed by the type (arrays), so a value of these types has
//! one encoding. The limits that depend on content (blob size, blob count) are
//! checked in [`super::request`] and [`super::response`]; the protobuf
//! mapping is there too.

use std::fmt;

use super::{
    ChallengePurpose, CloseLinking, ConfirmIntro, ConfirmLinkingIntro, ConfirmMailbox,
    FetchLinkingBundle, IntroBlobName, IntroQueueKey, IntroTicket, LinkingBundleBytes, Register,
    limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
    wire::ErrorCode,
};
use crate::{challenge::ChallengeNonce, mailbox_id::MailboxId};

/// The proof of a `Put`: the sender's clock and the write key's signature over
/// the `pigeon.mailbox-put.v1` message (ADR 0021 §2.5). Stored with the blob,
/// 72 bytes, so a replica can verify it later.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WriteProof {
    /// Milliseconds since the Unix epoch on the sender's clock.
    pub timestamp_ms: u64,
    /// `XEdDSA` signature by the write key.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl fmt::Debug for WriteProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteProof")
            .field("timestamp_ms", &self.timestamp_ms)
            .finish_non_exhaustive()
    }
}

/// Store one blob in a mailbox.
///
/// `Debug` shows the truncated mailbox id and the blob length, never its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Put {
    /// Target mailbox.
    pub mailbox_id: MailboxId,
    /// Opaque ciphertext, `1..=MAX_BLOB_BYTES` bytes.
    pub blob: Vec<u8>,
    /// A peer with replica treatment is replicating a blob it already
    /// accepted. The node refuses it from a client (ADR 0021 §2.5 step 1).
    pub replica: bool,
    /// The write permission.
    pub proof: WriteProof,
}

impl fmt::Debug for Put {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Put")
            .field("mailbox_id", &self.mailbox_id)
            .field("blob_len", &self.blob.len())
            .field("replica", &self.replica)
            .field("proof", &self.proof)
            .finish()
    }
}

/// Read a mailbox.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Get {
    /// Source mailbox.
    pub mailbox_id: MailboxId,
    /// `XEdDSA` signature by the mailbox key over the read message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
    /// The nonce of a mailbox read challenge that `auth_proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for Get {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Get")
            .field("mailbox_id", &self.mailbox_id)
            .field("challenge_nonce", &self.challenge_nonce)
            .finish_non_exhaustive()
    }
}

/// Ask a node for a one-time challenge. Only the requestable purposes exist
/// here: a request for [`ChallengePurpose::IntroTicket`] cannot be built or
/// decoded (ADR 0021 §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeRequest {
    /// Purpose mailbox read; the subject is the mailbox id.
    MailboxRead(MailboxId),
    /// Purpose intro read; the subject is the intro queue key.
    IntroRead(IntroQueueKey),
    /// Purpose linking close; the subject is the intro queue key of the
    /// temporary account with device 1 (ADR 0025 §2.5).
    LinkingClose(IntroQueueKey),
    /// Purpose network access; the subject is the account id (ADR 0039 section
    /// 2.1).
    NetworkAccess([u8; ACCOUNT_ID_BYTES]),
}

impl ChallengeRequest {
    /// The purpose the challenge is for.
    #[must_use]
    pub const fn purpose(&self) -> ChallengePurpose {
        match self {
            Self::MailboxRead(_) => ChallengePurpose::MailboxRead,
            Self::IntroRead(_) => ChallengePurpose::IntroRead,
            Self::LinkingClose(_) => ChallengePurpose::LinkingClose,
            Self::NetworkAccess(_) => ChallengePurpose::NetworkAccess,
        }
    }

    /// The 32 bytes the challenge is bound to: the mailbox id, the intro queue key
    /// or the account id.
    #[must_use]
    pub const fn subject(&self) -> &[u8; 32] {
        match self {
            Self::MailboxRead(mailbox_id) => mailbox_id.as_bytes(),
            Self::IntroRead(queue_key) | Self::LinkingClose(queue_key) => queue_key.as_bytes(),
            Self::NetworkAccess(account_id) => account_id,
        }
    }
}

/// Ask the custodian node for an intro ticket for one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReserveIntro {
    /// The target account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The target device, `1..=127`.
    pub device_id: u8,
}

/// Write one stranger's blob into an intro queue, spending a ticket. There is
/// no replica flag: an intro write never has replica treatment.
///
/// `Debug` shows the truncated ticket and the blob length, never its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct PutIntro {
    /// The target account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The target device, `1..=127`.
    pub device_id: u8,
    /// The ticket `ReserveIntro` issued.
    pub ticket: IntroTicket,
    /// Opaque ciphertext, `1..=MAX_BLOB_BYTES` bytes; the node enforces the
    /// bucket minimum of ADR 0021 §2.7.
    pub blob: Vec<u8>,
}

impl fmt::Debug for PutIntro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutIntro")
            .field("device_id", &self.device_id)
            .field("ticket", &self.ticket)
            .field("blob_len", &self.blob.len())
            .finish_non_exhaustive()
    }
}

/// Read an intro queue.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReadIntro {
    /// The queue's account.
    pub account_id: [u8; ACCOUNT_ID_BYTES],
    /// The queue's device, `1..=127`.
    pub device_id: u8,
    /// `XEdDSA` signature by the device authentication key over the intro
    /// read message.
    pub auth_proof: [u8; SIGNATURE_BYTES],
    /// The nonce of an intro read challenge that `auth_proof` signs.
    pub challenge_nonce: ChallengeNonce,
}

impl fmt::Debug for ReadIntro {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadIntro")
            .field("device_id", &self.device_id)
            .field("challenge_nonce", &self.challenge_nonce)
            .finish_non_exhaustive()
    }
}

/// A validated request.
///
/// Not `Clone` and not `PartialEq`: a `Register` may carry an admission token,
/// a secret type that is neither (ADR 0021 section 2.3.1).
#[derive(Debug)]
pub enum Request {
    /// `PutRequest`.
    Put(Put),
    /// `GetRequest`.
    Get(Get),
    /// `ChallengeRequest`.
    Challenge(ChallengeRequest),
    /// `RegisterRequest`: the registration record and the admission token, if
    /// any (ADR 0021 §2.3).
    Register(Register),
    /// `ReserveIntroRequest`.
    ReserveIntro(ReserveIntro),
    /// `PutIntroRequest`.
    PutIntro(PutIntro),
    /// `ReadIntroRequest`.
    ReadIntro(ReadIntro),
    /// `PublishLinkingBundleRequest`: the new device publishes its temporary
    /// bundle (ADR 0025 §2.6.1).
    PublishLinkingBundle(LinkingBundleBytes),
    /// `FetchLinkingBundleRequest`: the existing device fetches it (§2.6.4).
    FetchLinkingBundle(FetchLinkingBundle),
    /// `CloseLinkingRequest`: the new device withdraws the invitation (§2.6.5).
    CloseLinking(CloseLinking),
    /// `ConfirmLinkingIntroRequest`: the new device deletes blobs of its
    /// temporary intro queue that it has processed (§2.8.3).
    ConfirmLinkingIntro(ConfirmLinkingIntro),
    /// `ConfirmMailboxRequest`: the reader of a mailbox confirms blobs it has
    /// processed, proven by the mailbox key (ADR 0021 §2.8, §2.11).
    ConfirmMailbox(ConfirmMailbox),
    /// `ConfirmIntroRequest`: a device confirms blobs of its intro queue,
    /// proven by its device authentication key (ADR 0021 §2.7).
    ConfirmIntro(ConfirmIntro),
}

/// A validated response.
///
/// `Debug` shows only the number and total size of the blobs, never their bytes.
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// `PutResponse`: the blob is stored (or was already, a retry).
    Put,
    /// `GetResponse`: the blobs, oldest first.
    Get {
        /// The mailbox contents returned.
        blobs: Vec<Vec<u8>>,
    },
    /// `RegisterResponse`: the record is registered (or already was).
    Register,
    /// `ChallengeResponse`: a one-time nonce to sign.
    Challenge {
        /// The nonce the node issued.
        nonce: ChallengeNonce,
    },
    /// `ReserveIntroResponse`: the single-use ticket.
    ReserveIntro {
        /// The ticket for one `PutIntro`.
        ticket: IntroTicket,
    },
    /// `PutIntroResponse`: the blob is stored in the intro queue.
    PutIntro,
    /// `ReadIntroResponse`: the intro blobs, oldest first, and their names.
    ReadIntro {
        /// The queue contents returned.
        blobs: Vec<Vec<u8>>,
        /// One name per blob, in the order of `blobs`: the `SHA-256` of the
        /// blob (ADR 0025 §2.8.3). Identical blobs share a name.
        names: Vec<IntroBlobName>,
    },
    /// `PublishLinkingBundleResponse`: the bundle is stored (or already was,
    /// a byte-identical retry).
    PublishLinkingBundle,
    /// `FetchLinkingBundleResponse`: the bundle as it was published.
    FetchLinkingBundle {
        /// The 1 881 bundle bytes.
        bundle: LinkingBundleBytes,
    },
    /// `CloseLinkingResponse`: the invitation is gone.
    CloseLinking,
    /// `ConfirmLinkingIntroResponse`: the named blobs that were still stored
    /// are gone. It does not say how many there were.
    ConfirmLinkingIntro,
    /// `ConfirmMailboxResponse`: the confirm is taken. It does not say whether
    /// any named blob was stored.
    ConfirmMailbox,
    /// `ConfirmIntroResponse`: the confirm is taken. It does not say whether
    /// any named blob was stored.
    ConfirmIntro,
    /// `TimestampRefusedResponse`: the `Put` timestamp is outside the replay
    /// window. Carries the node's clock so the client can correct its offset
    /// (ADR 0021 §2.5 step 4).
    TimestampRefused {
        /// The node's time, milliseconds since the Unix epoch.
        node_time_ms: u64,
    },
    /// `ErrorResponse`.
    Error(ErrorCode),
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let blobs = |f: &mut fmt::Formatter<'_>, name: &str, blobs: &[Vec<u8>]| {
            f.debug_struct(name)
                .field("blobs", &blobs.len())
                .field("blob_bytes", &blobs.iter().map(Vec::len).sum::<usize>())
                .finish()
        };
        match self {
            Self::Put => f.write_str("Put"),
            Self::Register => f.write_str("Register"),
            Self::PutIntro => f.write_str("PutIntro"),
            Self::PublishLinkingBundle => f.write_str("PublishLinkingBundle"),
            Self::CloseLinking => f.write_str("CloseLinking"),
            Self::ConfirmLinkingIntro => f.write_str("ConfirmLinkingIntro"),
            Self::ConfirmMailbox => f.write_str("ConfirmMailbox"),
            Self::ConfirmIntro => f.write_str("ConfirmIntro"),
            Self::FetchLinkingBundle { bundle } => f
                .debug_struct("FetchLinkingBundle")
                .field("bundle", bundle)
                .finish(),
            Self::Get { blobs: list } => blobs(f, "Get", list),
            Self::ReadIntro { blobs: list, .. } => blobs(f, "ReadIntro", list),
            Self::Challenge { nonce } => f.debug_struct("Challenge").field("nonce", nonce).finish(),
            Self::ReserveIntro { ticket } => f
                .debug_struct("ReserveIntro")
                .field("ticket", ticket)
                .finish(),
            Self::TimestampRefused { node_time_ms } => f
                .debug_struct("TimestampRefused")
                .field("node_time_ms", node_time_ms)
                .finish(),
            Self::Error(code) => f.debug_tuple("Error").field(code).finish(),
        }
    }
}
