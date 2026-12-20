// SPDX-License-Identifier: AGPL-3.0-only
//! Wire of the two notify protocols, `/pigeon/mailbox-notify/1` and
//! `/pigeon/intro-notify/1` (ADR 0036 rules 2 to 5): the protocol ids, the
//! fixed subscribe layouts whose length the id fixes, the status byte and the
//! one-byte frames with the order that allows at most one client byte per node
//! frame.
//!
//! Guaranteed here, before any other code sees a byte: a subscribe is exactly
//! the length of its protocol id (no parser, no end mark); a status or a frame
//! is one byte of a closed set; the exchange machines refuse a frame written
//! before the previous one is answered and a client byte that answers no
//! frame. Time (the heartbeat, the answer limit) is not here, `pigeon-net`
//! holds it. No signature is checked here (no cryptography, ADR 0004).

mod frames;
mod subscribe;
#[cfg(test)]
mod tests;

pub use frames::{
    CLIENT_ALIVE_BYTE, ClientExchange, ClientFrame, NodeExchange, NodeFrame, SubscribeStatus,
};
pub use subscribe::{
    INTRO_NOTIFY_SUBSCRIBE_BYTES, IntroNotifySubscribe, MAILBOX_NOTIFY_SUBSCRIBE_BYTES,
    MailboxNotifySubscribe, NotifySubscribe,
};

/// libp2p protocol name of the mailbox notify stream (ADR 0036 rule 1), opened
/// only on a class U connection.
pub const MAILBOX_NOTIFY_PROTOCOL_NAME: &str = "/pigeon/mailbox-notify/1";

/// libp2p protocol name of the intro notify stream (ADR 0036 rule 1), opened
/// only on a class N connection.
pub const INTRO_NOTIFY_PROTOCOL_NAME: &str = "/pigeon/intro-notify/1";

/// The version that both notify ids carry: the last segment of each (ADR 0012 section 10.2, row
/// V10). A release serves this one version of each and no other.
pub const NOTIFY_PROTOCOL_VERSION: u32 = 1;

/// Notify streams one connection holds at most, from the negotiated stream to
/// its end (ADR 0036 rule 5, first row): a second one is dropped before its
/// first byte is read.
pub const MAX_NOTIFY_STREAMS_PER_CONNECTION: usize = 1;

/// Seconds without a written frame after which the node writes a heartbeat
/// (ADR 0036 rule 4, "Why 30 s").
pub const HEARTBEAT_SECONDS: u64 = 30;

/// Seconds the node waits for the answer to a frame before it ends the
/// stream, and the client for a frame before it treats the stream as dropped
/// (ADR 0036 rule 4, "Dead stream").
pub const ANSWER_SECONDS: u64 = 60;

/// Which of the two notify protocols a stream speaks. The protocol id fixes
/// the length of its subscribe (ADR 0036 rule 3 item 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotifyKind {
    /// `/pigeon/mailbox-notify/1`.
    Mailbox,
    /// `/pigeon/intro-notify/1`.
    Intro,
}

impl NotifyKind {
    /// Both kinds, in the order of the protocol ids above.
    pub const ALL: [Self; 2] = [Self::Mailbox, Self::Intro];

    /// The protocol id of this kind.
    #[must_use]
    pub const fn protocol_name(self) -> &'static str {
        match self {
            Self::Mailbox => MAILBOX_NOTIFY_PROTOCOL_NAME,
            Self::Intro => INTRO_NOTIFY_PROTOCOL_NAME,
        }
    }

    /// The kind whose protocol id is exactly `name`; any other id is `None`.
    #[must_use]
    pub fn from_protocol_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.protocol_name() == name)
    }

    /// The exact length of the subscribe of this kind: 96 or 97 bytes.
    #[must_use]
    pub const fn subscribe_bytes(self) -> usize {
        match self {
            Self::Mailbox => MAILBOX_NOTIFY_SUBSCRIBE_BYTES,
            Self::Intro => INTRO_NOTIFY_SUBSCRIBE_BYTES,
        }
    }
}

/// Why bytes of a notify stream were refused. Carries no key, id or proof
/// byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotifyWireError {
    /// A subscribe whose length is not the one its protocol id fixes.
    #[error("subscribe of {len} bytes, the protocol id fixes {expected}")]
    SubscribeLength {
        /// The length the protocol id fixes.
        expected: usize,
        /// The length received.
        len: usize,
    },
    /// A status byte other than `0x00`, `0x01` or `0x02`.
    #[error("{0:#04x} is not a status byte")]
    NotAStatus(u8),
    /// A node frame other than `0x00` (heartbeat) or `0x01` (notice).
    #[error("{0:#04x} is not a node frame")]
    NotANodeFrame(u8),
    /// A client frame other than `0x00` (alive).
    #[error("{0:#04x} is not a client frame")]
    NotAClientFrame(u8),
    /// The node wrote a frame before the status, or a second status.
    #[error("the status is not the first and only status of the stream")]
    StatusOutOfOrder,
    /// A frame written while the previous one is unanswered.
    #[error("a frame was written before the previous one was answered")]
    FrameBeforeAnswer,
    /// A client byte before the status, or a second byte for one frame.
    #[error("a client byte answers no frame")]
    UnansweredClientByte,
    /// The client has no frame to answer.
    #[error("the client has no frame to answer")]
    NothingToAnswer,
    /// A byte or a write after the stream ended its exchange (a refused
    /// status, or an earlier error).
    #[error("the exchange of the stream has ended")]
    Ended,
}
