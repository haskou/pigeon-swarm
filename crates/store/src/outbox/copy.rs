// SPDX-License-Identifier: AGPL-3.0-only
//! The queued copy and its stored value.
//!
//! Format 4, exact, no trailing byte: the format byte, the message id (16), the
//! sequence (`u64` big-endian: the place of the copy in the queue of its
//! address, assigned only by `enqueue_in`), the enqueue time (`u64` big-endian,
//! unix seconds), the route byte (`0x01` mailbox put, `0x02` intro, `0x03`
//! mailbox put of a message that had a copy by intro), the network id and, for
//! an intro only, the custodian node peer id, each behind a one-byte length (1
//! to 255), the attempt byte (`0x00` control, `0x01` first, `0x02` re-seal), the
//! history index (`u64` big-endian, 0 for a control copy), for a text copy only
//! the canonical base key of the session state the blob was sealed on (33), then
//! the blob behind a four-byte length (1 to `MAX_BLOB_BYTES`). An older format
//! has no reader. The blob names a contact's device: the type has no `Debug`,
//! `Display`, `Clone` or serialization. Layout: ADR 0021 section 2.6.2.

use pigeon_core::outbox::{
    MAX_QUEUED_VALUE_BYTES, MESSAGE_ID_LEN, MessageId,
    attempt::Attempt,
    inbox_read::{AckPlace, AckReach},
    state::CopyKind,
};
use pigeon_core::record::{RecordReader, RecordWriter, require_canonical};
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;
use pigeon_proto::challenge::MAX_NODE_PEER_ID_BYTES;
use pigeon_proto::identity_records::MAX_NETWORK_ID_BYTES;
use pigeon_proto::mailbox_v1::limits::MAX_BLOB_BYTES;

use super::state_key::{SealedBlob, StateBaseKey};
use crate::error::{OutboxError, StoreError};

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 4;

/// The route byte of a mailbox put.
const ROUTE_MAILBOX: u8 = 0x01;

/// The route byte of an intro blob, offered first to the custodian it names.
const ROUTE_INTRO: u8 = 0x02;

/// The route byte of a mailbox put of a message that had a copy by intro.
const ROUTE_MAILBOX_AFTER_INTRO: u8 = 0x03;

/// Where a queued copy goes, always inside the one network of its send.
#[derive(PartialEq, Eq)]
pub enum Route {
    /// A put to the mailbox of the device, through any node that serves it, by
    /// the grant of this network.
    Mailbox {
        /// The id bytes of the network of the send, 1 to 255.
        network: Vec<u8>,
    },
    /// An intro blob, sealed at this custodian, which is the node asked first.
    Intro {
        /// The id bytes of the network of the send, 1 to 255.
        network: Vec<u8>,
        /// The node peer id of the custodian, 1 to 255 bytes.
        custodian: Vec<u8>,
    },
}

impl Route {
    /// The id bytes of the network of the send.
    #[must_use]
    pub fn network(&self) -> &[u8] {
        match self {
            Self::Mailbox { network } | Self::Intro { network, .. } => network,
        }
    }

    /// Where the acknowledgement of a copy that goes by this route may arrive.
    const fn ack_reach(&self) -> AckReach {
        match self {
            Self::Mailbox { .. } => AckReach::OwnNetwork,
            Self::Intro { .. } => AckReach::EveryNetwork,
        }
    }
}

/// One sealed copy, ready to be sent: its identity, the time it was queued,
/// its route, its attempt, the state a text was sealed on and the blob.
#[derive(PartialEq, Eq)]
pub struct QueuedCopy {
    id: MessageId,
    sequence: u64,
    enqueued_at: u64,
    route: Route,
    ack_reach: AckReach,
    attempt: Attempt,
    /// The base key of the state the blob was sealed on: a text copy has one, a control copy none.
    state: Option<StateBaseKey>,
    blob: Vec<u8>,
}

impl QueuedCopy {
    /// The copy `sealed` of message `id`, queued at `enqueued_at` (unix seconds),
    /// as `attempt` of its message. A text copy keeps the state it was sealed on;
    /// a control copy is never sealed again and keeps none.
    ///
    /// # Errors
    /// [`OutboxError::CopyInvalid`] for an empty blob, a blob above
    /// `MAX_BLOB_BYTES`, a route with no network id or one longer than
    /// `MAX_NETWORK_ID_BYTES`, an intro route with no custodian or one longer
    /// than `MAX_NODE_PEER_ID_BYTES`.
    pub fn new(
        id: MessageId,
        enqueued_at: u64,
        route: Route,
        attempt: Attempt,
        sealed: SealedBlob<'_>,
    ) -> Result<Self, StoreError> {
        let state = match attempt.kind() {
            CopyKind::Control => None,
            CopyKind::Message(_) => Some(sealed.state),
        };
        Self::of_parts(
            id,
            enqueued_at,
            route,
            attempt,
            state,
            sealed.bytes.to_vec(),
        )
        .ok_or_else(|| OutboxError::CopyInvalid.into())
    }

    /// The copy of these parts, or `None` for a blob or a route that the layout refuses.
    fn of_parts(
        id: MessageId,
        enqueued_at: u64,
        route: Route,
        attempt: Attempt,
        state: Option<StateBaseKey>,
        blob: Vec<u8>,
    ) -> Option<Self> {
        let network_fits = (1..=MAX_NETWORK_ID_BYTES).contains(&route.network().len());
        let custodian_fits = match &route {
            Route::Mailbox { .. } => true,
            Route::Intro { custodian, .. } => {
                (1..=MAX_NODE_PEER_ID_BYTES).contains(&custodian.len())
            }
        };
        let blob_fits = (1..=MAX_BLOB_BYTES).contains(&blob.len());
        (network_fits && custodian_fits && blob_fits).then_some(Self {
            id,
            sequence: 0,
            enqueued_at,
            ack_reach: route.ack_reach(),
            route,
            attempt,
            state,
            blob,
        })
    }

    /// The identity of the copy.
    #[must_use]
    pub const fn id(&self) -> &MessageId {
        &self.id
    }

    /// The place of the copy in the queue of its address: the lowest goes
    /// first. Only `enqueue_in` assigns it, so a copy built by
    /// [`QueuedCopy::new`] holds 0 until it is stored; the copy that
    /// `head_of_line` returns holds its stored sequence.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// When the copy was queued, in unix seconds. Used for expiry only, never
    /// for order.
    #[must_use]
    pub const fn enqueued_at(&self) -> u64 {
        self.enqueued_at
    }

    /// Where the copy goes.
    #[must_use]
    pub const fn route(&self) -> &Route {
        &self.route
    }

    /// Where the acknowledgement of the message may arrive: of this copy, or of an earlier copy
    /// that this one replaces.
    #[must_use]
    pub fn ack_place(&self) -> AckPlace<'_> {
        AckPlace {
            network: self.route.network(),
            reach: self.ack_reach,
        }
    }

    /// Which attempt of its message the copy is, with the history row of a
    /// text copy.
    #[must_use]
    pub const fn attempt(&self) -> Attempt {
        self.attempt
    }

    /// The base key of the session state a text copy was sealed on; `None` for a control copy.
    #[must_use]
    pub const fn state(&self) -> Option<StateBaseKey> {
        self.state
    }

    /// The sealed blob.
    #[must_use]
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }

    /// The stored value of the copy at `sequence`. A copy built by
    /// [`QueuedCopy::new`] always fits the layout, so this does not fail.
    pub(super) fn encode_at(&self, sequence: u64) -> Vec<u8> {
        self.encode_after(AckReach::OwnNetwork, sequence)
    }

    /// As [`QueuedCopy::encode_at`], for a copy that replaces one acknowledged within `earlier`: a
    /// message that had a copy by intro may be acknowledged in any network, whatever its next
    /// route.
    pub(super) fn encode_after(&self, earlier: AckReach, sequence: u64) -> Vec<u8> {
        let mut out = RecordWriter::new(FORMAT);
        out.put(self.id.as_bytes());
        out.put_u64(sequence);
        out.put_u64(self.enqueued_at);
        out.put_u8(match (&self.route, self.ack_reach.with(earlier)) {
            (Route::Intro { .. }, _) => ROUTE_INTRO,
            (Route::Mailbox { .. }, AckReach::OwnNetwork) => ROUTE_MAILBOX,
            (Route::Mailbox { .. }, AckReach::EveryNetwork) => ROUTE_MAILBOX_AFTER_INTRO,
        });
        put_short(&mut out, self.route.network());
        if let Route::Intro { custodian, .. } = &self.route {
            put_short(&mut out, custodian);
        }
        out.put_u8(self.attempt.as_byte());
        out.put_u64(self.attempt.history_index());
        if let Some(state) = &self.state {
            out.put(state.as_bytes());
        }
        out.put_u32(u32::try_from(self.blob.len()).unwrap_or(u32::MAX));
        out.put(&self.blob);
        out.finish()
    }

    /// The copy a stored value holds, or `None` for a value that is not
    /// exactly the canonical encoding of one copy.
    pub(super) fn decode(value: &[u8]) -> Option<Self> {
        if value.len() > MAX_QUEUED_VALUE_BYTES {
            return None;
        }
        let mut reader = RecordReader::open(value, FORMAT).ok()?;
        let id = MessageId::from_bytes(reader.array::<MESSAGE_ID_LEN>().ok()?);
        let sequence = reader.u64().ok()?;
        let enqueued_at = reader.u64().ok()?;
        let route_byte = reader.u8().ok()?;
        let network = reader.prefixed_u8().ok()?.to_vec();
        let (route, ack_reach) = match route_byte {
            ROUTE_MAILBOX => (Route::Mailbox { network }, AckReach::OwnNetwork),
            ROUTE_MAILBOX_AFTER_INTRO => (Route::Mailbox { network }, AckReach::EveryNetwork),
            ROUTE_INTRO => {
                let custodian = reader.prefixed_u8().ok()?.to_vec();
                (Route::Intro { network, custodian }, AckReach::EveryNetwork)
            }
            _ => return None,
        };
        let attempt_byte = reader.u8().ok()?;
        let attempt = Attempt::from_parts(attempt_byte, reader.u64().ok()?)?;
        let state = match attempt.kind() {
            CopyKind::Control => None,
            CopyKind::Message(_) => {
                Some(StateBaseKey::from_bytes(&reader.array::<BASE_KEY_BYTES>().ok()?).ok()?)
            }
        };
        let blob = reader.prefixed_u32().ok()?.to_vec();
        reader.finish().ok()?;
        let copy = Self {
            sequence,
            ack_reach,
            ..Self::of_parts(id, enqueued_at, route, attempt, state, blob)?
        };
        require_canonical(value, &copy.encode_at(sequence)).ok()?;
        Some(copy)
    }
}

/// Writes `bytes` behind their one-byte length, to which every maker of a copy bounds them.
pub(super) fn put_short(out: &mut RecordWriter, bytes: &[u8]) {
    out.put_u8(u8::try_from(bytes.len()).unwrap_or(u8::MAX));
    out.put(bytes);
}

// The fixed part of the stored value is the constant that core derives the
// largest value from.
const _: () = assert!(
    1 + MESSAGE_ID_LEN
        + 8
        + 8
        + 1
        + (1 + MAX_NETWORK_ID_BYTES)
        + (1 + MAX_NODE_PEER_ID_BYTES)
        + 1
        + 8
        + BASE_KEY_BYTES
        + 4
        + MAX_BLOB_BYTES
        == MAX_QUEUED_VALUE_BYTES
);

#[cfg(test)]
mod tests;
