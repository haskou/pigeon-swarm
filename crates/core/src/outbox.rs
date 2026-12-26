// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the durable outbox of sealed copies, as pure values: the
//! validated settings ([`settings`]), the delivery state table ([`state`]),
//! the attempt a copy is ([`attempt`]), the time rules ([`timing`]), what is left
//! of an account's outbox ([`left`]), the
//! verdict on a text kept until its keys arrive ([`pending`]), the verdict
//! on a copy that no acknowledgement answered ([`reseal`]) and the read of the
//! own mailbox that must come before that verdict ends or seals a copy
//! ([`inbox_read`]). No store, clock, network or randomness of its own: the
//! caller injects the time and the draw, and the rows live in `pigeon-store`.
//!
//! A copy is queued in the transaction that seals it and leaves the queue once.
//! A control copy ends as one terminal state; a message copy waits for its
//! acknowledgement and is sealed again once when none comes. Delivery is at
//! least once: a crash after a node took the copy and before the state is
//! stored sends it again, and the receiver drops the replay.

use pigeon_crypto::{random::message_id::message_id_bytes, session::seen_base_key::BASE_KEY_BYTES};
use pigeon_proto::{
    challenge::MAX_NODE_PEER_ID_BYTES, identity_records::MAX_NETWORK_ID_BYTES,
    mailbox_v1::limits::MAX_BLOB_BYTES,
};

pub mod attempt;
pub mod inbox_read;
pub mod left;
pub mod pending;
pub mod reseal;
pub mod settings;
pub mod state;
pub mod timing;

pub use pigeon_crypto::random::message_id::MESSAGE_ID_LEN;

/// The fixed part of a stored queued copy, in bytes, with the longest network id and node
/// peer id: format byte, message id, sequence, enqueue time, route byte,
/// the length byte and up to 255 bytes of network id, the length byte and up to 255 bytes of
/// custodian peer id (intro only), the attempt byte, the history index, the base key of the
/// session state of a text copy, blob length.
pub const MAX_QUEUED_HEADER_BYTES: usize = 1
    + MESSAGE_ID_LEN
    + 8
    + 8
    + 1
    + (1 + MAX_NETWORK_ID_BYTES)
    + (1 + MAX_NODE_PEER_ID_BYTES)
    + 1
    + 8
    + BASE_KEY_BYTES
    + 4;

/// The longest stored queued copy: the fixed part and the largest blob a node
/// takes. A value above it is refused before any field is read.
pub const MAX_QUEUED_VALUE_BYTES: usize = MAX_QUEUED_HEADER_BYTES + MAX_BLOB_BYTES;

/// The message id: 16 random bytes drawn once when a text is first sent, never
/// derived from the content, so two equal messages differ. It rides inside the
/// text, and every copy of that message keeps it: a re-seal, and the copy of the
/// next route. A message sent again by hand is a new message with a new id.
///
/// Public data: a delivery report carries it. It names no key or address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId([u8; MESSAGE_ID_LEN]);

impl MessageId {
    /// A new id of 16 bytes from the operating-system generator of
    /// `pigeon-crypto` (ADR 0013 row 35), never derived from the content. The
    /// one caller is the seal path of the sdk, once per queued copy.
    #[must_use]
    pub fn fresh() -> Self {
        Self(message_id_bytes())
    }

    /// The id made of `bytes`, which the caller drew from `pigeon-crypto`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MESSAGE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The bytes of the id.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1 format byte, 16 id, 8 sequence, 8 time, route byte, network length byte, up to 255 network
    /// bytes, custodian length byte, up to 255 custodian bytes, the attempt byte, the 8 byte
    /// history index, the 33 byte base key and the 4 byte blob length: written out as a number.
    #[test]
    fn the_largest_stored_header_is_592_bytes() {
        assert_eq!(MAX_QUEUED_HEADER_BYTES, 592);
    }

    #[test]
    fn the_largest_stored_copy_is_the_header_and_the_largest_blob() {
        assert_eq!(MAX_QUEUED_VALUE_BYTES, 262_736);
    }

    #[test]
    fn a_fresh_message_id_is_drawn_each_time() {
        let first = MessageId::fresh();
        let second = MessageId::fresh();
        assert_ne!(first, second);
        assert_ne!(first.as_bytes(), &[0; MESSAGE_ID_LEN]);
    }

    #[test]
    fn a_message_id_is_its_16_bytes() {
        let id = MessageId::from_bytes([7; MESSAGE_ID_LEN]);
        assert_eq!(id.as_bytes(), &[7; 16]);
        assert_eq!(MESSAGE_ID_LEN, 16);
    }
}
