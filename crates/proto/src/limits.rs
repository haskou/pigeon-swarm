// SPDX-License-Identifier: AGPL-3.0-only
//! The size limits that the mailbox identifiers and `/pigeon/mailbox/1` share
//! (spec §4.5), in one place.
//!
//! Errors, identifiers, the challenge and the `/1` limits all read these
//! values, so they sit below all of them in the module graph. The public paths
//! are the re-exports in [`crate::mailbox_id`], [`crate::challenge`] and
//! [`crate::mailbox_v1::limits`].

/// Mailbox identifiers are random 256-bit values (spec §4.5).
pub const MAILBOX_ID_BYTES: usize = 32;

/// Length of a challenge nonce: 256 random bits, so guessing one is out of reach.
pub const CHALLENGE_NONCE_BYTES: usize = 32;

/// Length of a mailbox public key: the canonical serialization of a device
/// authentication key, one type byte plus 32 key bytes (ADR 0001).
pub const MAILBOX_PUBLIC_KEY_BYTES: usize = 33;

/// Most bytes accepted for the node peer id inside the signed message. A
/// `libp2p` peer id is at most 64 bytes of digest plus a few of header; the
/// bound only has to fit the one-byte length prefix of the message.
pub const MAX_NODE_PEER_ID_BYTES: usize = 255;

/// Largest blob: the biggest padding bucket of spec §4.5 (4, 16, 64, 256 KiB).
///
/// This exceeds the 64 KiB control-plane message cap of spec §4.3 on purpose:
/// blobs travel on the same request-response protocol as control messages.
/// Card PS-903 (M2.7) moves blobs larger than 64 KiB to the data plane; until
/// then this limit and the request cap of `/pigeon/mailbox/1` are knowingly
/// above the cap, an exception that spec §4.3 states and bounds with the byte
/// budgets of the decision-log row "Mailbox byte budgets: values".
pub const MAX_BLOB_BYTES: usize = 256 * 1024;
/// Most blobs in one `GetResponse`.
pub const MAX_GET_BLOBS: usize = 64;
/// Most blob bytes in one `GetResponse` (sum over all blobs).
///
/// About 1 MiB, also above the 64 KiB control-plane cap of spec §4.3 on
/// purpose, for the same reason as [`MAX_BLOB_BYTES`]; card PS-903 (M2.7) moves
/// blobs over 64 KiB to the data plane and this limit is revisited then.
pub const MAX_GET_RESPONSE_BLOB_BYTES: usize = 1024 * 1024;
/// Allowance for protobuf framing (tags and length prefixes, envelope).
const FRAMING_BYTES: usize = 4096;
/// Largest encoded response (above the spec §4.3 64 KiB control-plane cap, see
/// [`MAX_GET_RESPONSE_BLOB_BYTES`]).
pub const MAX_RESPONSE_BYTES: usize = MAX_GET_RESPONSE_BLOB_BYTES + FRAMING_BYTES;
