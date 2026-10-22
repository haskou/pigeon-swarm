// SPDX-License-Identifier: AGPL-3.0-only
//! Every size limit of the mailbox protocol (spec §4.5), in one place.
//!
//! Errors, identifiers, the challenge and the mailbox codec all read these
//! values, so they sit below all of them in the module graph. The public paths
//! are the re-exports in [`crate::mailbox`] and [`crate::challenge`].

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
/// in PS-015 blobs travel on the same request-response protocol as control
/// messages. PS-031 moves blobs larger than 64 KiB to the data plane; until
/// then this limit and [`MAX_REQUEST_BYTES`] are knowingly above the cap.
pub const MAX_BLOB_BYTES: usize = 256 * 1024;
/// Largest authorization proof. A signature is far smaller; this only bounds
/// what the node will hand to its `MailboxAuth` port.
pub const MAX_AUTH_PROOF_BYTES: usize = 1024;
/// Most blobs in one `GetResponse`.
pub const MAX_GET_BLOBS: usize = 64;
/// Most blob bytes in one `GetResponse` (sum over all blobs).
///
/// About 1 MiB, also above the 64 KiB control-plane cap of spec §4.3 on
/// purpose, for the same reason as [`MAX_BLOB_BYTES`]; PS-031 moves blobs over
/// 64 KiB to the data plane and this limit is revisited then.
pub const MAX_GET_RESPONSE_BLOB_BYTES: usize = 1024 * 1024;
/// Allowance for protobuf framing (tags and length prefixes, envelope).
const FRAMING_BYTES: usize = 4096;
/// Largest encoded request (above the spec §4.3 64 KiB control-plane cap, see
/// [`MAX_BLOB_BYTES`]).
pub const MAX_REQUEST_BYTES: usize = MAX_BLOB_BYTES + FRAMING_BYTES;
/// Largest encoded response (above the spec §4.3 64 KiB control-plane cap, see
/// [`MAX_GET_RESPONSE_BLOB_BYTES`]).
pub const MAX_RESPONSE_BYTES: usize = MAX_GET_RESPONSE_BLOB_BYTES + FRAMING_BYTES;
/// Allowance for the envelope and field tags of the small requests (one to
/// three bytes per tag and length prefix, three fields at most).
const SMALL_REQUEST_FRAMING_BYTES: usize = 64;
/// Largest encoded `ChallengeRequest`. Anything beyond the mailbox id is
/// unknown fields, which protobuf would skip silently.
pub const MAX_CHALLENGE_REQUEST_BYTES: usize = MAILBOX_ID_BYTES + SMALL_REQUEST_FRAMING_BYTES;
/// Largest encoded `GetRequest`: mailbox id, proof and nonce at their limits.
pub const MAX_GET_REQUEST_BYTES: usize =
    MAILBOX_ID_BYTES + MAX_AUTH_PROOF_BYTES + CHALLENGE_NONCE_BYTES + SMALL_REQUEST_FRAMING_BYTES;
/// Largest encoded `RegisterRequest`: mailbox id, public key, proof and nonce
/// at their limits.
pub const MAX_REGISTER_REQUEST_BYTES: usize = MAILBOX_ID_BYTES
    + MAILBOX_PUBLIC_KEY_BYTES
    + MAX_AUTH_PROOF_BYTES
    + CHALLENGE_NONCE_BYTES
    + SMALL_REQUEST_FRAMING_BYTES;
