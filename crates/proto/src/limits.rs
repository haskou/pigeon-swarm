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

/// Most bytes of the node peer id inside the signed message: the largest value
/// of its one-byte length prefix, "the node peer id of 1 to 255 bytes" (ADR 0014
/// section 2.5.1). A `libp2p` peer id is at most 64 bytes of digest plus a few of
/// header, well inside it.
pub const MAX_NODE_PEER_ID_BYTES: usize = 255;

// The bound is the width of the length prefix: a larger value would have no
// prefix, a smaller one would have to be checked by the function below.
const _: () = assert!(MAX_NODE_PEER_ID_BYTES == u8::MAX as usize);

/// The one-byte length prefix of `node_peer_id` in a node-bound signed message
/// (ADR 0021 section 2.4; ADR 0014 section 2.6 rule 3): `None` for an empty id
/// or one longer than [`MAX_NODE_PEER_ID_BYTES`], which does not fit the prefix.
/// Each builder maps `None` to its own error.
#[must_use]
pub fn node_peer_id_length_prefix(node_peer_id: &[u8]) -> Option<u8> {
    u8::try_from(node_peer_id.len())
        .ok()
        .filter(|length| *length > 0)
}

/// Largest blob: the biggest padding bucket of spec §4.5 (4, 16, 64, 256 KiB).
///
/// This exceeds the 64 KiB control-plane message cap of spec §4.3 on purpose:
/// blobs travel on the same request-response protocol as control messages.
/// Blobs larger than 64 KiB move to the data plane in M2.7; until
/// then this limit and the request cap of `/pigeon/mailbox/1` are knowingly
/// above the cap, an exception that spec §4.3 states and bounds with the byte
/// budgets of the decision-log row "Mailbox byte budgets: values".
pub const MAX_BLOB_BYTES: usize = 256 * 1024;

/// The smallest blob a node stores in an intro queue: one byte more than the
/// smallest padding bucket, 4 KiB (ADR 0021 section 2.7, `PutIntro` step 2). A
/// node refuses a shorter blob before it redeems the ticket (`IntroService::put`),
/// and a sender refuses it first, before it takes a ticket at all.
///
/// Until the outer pad makes every blob exactly one bucket, the stored blob is a
/// little shorter than its bucket, so a floor at the 16 KiB bucket would refuse
/// every real first message; the check then becomes exactly 16, 64 or 256 KiB.
pub const MIN_INTRO_BLOB_BYTES: usize = 4 * 1024 + 1;
/// Most blobs in one `GetResponse`.
pub const MAX_GET_BLOBS: usize = 64;
/// Most blob bytes in one `GetResponse` (sum over all blobs).
///
/// About 1 MiB, also above the 64 KiB control-plane cap of spec §4.3 on
/// purpose, for the same reason as [`MAX_BLOB_BYTES`]; M2.7 moves blobs over
/// 64 KiB to the data plane and this limit is revisited then.
pub const MAX_GET_RESPONSE_BLOB_BYTES: usize = 1024 * 1024;
/// Allowance for protobuf framing (tags and length prefixes, envelope).
const FRAMING_BYTES: usize = 4096;
/// Largest encoded response (above the spec §4.3 64 KiB control-plane cap, see
/// [`MAX_GET_RESPONSE_BLOB_BYTES`]).
pub const MAX_RESPONSE_BYTES: usize = MAX_GET_RESPONSE_BLOB_BYTES + FRAMING_BYTES;

#[cfg(test)]
mod tests {
    use super::*;

    /// The case table of the peer-id length rule; each builder that uses it
    /// keeps one wiring test.
    #[test]
    fn a_peer_id_of_1_to_the_bound_has_its_length_as_prefix_and_an_empty_one_or_one_above_the_bound_has_none()
     {
        for (length, prefix) in [
            (0, None),
            (1, Some(1)),
            (3, Some(3)),
            (MAX_NODE_PEER_ID_BYTES, Some(255)),
            (MAX_NODE_PEER_ID_BYTES + 1, None),
            (MAX_NODE_PEER_ID_BYTES + 2, None),
        ] {
            assert_eq!(
                node_peer_id_length_prefix(&vec![9; length]),
                prefix,
                "{length} bytes"
            );
        }
    }

    /// The floor is the smallest bucket plus one byte (ADR 0021 section 2.7, `PutIntro` step 2),
    /// as a plain number so that a changed formula shows; `pigeon-libp2p-client` pins it to the
    /// bucket list of `pigeon-core`, which this crate cannot name.
    #[test]
    fn the_smallest_intro_blob_is_one_byte_above_4_kib() {
        assert_eq!(MIN_INTRO_BLOB_BYTES, 4097);
    }
}
