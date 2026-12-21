// SPDX-License-Identifier: AGPL-3.0-only
//! The sizes and caps of `/pigeon/mailbox/1` (ADR 0021 §2.3 to §2.7, §2.12),
//! in one place, with the compile-time checks that the largest message the
//! field rules allow fits its cap.
//!
//! The blob, blob-count and response-blob limits are the ones the retired `/0`
//! had (spec §4.5; ADR 0021 §2.12: "keeps the limits of `pigeon-proto`"),
//! re-exported from the shared limits module. Only the lengths the new messages add are
//! defined here.

use crate::identity_records::CLASSICAL_SIGNATURE_BYTES;
pub use crate::identity_records::{ACCOUNT_ID_BYTES, MAX_DEVICE_ID};
pub use crate::limits::{
    CHALLENGE_NONCE_BYTES, MAILBOX_ID_BYTES, MAILBOX_PUBLIC_KEY_BYTES, MAX_BLOB_BYTES,
    MAX_GET_BLOBS, MAX_GET_RESPONSE_BLOB_BYTES, MAX_RESPONSE_BYTES, MIN_INTRO_BLOB_BYTES,
};

/// A mailbox write public key: a canonical libsignal Curve25519 key, the
/// `0x05` type byte and 32 key bytes (ADR 0021 §2.1, §2.3).
pub const WRITE_PUBLIC_KEY_BYTES: usize = MAILBOX_PUBLIC_KEY_BYTES;
/// The type byte of a canonical libsignal Curve25519 public key (ADR 0001
/// §2.9). Checked on the wire as a cheap part of "both keys canonical"
/// (ADR 0021 §2.3); that the 32 bytes are a canonical curve point is checked
/// by `pigeon-crypto`.
pub const CURVE25519_KEY_TYPE: u8 = 0x05;
/// An `XEdDSA` signature: of the write key on a `Put`, of the mailbox key on
/// a registration record and a read proof, of the device key on an intro
/// read proof (ADR 0021 §2.3, §2.4, §2.5, §2.7). Always exactly this long.
pub const SIGNATURE_BYTES: usize = CLASSICAL_SIGNATURE_BYTES;
/// An intro queue key: `SHA-256` over a prefix, the account id and the device
/// id (ADR 0021 §2.7).
pub const INTRO_QUEUE_KEY_BYTES: usize = 32;
/// An intro ticket: 32 bytes from the challenge-nonce generator (ADR 0021
/// §2.1, §2.7).
pub const INTRO_TICKET_BYTES: usize = CHALLENGE_NONCE_BYTES;

/// A linking bundle (ADR 0025 §2.2, value LV5): fixed layout, exactly this
/// many bytes, so a bundle needs no separate cap. `pigeon-crypto` lays the
/// fields out and checks the sum against this value at compile time.
pub const LINKING_BUNDLE_BYTES: usize = 1881;

/// The name of an intro blob in `ReadIntroResponse` and `ConfirmLinkingIntro`:
/// the `SHA-256` of the blob bytes, which `pigeon-crypto` computes (ADR 0025
/// §2.8.3, "The confirm"). Fixed length, so a list of names has one encoding.
pub const INTRO_BLOB_NAME_BYTES: usize = 32;

/// The digest of a mailbox blob in `ConfirmMailboxRequest`: the `SHA-256` of
/// the blob bytes, the digest the write proof of its `Put` signs, which
/// `pigeon-crypto` computes (ADR 0021 §2.5, §2.8). Fixed length, so a list of
/// digests has one encoding.
pub const MAILBOX_BLOB_DIGEST_BYTES: usize = 32;

/// One field's tag (one byte, every field number is below 16) and its varint
/// length prefix (at most 3 bytes for anything below 2 MiB) or a varint value
/// (at most 10 bytes for a `uint64`): 12 bounds both.
const FIELD_OVERHEAD: usize = 12;

/// The content of a registration record: both public keys, the version and the
/// signature. ADR 0021 §2.3 gives 138.
pub const REGISTRATION_RECORD_CONTENT_BYTES: usize =
    MAILBOX_PUBLIC_KEY_BYTES + 8 + WRITE_PUBLIC_KEY_BYTES + SIGNATURE_BYTES;
/// Largest encoded `RegistrationRecord`, checked before decoding (ADR 0021
/// §2.3, "the size cap"): the content and the framing of its four fields.
pub const MAX_REGISTRATION_RECORD_BYTES: usize =
    REGISTRATION_RECORD_CONTENT_BYTES + 4 * FIELD_OVERHEAD;
/// The admission token of a `RegisterRequest`: 32 random bytes (ADR 0021
/// section 2.3.1). The field is absent or exactly this long.
pub const ADMISSION_TOKEN_BYTES: usize = 32;
/// The longest lifetime a node issues an admission token with: 30 days. The
/// node caps `--ttl` at it and the public invitation derives its far expiry
/// limit from it.
pub const MAX_ADMISSION_TOKEN_LIFETIME_SECONDS: u64 = 30 * 24 * 3_600;
/// Largest encoded `RegisterRequest`: the record, the admission token and the
/// framing of the envelope, the `record` field and the `admission_token` field.
pub const MAX_REGISTER_REQUEST_BYTES: usize =
    MAX_REGISTRATION_RECORD_BYTES + ADMISSION_TOKEN_BYTES + 3 * FIELD_OVERHEAD;

/// Largest encoded `PutRequest`: the blob, the mailbox id, the signature and
/// the framing of the envelope and its five fields (ADR 0021 §2.5 step 2).
/// Above the 64 KiB control-plane cap of spec §4.3 like [`MAX_BLOB_BYTES`],
/// until M2.7.
pub const MAX_PUT_REQUEST_BYTES: usize =
    MAX_BLOB_BYTES + MAILBOX_ID_BYTES + SIGNATURE_BYTES + 6 * FIELD_OVERHEAD;
/// Largest encoded `PutIntroRequest`: the blob, account id, ticket and the
/// framing of the envelope and its four fields (ADR 0021 §2.7 step 2).
pub const MAX_PUT_INTRO_REQUEST_BYTES: usize =
    MAX_BLOB_BYTES + ACCOUNT_ID_BYTES + INTRO_TICKET_BYTES + 5 * FIELD_OVERHEAD;
/// Largest encoded `GetRequest`: mailbox id, proof and nonce, and the framing
/// of the envelope and its three fields.
pub const MAX_GET_REQUEST_BYTES: usize =
    MAILBOX_ID_BYTES + SIGNATURE_BYTES + CHALLENGE_NONCE_BYTES + 4 * FIELD_OVERHEAD;
/// Largest encoded `ChallengeRequest`: the subject, and the framing of the
/// envelope and its two fields. Anything beyond is an unknown field, which
/// protobuf would skip silently.
pub const MAX_CHALLENGE_REQUEST_BYTES: usize = MAILBOX_ID_BYTES + 3 * FIELD_OVERHEAD;
/// Largest encoded `ReserveIntroRequest`: account id and device id, and the
/// framing of the envelope and its two fields.
pub const MAX_RESERVE_INTRO_REQUEST_BYTES: usize = ACCOUNT_ID_BYTES + 3 * FIELD_OVERHEAD;
/// Largest encoded `ReadIntroRequest`: account id, device id, proof and nonce,
/// and the framing of the envelope and its four fields.
pub const MAX_READ_INTRO_REQUEST_BYTES: usize =
    ACCOUNT_ID_BYTES + SIGNATURE_BYTES + CHALLENGE_NONCE_BYTES + 5 * FIELD_OVERHEAD;
/// Largest encoded `PublishLinkingBundleRequest`: the bundle and the framing of
/// the envelope and its one field (ADR 0025 §2.5, 1 881 + 2 x 12 = 1 905).
pub const MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES: usize =
    LINKING_BUNDLE_BYTES + 2 * FIELD_OVERHEAD;
/// Largest encoded `FetchLinkingBundleRequest`: the account id and the framing
/// of the envelope and its one field (ADR 0025 §2.5, 32 + 2 x 12 = 56).
pub const MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES: usize = ACCOUNT_ID_BYTES + 2 * FIELD_OVERHEAD;
/// Largest encoded `FetchLinkingBundleResponse`: the bundle and the framing of
/// the envelope and its one field (ADR 0025 §2.5, 1 905).
pub const MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES: usize =
    LINKING_BUNDLE_BYTES + 2 * FIELD_OVERHEAD;
/// Largest encoded `CloseLinkingRequest`: account id, proof and nonce, and the
/// framing of the envelope and its three fields (ADR 0025 §2.5,
/// 32 + 64 + 32 + 4 x 12 = 176).
pub const MAX_CLOSE_LINKING_REQUEST_BYTES: usize =
    ACCOUNT_ID_BYTES + SIGNATURE_BYTES + CHALLENGE_NONCE_BYTES + 4 * FIELD_OVERHEAD;
/// Largest encoded `ConfirmLinkingIntroRequest`: account id, at most
/// [`MAX_GET_BLOBS`] names, proof and nonce, and the framing of the envelope,
/// of each name and of the three other fields (ADR 0025 §2.5,
/// 32 + 64 x (32 + 12) + 64 + 32 + 4 x 12 = 2 992).
pub const MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES: usize = ACCOUNT_ID_BYTES
    + MAX_GET_BLOBS * (INTRO_BLOB_NAME_BYTES + FIELD_OVERHEAD)
    + SIGNATURE_BYTES
    + CHALLENGE_NONCE_BYTES
    + 4 * FIELD_OVERHEAD;
/// Largest encoded `ConfirmMailboxRequest`: mailbox id, at most
/// [`MAX_GET_BLOBS`] digests, the signature and the time, and the framing of
/// the envelope, of each digest and of the three other fields (ADR 0021
/// §2.12, 32 + 64 x (32 + 12) + 64 + 4 x 12 = 2 960). The time is a varint of
/// at most 10 bytes inside the framing unit of its field.
pub const MAX_CONFIRM_MAILBOX_REQUEST_BYTES: usize = MAILBOX_ID_BYTES
    + MAX_GET_BLOBS * (MAILBOX_BLOB_DIGEST_BYTES + FIELD_OVERHEAD)
    + SIGNATURE_BYTES
    + 4 * FIELD_OVERHEAD;
/// Largest encoded `ConfirmIntroRequest`: account id, at most
/// [`MAX_GET_BLOBS`] names, proof and nonce, and the framing of the envelope,
/// of each name and of the four other fields, the device id one of them, as in
/// [`MAX_READ_INTRO_REQUEST_BYTES`] (ADR 0021 §2.12,
/// 32 + 64 x (32 + 12) + 64 + 32 + 5 x 12 = 3 004).
pub const MAX_CONFIRM_INTRO_REQUEST_BYTES: usize = ACCOUNT_ID_BYTES
    + MAX_GET_BLOBS * (INTRO_BLOB_NAME_BYTES + FIELD_OVERHEAD)
    + SIGNATURE_BYTES
    + CHALLENGE_NONCE_BYTES
    + 5 * FIELD_OVERHEAD;
/// Largest encoded `ReadIntroResponse`: at most [`MAX_GET_RESPONSE_BLOB_BYTES`]
/// of blobs, one name per blob, the framing of each blob and each name, and of
/// the envelope and its one field. It must stay within [`MAX_RESPONSE_BYTES`],
/// the cap every response is read under, checked below.
pub const MAX_READ_INTRO_RESPONSE_BYTES: usize = MAX_GET_RESPONSE_BLOB_BYTES
    + MAX_GET_BLOBS * (FIELD_OVERHEAD + INTRO_BLOB_NAME_BYTES + FIELD_OVERHEAD)
    + 2 * FIELD_OVERHEAD;
/// Largest encoded response that carries no blob: a 32-byte nonce or ticket,
/// an error code or a node time, and the framing of the envelope and its one
/// field.
pub const MAX_SMALL_RESPONSE_BYTES: usize = CHALLENGE_NONCE_BYTES + 2 * FIELD_OVERHEAD;
/// Largest encoded request of any kind, checked before anything parses it.
pub const MAX_REQUEST_BYTES: usize = max_of(&[
    MAX_PUT_REQUEST_BYTES,
    MAX_PUT_INTRO_REQUEST_BYTES,
    MAX_GET_REQUEST_BYTES,
    MAX_CHALLENGE_REQUEST_BYTES,
    MAX_REGISTER_REQUEST_BYTES,
    MAX_RESERVE_INTRO_REQUEST_BYTES,
    MAX_READ_INTRO_REQUEST_BYTES,
    MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES,
    MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES,
    MAX_CLOSE_LINKING_REQUEST_BYTES,
    MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES,
    MAX_CONFIRM_MAILBOX_REQUEST_BYTES,
    MAX_CONFIRM_INTRO_REQUEST_BYTES,
]);

const fn max_of(values: &[usize]) -> usize {
    let mut largest = 0;
    let mut index = 0;
    while index < values.len() {
        if values[index] > largest {
            largest = values[index];
        }
        index += 1;
    }
    largest
}

// The content figure of ADR 0021 §2.3.
const _: () = assert!(REGISTRATION_RECORD_CONTENT_BYTES == 138);
// A signed `Put` carries 72 bytes beyond the blob and the id (ADR 0021 §2.5).
const _: () = assert!(8 + SIGNATURE_BYTES == 72);
// The envelope of a request never exceeds the largest `Put`.
const _: () =
    assert!(MAX_REQUEST_BYTES == max_of(&[MAX_PUT_REQUEST_BYTES, MAX_PUT_INTRO_REQUEST_BYTES]));

// The caps of ADR 0025 §2.5, as the ADR states them.
const _: () = assert!(LINKING_BUNDLE_BYTES == 1881);
const _: () = assert!(MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES == 1905);
const _: () = assert!(MAX_FETCH_LINKING_BUNDLE_REQUEST_BYTES == 56);
const _: () = assert!(MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES == 1905);
const _: () = assert!(MAX_CLOSE_LINKING_REQUEST_BYTES == 176);
// The confirm of ADR 0025 §2.8.3, as the ADR states it.
const _: () = assert!(INTRO_BLOB_NAME_BYTES == 32);
const _: () = assert!(MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES == 2992);
// The names fit the response cap next to a full answer of blobs: a
// `ReadIntroResponse` of 64 blobs and 1 MiB of blob bytes, with its names, is
// never refused by the cap it is read under.
const _: () = assert!(MAX_READ_INTRO_RESPONSE_BYTES <= MAX_RESPONSE_BYTES);
// No linking message raises the overall caps (the `Put` messages stay the
// largest, ADR 0025 §2.5).
const _: () = assert!(MAX_FETCH_LINKING_BUNDLE_RESPONSE_BYTES < MAX_RESPONSE_BYTES);
const _: () = assert!(MAX_PUBLISH_LINKING_BUNDLE_REQUEST_BYTES < MAX_REQUEST_BYTES);
const _: () = assert!(MAX_CONFIRM_LINKING_INTRO_REQUEST_BYTES < MAX_REQUEST_BYTES);
// The confirms of ADR 0021 §2.12, as the ADR states them; neither raises the
// overall request cap.
const _: () = assert!(MAILBOX_BLOB_DIGEST_BYTES == 32);
const _: () = assert!(MAX_CONFIRM_MAILBOX_REQUEST_BYTES == 2960);
const _: () = assert!(MAX_CONFIRM_INTRO_REQUEST_BYTES == 3004);
const _: () = assert!(MAX_CONFIRM_MAILBOX_REQUEST_BYTES < MAX_REQUEST_BYTES);
const _: () = assert!(MAX_CONFIRM_INTRO_REQUEST_BYTES < MAX_REQUEST_BYTES);
