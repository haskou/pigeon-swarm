// SPDX-License-Identifier: AGPL-3.0-only
//! The sizes and caps of the directory messages (ADR 0014 §2.8), in one place,
//! with the compile-time checks that the largest message the field rules allow
//! fits its cap.
//!
//! One file holds every number of ADR 0014 §2.8: the values the device bundle
//! and the prekey batch need and the caps of the other messages of
//! `/pigeon/directory/0`.

use crate::challenge::CHALLENGE_NONCE_BYTES;
use crate::identity_records::{
    ACCOUNT_ID_BYTES, CLASSICAL_SIGNATURE_BYTES, MAX_NETWORK_ID_BYTES, MAX_NETWORKS,
    MAX_RECORD_BYTES, PUBLIC_NETWORK_ID,
};

/// Every request and response of `/pigeon/directory/0` at most: the
/// control-plane message cap of spec §4.3 (64 KiB), ADR 0014 §2.8.
pub const MAX_DIRECTORY_MESSAGE_BYTES: usize = 64 * 1024;
/// The most a fetch request may be (`FetchRecordRequest`,
/// `FetchBundleRequest`): a kind or an id, a 32-byte account id and the
/// framing (ADR 0014 §2.8).
pub const MAX_FETCH_REQUEST_BYTES: usize = 128;
/// The most an `OpenNetworkRequest` may be, its envelope included: a network id
/// at its longest, with a tag and a length of two bytes around the id and around
/// the body (ADR 0038 section 2.1).
pub const MAX_OPEN_NETWORK_REQUEST_BYTES: usize = 3 + (3 + MAX_NETWORK_ID_BYTES);
/// The most a `ProveAccessRequest` may be, its envelope included, which is also the
/// least: every field has one length (ADR 0039 section 2.1).
pub const MAX_PROVE_ACCESS_REQUEST_BYTES: usize = 3
    + (2 + ACCOUNT_ID_BYTES)
    + 2
    + (2 + CURVE_PUBLIC_KEY_BYTES)
    + (2 + CHALLENGE_NONCE_BYTES)
    + (2 + SIGNATURE_BYTES);
/// The most a `ProveAccessResponse` may be, its envelope included: 64 network ids at
/// their longest, `public` and the mark `incomplete` (ADR 0039 section 2.1).
pub const MAX_PROVE_ACCESS_RESPONSE_BYTES: usize =
    4 + MAX_NETWORKS * (3 + MAX_NETWORK_ID_BYTES) + (2 + PUBLIC_NETWORK_ID.len()) + 2;
/// The most an `ErrorResponse` and the small responses may be (ADR 0014 §2.8).
pub const MAX_SMALL_RESPONSE_BYTES: usize = 128;
/// The most a `FetchBundleResponse` may be: the bundle at its cap, one
/// one-time prekey and the framing (ADR 0014 §2.8).
pub const MAX_FETCH_BUNDLE_RESPONSE_BYTES: usize = 4352;
/// The room the envelope adds around a message that has its own cap: the tag
/// and length prefix of the `oneof` field and of the wrapped message (two
/// levels of at most 1 + 3 bytes). A round ceiling, as the caps of §2.8.
pub const ENVELOPE_FRAMING_BYTES: usize = 16;
/// Largest encoded `DeviceBundle`, checked before decoding (ADR 0014 §2.8: a
/// round ceiling above the 1 913 bytes of content).
pub const MAX_DEVICE_BUNDLE_BYTES: usize = 4096;
/// Largest encoded `PublishPrekeysRequest`, checked before decoding (ADR 0014
/// §2.8: 100 keys of at most 45 encoded bytes, the signature and the header).
pub const MAX_PUBLISH_PREKEYS_REQUEST_BYTES: usize = 8192;
/// Most one-time prekeys in one `PublishPrekeysRequest`, checked after the size
/// cap (ADR 0014 §2.8, a wire constant).
pub const MAX_ONE_TIME_PREKEYS_PER_PUBLISH: usize = 100;

/// A canonical libsignal Curve25519 public key: the `0x05` type byte and 32 key
/// bytes (ADR 0001 §2.9). Identity, device, signed and one-time prekeys.
pub const CURVE_PUBLIC_KEY_BYTES: usize = 33;
/// A serialized libsignal ML-KEM-1024 public key (FIPS 203): the type byte and
/// 1 568 key bytes (libsignal `rust/protocol/src/kem.rs` at `b2a5c30`; ADR 0014
/// §2.2). The libsignal role name stays "Kyber prekey".
pub const KYBER_PREKEY_BYTES: usize = 1569;
/// The only Kyber prekey type byte accepted: `KeyType::MLKEM1024`, ML-KEM-1024
/// of FIPS 203 (libsignal `kem.rs` at `b2a5c30`, cargo feature `mlkem1024`;
/// ADR 0012 section 4 card PQ-15, ADR 0014 §2.4). The round-3 `Kyber1024`
/// type `0x08`, which libsignal still reads, is refused.
pub const ML_KEM_1024_KEY_TYPE: u8 = 0x0A;
/// An `XEdDSA` signature: by the identity on a prekey, by the device key on a
/// bundle or a batch.
pub const SIGNATURE_BYTES: usize = CLASSICAL_SIGNATURE_BYTES;

/// The content of a `DeviceBundle`: the fields of its signed layout (ADR 0014
/// §2.6) plus its own signature. ADR 0014 §2.8 gives 1 913.
pub const DEVICE_BUNDLE_CONTENT_BYTES: usize = ACCOUNT_ID_BYTES
    + 1
    + 8
    + 4
    + CURVE_PUBLIC_KEY_BYTES
    + CURVE_PUBLIC_KEY_BYTES
    + (4 + CURVE_PUBLIC_KEY_BYTES + SIGNATURE_BYTES)
    + (4 + KYBER_PREKEY_BYTES + SIGNATURE_BYTES)
    + SIGNATURE_BYTES;

/// One field's tag (one byte, every field number is below 16) and its varint
/// length prefix (at most 2 bytes for anything here, all below 16 384) or a
/// varint value (at most 10 bytes for a `uint64`): 12 bounds both.
pub(super) const FIELD_OVERHEAD: usize = 12;

/// The largest encoded `DeviceBundle`: the content and the framing of its nine
/// fields and the six fields of its two prekeys.
const MAX_DEVICE_BUNDLE_ENCODED: usize = DEVICE_BUNDLE_CONTENT_BYTES + 15 * FIELD_OVERHEAD;
/// One encoded `OneTimePrekey` inside the batch, exactly bounded: the entry's
/// tag and one-byte length (2), the id's tag and at most 5 varint bytes (6), the
/// key's tag, length and 33 bytes (35). ADR 0014 §2.8 rounds it to 45.
const ONE_TIME_PREKEY_ENCODED: usize = 2 + 6 + 2 + CURVE_PUBLIC_KEY_BYTES;
/// The largest encoded `PublishPrekeysRequest`.
const MAX_PUBLISH_PREKEYS_ENCODED: usize = (ACCOUNT_ID_BYTES + FIELD_OVERHEAD)
    + 2 * FIELD_OVERHEAD
    + MAX_ONE_TIME_PREKEYS_PER_PUBLISH * ONE_TIME_PREKEY_ENCODED
    + (SIGNATURE_BYTES + FIELD_OVERHEAD);

const _: () = assert!(MAX_OPEN_NETWORK_REQUEST_BYTES == 261);
const _: () = assert!(MAX_PROVE_ACCESS_REQUEST_BYTES == 174);
const _: () = assert!(MAX_PROVE_ACCESS_RESPONSE_BYTES == 16_526);
const _: () = assert!(DEVICE_BUNDLE_CONTENT_BYTES == 1913);
const _: () = assert!(MAX_DEVICE_BUNDLE_ENCODED <= MAX_DEVICE_BUNDLE_BYTES);
const _: () = assert!(ONE_TIME_PREKEY_ENCODED <= 45);
const _: () = assert!(MAX_PUBLISH_PREKEYS_ENCODED <= MAX_PUBLISH_PREKEYS_REQUEST_BYTES);
const _: () = assert!(MAX_PUBLISH_PREKEYS_REQUEST_BYTES <= MAX_DIRECTORY_MESSAGE_BYTES);
// The batch layout's one-byte count must hold.
const _: () = assert!(MAX_ONE_TIME_PREKEYS_PER_PUBLISH <= u8::MAX as usize);

// The `record` field of §2.8 is the one record cap of `identity_records::limits`
// (65 520): the message cap less the envelope room. A record that decodes
// always fits it.
const _: () = assert!(MAX_RECORD_BYTES == MAX_DIRECTORY_MESSAGE_BYTES - ENVELOPE_FRAMING_BYTES);
const _: () = assert!(MAX_RECORD_BYTES == 65_520);
const _: () =
    assert!(MAX_DEVICE_BUNDLE_BYTES + ENVELOPE_FRAMING_BYTES <= MAX_FETCH_BUNDLE_RESPONSE_BYTES);
const _: () = assert!(
    MAX_PUBLISH_PREKEYS_REQUEST_BYTES + ENVELOPE_FRAMING_BYTES <= MAX_DIRECTORY_MESSAGE_BYTES
);

/// Whether a record of `encoded_len` bytes fits the `record` field of a
/// directory message (ADR 0014 §2.8): at most [`MAX_RECORD_BYTES`], the one
/// record cap. A decoded record always does; this is the guard of a record
/// store and of the codec, defense in depth, never a second cap.
#[must_use]
pub const fn fits_record_field(encoded_len: usize) -> bool {
    encoded_len <= MAX_RECORD_BYTES
}
