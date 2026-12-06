// SPDX-License-Identifier: AGPL-3.0-only
//! Every size and count of the identity records, in one place.
//!
//! The fixed lengths come from the primitives (each names its source). The
//! caps are in spec §3.10.3 and the image values in spec §3.1; the
//! compile-time checks at the bottom prove that a record with every field at
//! its cap still fits [`MAX_RECORD_BYTES`], the one record cap, which is also
//! the `record` field of a directory message (ADR 0014 §2.8).
//! `directory::limits` derives its checks from it, never the other way round
//! (ADR 0004).

/// `AccountId`: a full SHA-256 output (ADR 0001 §2.9).
pub const ACCOUNT_ID_BYTES: usize = 32;
/// Canonical libsignal identity public key: `0x05` and 32 key bytes (ADR 0001 §2.9).
pub const IDENTITY_PUBLIC_KEY_BYTES: usize = 33;
/// ML-DSA-87 public key (FIPS 204 table 2; ADR 0012 §2.8; spec §3.13.7).
pub const IDENTITY_PQ_PUBLIC_KEY_BYTES: usize = 2592;
/// Device authentication public key: canonical `0x05` key, like the identity
/// key (spec §3.2; `pigeon_crypto::device_auth`).
pub const DEVICE_AUTH_PUBLIC_KEY_BYTES: usize = 33;
/// `XEdDSA` signature (libsignal).
pub const CLASSICAL_SIGNATURE_BYTES: usize = 64;
/// ML-DSA-87 signature (FIPS 204 table 2; ADR 0012 §2.8).
pub const POST_QUANTUM_SIGNATURE_BYTES: usize = 4627;
/// Highest device id: libsignal's `DeviceId` accepts `1..=127`. At most 127
/// devices are active at once (one key per id).
pub const MAX_DEVICE_ID: u8 = 127;
/// SHA-256 output, the content hash of an image original.
pub const IMAGE_SHA256_BYTES: usize = 32;
/// Longest network id: the one-byte length prefix of ADR 0011 section 2.2
/// (`u8 len(network_id) || network_id`), reused by `IdentityDoc`.
pub const MAX_NETWORK_ID_BYTES: usize = 255;

/// Largest encoded record, the one record cap: the control-plane message cap
/// of spec §4.3 (64 KiB) less the 16 bytes of directory framing, so every
/// record that decodes also fits the `record` field of a directory message
/// (spec §3.10.3 and §4.9.8, ADR 0014 §2.8). Checked before the protobuf
/// decoder runs. `directory::limits` asserts the 16 bytes at compile time.
pub const MAX_RECORD_BYTES: usize = 65_520;
/// Most networks an `IdentityDoc` lists (spec §3.10.3).
pub const MAX_NETWORKS: usize = 64;
/// Longest display name, in UTF-8 bytes (spec §3.10.3).
pub const MAX_DISPLAY_NAME_BYTES: usize = 128;
/// Most Unicode scalar values of a bio (ADR 0011 section 2.6.4, "Caps"). Counted
/// with `str::chars`, never as graphemes: grapheme rules change with the Unicode
/// version, so two readers could disagree on one signed record.
pub const MAX_BIO_CHARS: usize = 190;
/// Longest bio, in UTF-8 bytes: four bytes per scalar value, so the byte check
/// is a cheap pre-check that never refuses text the char cap allows (ADR 0011
/// section 2.6.4, "Caps").
pub const MAX_BIO_BYTES: usize = 4 * MAX_BIO_CHARS;
/// Most entries of a `DeviceList`, active and revoked, per list (spec
/// §3.10.3): tombstones are per key, so ids are reused, and a writer that needs
/// room drops the tombstones below a new floor (spec §3.10.4 point 7); bounded
/// by the record field of a directory message (checked below).
pub const MAX_DEVICE_ENTRIES: usize = 1024;
/// Most capability ids a record carries (spec §3.10.3).
pub const MAX_CAPABILITIES: usize = 32;
/// Most extensions a record carries (spec §3.10.3).
pub const MAX_EXTENSIONS: usize = 8;
/// Most bytes of extension values a record carries, all its extensions
/// together (spec §3.10.3).
pub const MAX_EXTENSION_BYTES: usize = 4096;

/// Exact width of the avatar thumbnail, in pixels (spec §3.1).
pub const AVATAR_THUMBNAIL_WIDTH: u16 = 192;
/// Exact height of the avatar thumbnail, in pixels (spec §3.1).
pub const AVATAR_THUMBNAIL_HEIGHT: u16 = 192;
/// Exact width of the banner thumbnail, in pixels (spec §3.1).
pub const BANNER_THUMBNAIL_WIDTH: u16 = 768;
/// Exact height of the banner thumbnail, in pixels (spec §3.1).
pub const BANNER_THUMBNAIL_HEIGHT: u16 = 256;
/// Largest avatar thumbnail, in bytes (spec §3.1).
pub const MAX_AVATAR_THUMBNAIL_BYTES: usize = 12 * 1024;
/// Largest banner thumbnail, in bytes (spec §3.1).
pub const MAX_BANNER_THUMBNAIL_BYTES: usize = 24 * 1024;
/// Largest avatar original a reference may describe, in bytes (spec
/// §3.1).
pub const MAX_AVATAR_ORIGINAL_BYTES: u32 = 1024 * 1024;
/// Largest banner original a reference may describe, in bytes (spec
/// §3.1).
pub const MAX_BANNER_ORIGINAL_BYTES: u32 = 2 * 1024 * 1024;
/// Largest avatar original width, in pixels (spec §3.1).
pub const MAX_AVATAR_ORIGINAL_WIDTH: u16 = 1024;
/// Largest avatar original height, in pixels (spec §3.1).
pub const MAX_AVATAR_ORIGINAL_HEIGHT: u16 = 1024;
/// Largest banner original width, in pixels (spec §3.1).
pub const MAX_BANNER_ORIGINAL_WIDTH: u16 = 1800;
/// Largest banner original height, in pixels (spec §3.1).
pub const MAX_BANNER_ORIGINAL_HEIGHT: u16 = 600;

/// Room for protobuf tags and length prefixes: at most 10 bytes per varint and
/// 2 per tag. Generous on purpose; the bound only feeds the checks below.
const PROTOBUF_OVERHEAD_PER_FIELD: usize = 12;

/// Both signatures with their protobuf framing.
const SIGNATURES_ENCODED: usize =
    CLASSICAL_SIGNATURE_BYTES + POST_QUANTUM_SIGNATURE_BYTES + 2 * PROTOBUF_OVERHEAD_PER_FIELD;
/// `account_id` and `version` with their framing.
const HEADER_ENCODED: usize = ACCOUNT_ID_BYTES + 2 * PROTOBUF_OVERHEAD_PER_FIELD;
/// Most bytes of a `uint32` varint.
const MAX_U32_VARINT_BYTES: usize = 5;
/// `format`, the packed capabilities and the extensions with their framing
/// (four fields per extension: the entry, its type, flag and value), the
/// size budget of spec §3.10.3: 12 + 172 + 4 480 bytes.
const EXTRAS_ENCODED: usize = PROTOBUF_OVERHEAD_PER_FIELD
    + PROTOBUF_OVERHEAD_PER_FIELD
    + MAX_CAPABILITIES * MAX_U32_VARINT_BYTES
    + MAX_EXTENSIONS * 4 * PROTOBUF_OVERHEAD_PER_FIELD
    + MAX_EXTENSION_BYTES;

/// The largest `IdentityDoc` the limits allow.
const MAX_IDENTITY_DOC_ENCODED: usize = HEADER_ENCODED
    + IDENTITY_PUBLIC_KEY_BYTES
    + IDENTITY_PQ_PUBLIC_KEY_BYTES
    + 2 * PROTOBUF_OVERHEAD_PER_FIELD
    + MAX_NETWORKS * (MAX_NETWORK_ID_BYTES + PROTOBUF_OVERHEAD_PER_FIELD)
    + EXTRAS_ENCODED
    + SIGNATURES_ENCODED;
/// Most bytes of a `uint64` varint.
const MAX_U64_VARINT_BYTES: usize = 10;
/// A field's one-byte tag and its one-byte length or one-byte varint.
const SHORT_FIELD_FRAMING: usize = 2;
/// One encoded `DeviceEntry` inside a `DeviceList`, exactly bounded: four
/// short framings (the entry's tag and length, the key's tag and length, the
/// device id's tag and one-byte varint, ids being at most 127, and the state's
/// tag and byte), the 33 key bytes, and the `added_at` tag and varint (11).
const DEVICE_ENTRY_ENCODED: usize =
    4 * SHORT_FIELD_FRAMING + DEVICE_AUTH_PUBLIC_KEY_BYTES + 1 + MAX_U64_VARINT_BYTES;
/// The checkpoint, `floor` and `compacted_count`, with their framing.
const CHECKPOINT_ENCODED: usize = 2 * PROTOBUF_OVERHEAD_PER_FIELD;
/// The largest `DeviceList` the limits allow.
const MAX_DEVICE_LIST_ENCODED: usize = HEADER_ENCODED
    + CHECKPOINT_ENCODED
    + MAX_DEVICE_ENTRIES * DEVICE_ENTRY_ENCODED
    + EXTRAS_ENCODED
    + SIGNATURES_ENCODED;
/// An image reference with its framing (fixed size).
const IMAGE_REFERENCE_ENCODED: usize = IMAGE_SHA256_BYTES + 6 * PROTOBUF_OVERHEAD_PER_FIELD;
/// A thumbnail's fields other than its bytes, with their framing.
const THUMBNAIL_FIELDS_ENCODED: usize = 5 * PROTOBUF_OVERHEAD_PER_FIELD;
/// The largest `Profile` the limits allow.
const MAX_PROFILE_ENCODED: usize = HEADER_ENCODED
    + MAX_DISPLAY_NAME_BYTES
    + PROTOBUF_OVERHEAD_PER_FIELD
    + MAX_BIO_BYTES
    + PROTOBUF_OVERHEAD_PER_FIELD
    + MAX_AVATAR_THUMBNAIL_BYTES
    + MAX_BANNER_THUMBNAIL_BYTES
    + 2 * THUMBNAIL_FIELDS_ENCODED
    + 2 * IMAGE_REFERENCE_ENCODED
    + EXTRAS_ENCODED
    + SIGNATURES_ENCODED;

const _: () = assert!(MAX_IDENTITY_DOC_ENCODED <= MAX_RECORD_BYTES);
const _: () = assert!(MAX_DEVICE_LIST_ENCODED <= MAX_RECORD_BYTES);
const _: () = assert!(MAX_PROFILE_ENCODED <= MAX_RECORD_BYTES);
// The layout's one-byte network count, two-byte device count and two-byte
// display-name and bio lengths must hold.
const _: () = assert!(MAX_NETWORKS <= u8::MAX as usize);
const _: () = assert!(MAX_DEVICE_ENTRIES <= u16::MAX as usize);
const _: () = assert!(MAX_DISPLAY_NAME_BYTES <= u16::MAX as usize);
const _: () = assert!(MAX_BIO_BYTES <= u16::MAX as usize);
// The layout's one-byte capability and extension counts and two-byte value
// length must hold.
const _: () = assert!(MAX_CAPABILITIES <= u8::MAX as usize);
const _: () = assert!(MAX_EXTENSIONS <= u8::MAX as usize);
const _: () = assert!(MAX_EXTENSION_BYTES <= u16::MAX as usize);
// The thumbnails' four-byte length prefixes must hold.
const _: () = assert!(MAX_BANNER_THUMBNAIL_BYTES <= u32::MAX as usize);
const _: () = assert!(MAX_AVATAR_THUMBNAIL_BYTES <= u32::MAX as usize);

#[cfg(test)]
#[path = "limits_tests.rs"]
mod limits_tests;
