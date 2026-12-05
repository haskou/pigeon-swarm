// SPDX-License-Identifier: AGPL-3.0-only
//! Why an identity record was refused by the structural checks. Never carries
//! record content (no key, no name, no image byte).

use std::fmt;

use crate::one_body::OneBodyError;

/// The field a [`RecordEncodingError`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordField {
    /// `account_id`.
    AccountId,
    /// `identity_public_key`.
    IdentityPublicKey,
    /// `identity_pq_public_key`.
    IdentityPqPublicKey,
    /// One entry of `network_ids`.
    NetworkId,
    /// The `network_ids` list.
    NetworkIds,
    /// The `devices` list.
    Devices,
    /// `auth_public_key` of a device entry.
    DeviceAuthPublicKey,
    /// `display_name`.
    DisplayName,
    /// `bio`.
    Bio,
    /// `avatar_thumbnail`.
    AvatarThumbnail,
    /// `banner_thumbnail`.
    BannerThumbnail,
    /// `avatar_original`.
    AvatarOriginal,
    /// `banner_original`.
    BannerOriginal,
    /// The `sha256` of an image reference.
    ImageSha256,
    /// `classical_signature`.
    ClassicalSignature,
    /// `post_quantum_signature`.
    PostQuantumSignature,
    /// The `capabilities` list.
    Capabilities,
    /// The `extensions` list.
    Extensions,
}

impl fmt::Display for RecordField {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::AccountId => "account_id",
            Self::IdentityPublicKey => "identity_public_key",
            Self::IdentityPqPublicKey => "identity_pq_public_key",
            Self::NetworkId => "network_id",
            Self::NetworkIds => "network_ids",
            Self::Devices => "devices",
            Self::DeviceAuthPublicKey => "auth_public_key",
            Self::DisplayName => "display_name",
            Self::Bio => "bio",
            Self::AvatarThumbnail => "avatar_thumbnail",
            Self::BannerThumbnail => "banner_thumbnail",
            Self::AvatarOriginal => "avatar_original",
            Self::BannerOriginal => "banner_original",
            Self::ImageSha256 => "sha256",
            Self::ClassicalSignature => "classical_signature",
            Self::PostQuantumSignature => "post_quantum_signature",
            Self::Capabilities => "capabilities",
            Self::Extensions => "extensions",
        };
        formatter.write_str(name)
    }
}

/// Why a record was refused before any cryptography.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordEncodingError {
    /// The encoded record is larger than the cap; nothing was decoded.
    #[error("encoded record of {len} bytes exceeds the limit of {max} bytes")]
    TooLarge {
        /// Observed encoded length.
        len: usize,
        /// Applicable limit.
        max: usize,
    },
    /// The bytes are not a protobuf encoding of the record message.
    #[error("malformed protobuf record")]
    Malformed,
    /// The bytes decode, but are not the one canonical encoding of the values.
    #[error("record bytes are not in canonical form")]
    NotCanonical,
    /// A `format` other than [`RECORD_FORMAT`](super::RECORD_FORMAT); 0 when
    /// the field is absent (spec §3.10.1 step 2).
    #[error("record format {0} is not the one format read")]
    UnknownFormat(u32),
    /// An extension marked critical whose type this record kind does not
    /// know (spec §3.10.3).
    #[error("unknown critical extension of type {0}")]
    UnknownCriticalExtension(u32),
    /// A capability id or an extension type of 0.
    #[error("list {field} holds the identifier 0")]
    ZeroIdentifier {
        /// The list.
        field: RecordField,
    },
    /// The extension values of a record, or one value alone, are longer than
    /// [`MAX_EXTENSION_BYTES`](super::MAX_EXTENSION_BYTES).
    #[error("extension values of {len} bytes exceed the limit of {max} bytes")]
    ExtensionBytesTooLong {
        /// Observed length.
        len: usize,
        /// Applicable limit.
        max: usize,
    },
    /// A field has a length outside its exact value or its range.
    #[error("field {field} has an invalid length of {len} bytes")]
    FieldLength {
        /// The field.
        field: RecordField,
        /// Observed length.
        len: usize,
    },
    /// A text field has more Unicode scalar values than its cap.
    #[error("field {field} has {chars} characters, more than {max}")]
    TextTooLong {
        /// The field.
        field: RecordField,
        /// Observed count of Unicode scalar values.
        chars: usize,
        /// Applicable cap.
        max: usize,
    },
    /// A text field holds a control character its rule refuses.
    #[error("field {field} holds a control character")]
    ForbiddenCharacter {
        /// The field.
        field: RecordField,
    },
    /// A list has more entries than its cap.
    #[error("list {field} has {count} entries, more than {max}")]
    TooManyEntries {
        /// The list.
        field: RecordField,
        /// Observed count.
        count: usize,
        /// Applicable cap.
        max: usize,
    },
    /// A list is not in strictly ascending order (unsorted or duplicated).
    #[error("list {field} is not in strictly ascending order")]
    NotInCanonicalOrder {
        /// The list.
        field: RecordField,
    },
    /// A device id outside `1..=127`.
    #[error("device id {0} is outside 1..=127")]
    InvalidDeviceId(u32),
    /// A device entry's `added_at` of 0 or above the list's version (spec
    /// §3.10.4 point 7.1).
    #[error("device entry added at {added_at}, outside 1..={version}")]
    AddedAtOutOfRange {
        /// The entry's `added_at`.
        added_at: u64,
        /// The list's version.
        version: u64,
    },
    /// A `DeviceList` floor above the list's version.
    #[error("floor {floor} is above the version {version}")]
    FloorAboveVersion {
        /// The list's floor.
        floor: u64,
        /// The list's version.
        version: u64,
    },
    /// A floor of 0 with a `compacted_count` that is not 0, or the reverse.
    #[error("floor {floor} does not match the compacted count {compacted_count}")]
    CheckpointMismatch {
        /// The list's floor.
        floor: u64,
        /// The list's compacted count.
        compacted_count: u32,
    },
    /// A revoked entry first listed below the floor: the floor already
    /// revokes it, so carrying it is a second encoding of one state.
    #[error("tombstone added at {added_at}, below the floor {floor}")]
    TombstoneBelowFloor {
        /// The entry's `added_at`.
        added_at: u64,
        /// The list's floor.
        floor: u64,
    },
    /// An image format other than WebP in a present thumbnail or original:
    /// `UNSPECIFIED`, a reserved value (1, 2) or a value outside the closed
    /// list.
    #[error("invalid image format {format} in {field}")]
    InvalidImageFormat {
        /// The image field.
        field: RecordField,
        /// The received value.
        format: i32,
    },
    /// Declared dimensions that are not a thumbnail slot's exact size, or an
    /// original's outside 1x1 to the slot's maximum.
    #[error("invalid dimensions {width}x{height} in {field}")]
    InvalidDimensions {
        /// The image field.
        field: RecordField,
        /// Declared width.
        width: u32,
        /// Declared height.
        height: u32,
    },
}

/// The one-length reader's refusals are the record refusals of the same kind:
/// a field that cannot be read is [`RecordEncodingError::Malformed`], one that
/// is not in the one canonical form is [`RecordEncodingError::NotCanonical`].
impl From<OneBodyError> for RecordEncodingError {
    fn from(error: OneBodyError) -> Self {
        match error {
            OneBodyError::Malformed => Self::Malformed,
            OneBodyError::NotCanonical => Self::NotCanonical,
        }
    }
}
