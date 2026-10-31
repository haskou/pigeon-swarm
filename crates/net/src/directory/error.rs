// SPDX-License-Identifier: AGPL-3.0-only
//! Why a message of `/pigeon/directory/0` was refused before any other code
//! saw it. Never carries message content (no key, id, record or signature).

use pigeon_proto::directory::DirectoryEncodingError;

/// The field a [`DirectoryWireError::InvalidField`] is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireField {
    /// `kind` of a record request: unspecified or not in the closed list.
    RecordKind,
    /// `record` of a record request or response: over its cap.
    Record,
    /// `account_id`: not exactly 32 bytes.
    AccountId,
    /// `device_id`: outside 1 to 127, checked as the `uint32` it arrived as.
    DeviceId,
    /// `code` of an error response: set, but not a code.
    ErrorCode,
    /// `current` of an error response: set with any code but `STALE`.
    Current,
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryWireError {
    /// More bytes than the cap of the message; nothing was decoded
    /// (ADR 0014 section 2.5 step 1).
    #[error("message of {len} bytes exceeds the limit of {max} bytes")]
    TooLarge {
        /// Observed length (at least; a stream is read one byte past its cap).
        len: usize,
        /// The cap that applies.
        max: usize,
    },
    /// The message is empty or its first byte is not the tag of a field of the
    /// protocol, so the cap of its kind cannot be chosen.
    #[error("the message has no known body")]
    UnknownBody,
    /// The bytes are not a protobuf encoding of the message.
    #[error("malformed protobuf message")]
    Malformed,
    /// The bytes decode, but are not the one canonical encoding of the values
    /// (ADR 0014 section 2.1, ADR 0011 section 2.6).
    #[error("message bytes are not in canonical form")]
    NotCanonical,
    /// A field breaks its rule.
    #[error("field {0:?} is invalid")]
    InvalidField(WireField),
    /// A bundle or a prekey batch inside the message breaks a structural rule.
    #[error(transparent)]
    Content(#[from] DirectoryEncodingError),
    /// The value is not a message that goes on the wire (`Unreadable`).
    #[error("this value is not sent on the wire")]
    NotSendable,
}

impl From<pigeon_proto::one_body::OneBodyError> for DirectoryWireError {
    fn from(error: pigeon_proto::one_body::OneBodyError) -> Self {
        match error {
            pigeon_proto::one_body::OneBodyError::Malformed => Self::Malformed,
            pigeon_proto::one_body::OneBodyError::NotCanonical => Self::NotCanonical,
        }
    }
}
