// SPDX-License-Identifier: AGPL-3.0-only
//! Why a message of `/pigeon/directory/0` was refused before any other code
//! saw it. Never carries message content (no key, id, record or signature).

use super::DirectoryEncodingError;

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
    /// `index_kind` of a handle publish: unspecified or not in the closed list.
    HandleIndexKind,
    /// `network_id` of an `OpenNetwork`: empty, over 255 bytes, or the public
    /// network.
    NetworkId,
    /// `network_ids` of the answer to a `ProveAccess`: an id that is empty or over
    /// 255 bytes, more than 65 of them, or not strictly ascending.
    NetworkIds,
    /// `device_auth_public_key` of a `ProveAccess`: not exactly 33 bytes.
    DeviceAuthPublicKey,
    /// `nonce` of a `ProveAccess`: not exactly 32 bytes.
    Nonce,
    /// `signature` of a `ProveAccess`: not exactly 64 bytes.
    Signature,
    /// `index_key` or `name_key` of a handle body: not exactly 32 bytes.
    IndexKey,
    /// `after_account_id` of a search, or `next_after_account_id` of a page:
    /// set, but not exactly 32 bytes.
    AfterAccountId,
    /// `records` of a handle page: more than 8.
    Records,
    /// `result`, `version` or `step` of a handle publish answer: an unknown
    /// or unspecified result, or a field set with a result that has none.
    HandleResult,
    /// `key_capacity` of a handle page: not in 1 to 32.
    KeyCapacity,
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
    /// The value is not a message that goes on the wire (`Unreadable`,
    /// `UnreadableOpenNetwork`).
    #[error("this value is not sent on the wire")]
    NotSendable,
}

impl From<crate::one_body::OneBodyError> for DirectoryWireError {
    fn from(error: crate::one_body::OneBodyError) -> Self {
        match error {
            crate::one_body::OneBodyError::Malformed => Self::Malformed,
            crate::one_body::OneBodyError::NotCanonical => Self::NotCanonical,
        }
    }
}
