// SPDX-License-Identifier: AGPL-3.0-only
//! The base key of the session state that a text copy was sealed on (ADR 0021 section 2.6.2): 33
//! public bytes that name the state, kept in the queued row and in the awaiting row of the copy.

use std::fmt;

use pigeon_crypto::{identity::IdentityPublicKey, session::seen_base_key::BASE_KEY_BYTES};

use crate::error::{OutboxError, StoreError};

/// The base key of a session state, in its one canonical encoding.
///
/// Public data, but it links the copies of one session: `Debug` prints no byte of it, and there is
/// no `Display` and no serialization but the stored value of a copy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StateBaseKey([u8; BASE_KEY_BYTES]);

impl StateBaseKey {
    /// The key that `bytes` are. They go through the parser that every Curve25519 public key of
    /// `pigeon-crypto` goes through (ADR 0001 section 2.9: exact length, type byte `0x05`,
    /// canonical point); its result is dropped, for this key is no identity key.
    ///
    /// # Errors
    /// [`OutboxError::CopyInvalid`] for bytes that are not the canonical encoding of a key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, StoreError> {
        IdentityPublicKey::from_serialized(bytes)
            .map(|key| Self(key.serialize()))
            .map_err(|_| OutboxError::CopyInvalid.into())
    }

    /// The canonical encoding: `0x05`, then the 32 bytes of the point.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BASE_KEY_BYTES] {
        &self.0
    }
}

impl fmt::Debug for StateBaseKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StateBaseKey(..)")
    }
}

/// The blob of one seal with the state it was sealed on: the two go into a row together, so a copy
/// never names the state of another seal. The blob is ciphertext, but it names a contact's device:
/// the type has no `Debug`, `Display` or serialization.
#[derive(Clone, Copy)]
pub struct SealedBlob<'b> {
    /// The sealed blob.
    pub bytes: &'b [u8],
    /// The base key of the session state the blob was sealed on.
    pub state: StateBaseKey,
}

impl SealedBlob<'_> {
    /// `bytes` as the blob of a seal on a state whose base key is the base point of the curve,
    /// for the tests that make a copy with no session.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn for_tests(bytes: &[u8]) -> SealedBlob<'_> {
        let mut base_point = [0; BASE_KEY_BYTES];
        base_point[0] = 0x05;
        base_point[1] = 0x09;
        SealedBlob {
            bytes,
            state: StateBaseKey(base_point),
        }
    }
}

#[cfg(test)]
mod tests;
