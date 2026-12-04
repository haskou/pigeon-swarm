// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary id of a device linking (ADR 0025 section 2.1).

use std::fmt;

use pigeon_crypto::identity_records::linking_bundle::temporary_id::LinkingTemporaryId as CryptoLinkingTemporaryId;

use super::IdentityPublicKey;

/// The length of a temporary id.
pub const LINKING_TEMPORARY_ID_BYTES: usize = 32;

/// The 32 bytes that name a new device during a linking, derived from its
/// temporary identity key. It is never an account id. Public data.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkingTemporaryId(CryptoLinkingTemporaryId);

impl LinkingTemporaryId {
    /// The id of the temporary identity key `identity`.
    #[must_use]
    pub fn of(identity: &IdentityPublicKey) -> Self {
        Self(CryptoLinkingTemporaryId::of(identity.as_crypto()))
    }

    /// The 32 bytes of the id.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; LINKING_TEMPORARY_ID_BYTES] {
        self.0.as_bytes()
    }

    /// The id as this crate holds it.
    pub(crate) const fn from_crypto(id: CryptoLinkingTemporaryId) -> Self {
        Self(id)
    }

    /// The id as the lower crates hold it, borrowed.
    pub(crate) const fn as_crypto(&self) -> &CryptoLinkingTemporaryId {
        &self.0
    }
}

impl fmt::Debug for LinkingTemporaryId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

#[cfg(test)]
mod tests;
