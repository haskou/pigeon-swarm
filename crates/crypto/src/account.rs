// SPDX-License-Identifier: AGPL-3.0-only
//! `AccountId`, the public identifier of an account (ADR 0001 section 2.9).

use sha2::{Digest, Sha256};

use crate::identity::IdentityPublicKey;

/// Domain-separation prefix of the `AccountId` hash input: 20 ASCII bytes, no
/// NUL, no length prefix (ADR 0001 section 2.9). Not an HKDF `info`. A
/// different definition is `pigeon.account-id.v2`, a different `AccountId`.
const ACCOUNT_ID_PREFIX: &[u8] = b"pigeon.account-id.v1";

/// Length of an `AccountId` in bytes: a full SHA-256 output, never truncated.
pub const ACCOUNT_ID_LEN: usize = 32;

/// `SHA-256("pigeon.account-id.v1" || identity_public_key)`: the 32 bytes that
/// identify an account.
///
/// Public, not a secret. It can be computed only from a validated
/// [`IdentityPublicKey`] (the hash function takes nothing else), so one
/// identity cannot have several `AccountId`s through non-canonical key
/// encodings. Its textual encoding is not frozen here: the UI/SDK card must
/// pick one that is injective.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountId([u8; ACCOUNT_ID_LEN]);

impl AccountId {
    /// The account identifier of `identity`.
    #[must_use]
    pub fn of(identity: &IdentityPublicKey) -> Self {
        let identity_bytes = identity.serialize();
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(ACCOUNT_ID_PREFIX.len() + identity_bytes.len());
        let mut hasher = Sha256::new();
        hasher.update(ACCOUNT_ID_PREFIX);
        hasher.update(identity_bytes);
        Self(hasher.finalize().into())
    }

    /// The 32 identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_domain_separation_prefix_is_20_bytes() {
        assert_eq!(ACCOUNT_ID_PREFIX.len(), 20);
    }
}
