// SPDX-License-Identifier: AGPL-3.0-only
//! The id of a linking temporary identity (spec section 3.13.7, ADR 0025
//! section 2.1): `SHA-256("pigeon.account-id.v1" || identity public key)`,
//! 53 bytes in, 32 out.
//!
//! The temporary identity has a classical key only, so its id keeps the
//! classical-only formula. It is its own type and never an
//! [`AccountId`](crate::account::AccountId): no `From`, `Into`, `AsRef`,
//! `Deref` or trait shared with it (compile-fail test
//! `tests/ui/fail/linking_temporary_id_is_not_an_account_id.rs`), so a
//! classical-only id is never accepted where an account is trusted. Every
//! function that derives a value per account for the temporary identity takes
//! this type through its own named entry.

use sha2::{Digest, Sha256};

use crate::identity::IdentityPublicKey;

/// Domain-separation prefix of the temporary id hash input: 20 ASCII bytes,
/// no NUL, no length prefix (spec section 3.13.7). Not an HKDF `info`.
const TEMPORARY_ID_PREFIX: &[u8] = b"pigeon.account-id.v1";

/// Length of a [`LinkingTemporaryId`] in bytes: a full SHA-256 output.
pub const LINKING_TEMPORARY_ID_LEN: usize = 32;

/// The 32-byte id of a linking temporary identity. Public data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LinkingTemporaryId([u8; LINKING_TEMPORARY_ID_LEN]);

impl LinkingTemporaryId {
    /// The temporary id of the temporary identity key `identity`, a validated
    /// key (canonical form first, so one key has one id).
    #[must_use]
    pub fn of(identity: &IdentityPublicKey) -> Self {
        let identity_bytes = identity.serialize();
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(TEMPORARY_ID_PREFIX.len() + identity_bytes.len());
        let mut hasher = Sha256::new();
        hasher.update(TEMPORARY_ID_PREFIX);
        hasher.update(identity_bytes);
        Self(hasher.finalize().into())
    }

    /// The 32 id bytes, the `account_id` field of the linking code, bundle and
    /// proofs (ADR 0025 section 2.3).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; LINKING_TEMPORARY_ID_LEN] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::mothers;
    use crate::work_count::{self, WorkCounts};

    /// The oracle's `vector<n>.temporary_id` rows (`tests/vectors/account_id_v2.txt`,
    /// spec section 3.13.7): the classical-only formula of the former `AccountId`,
    /// so the linking vectors do not change with the `AccountId`.
    const TEMPORARY_IDS: [&str; 3] = [
        "a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c",
        "2a205669e8c0929cba1e79f0fa0ab27910d521d73c6c50c8df589b33653ebf86",
        "7a79b4f23743efd95f91553fb2936635cc12b61911e5e62f6ff1d31b05b8827c",
    ];

    #[test]
    fn the_linking_temporary_id_keeps_the_v1_formula() {
        let seeds = [mothers::seed_a(), mothers::seed_b(), mothers::seed_c()];
        for (seed, expected) in seeds.into_iter().zip(TEMPORARY_IDS) {
            let identity = seed
                .expect("seed")
                .identity()
                .expect("identity")
                .public_key()
                .expect("public key");
            let id = LinkingTemporaryId::of(&identity);
            let hex = id.as_bytes().iter().fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            });
            assert_eq!(hex, expected);
        }
    }

    /// The work of one id: the 20 prefix bytes and the 33 serialized key bytes
    /// hashed once (spec section 3.13.7), no key or signature checked.
    #[test]
    fn the_linking_temporary_id_hashes_its_prefix_and_the_33_key_bytes() {
        let identity = mothers::seed_a()
            .expect("seed")
            .identity()
            .expect("identity")
            .public_key()
            .expect("public key");
        work_count::reset();
        let _ = LinkingTemporaryId::of(&identity);
        assert_eq!(
            work_count::take(),
            WorkCounts {
                hashed_bytes: 53,
                ..work_count::NO_WORK
            }
        );
    }
}
