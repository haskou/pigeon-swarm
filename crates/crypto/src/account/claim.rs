// SPDX-License-Identifier: AGPL-3.0-only
//! A received `pq_key_hash` claim: the 32 bytes a sender writes beside its
//! identity key where no verified keys of its account exist yet (the
//! unknown-sender first message, the linking responder open).
//!
//! A claim is a claim: it is built with no check, and every 32-byte value is
//! well formed (a SHA-256 output has no structure), so the exact length of the
//! carrying field is the whole form check. It is confirmed only by `AccountId`
//! equality with verified state: the account it names with the envelope's
//! identity key ([`ClaimedPqKeyHash::claimed_account`]) must be the account of
//! a verified device (`UnboundFirstMessage::bind`), of the held holder
//! (`ProvisionalSender::held`) or of a verified `IdentityDoc`. Equality with a
//! verified `AccountId` proves the pair of keys by SHA-256 second-preimage
//! resistance; an `AccountId` computed from a claim alone is an address, never
//! a proof.
//!
//! It never becomes an [`IdentityPqKeyHash`]: no
//! `From`, `Into`, `AsRef`, `Deref` or shared trait, and `AccountId::of` does
//! not take it (compile-fail test
//! `tests/ui/fail/claimed_pq_key_hash_is_not_an_identity_pq_key_hash.rs`).

use super::{AccountId, IdentityPqKeyHash, PQ_KEY_HASH_LEN, account_id_of_parts};
use crate::identity::IdentityPublicKey;

/// The `pq_key_hash` a sender claims for its account. Public data, unverified.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClaimedPqKeyHash([u8; PQ_KEY_HASH_LEN]);

impl ClaimedPqKeyHash {
    /// The claim of the 32 bytes the carrying parser read at their fixed
    /// offset. Total: the parser has already refused every other length.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; PQ_KEY_HASH_LEN]) -> Self {
        Self(bytes)
    }

    /// The 32 claimed bytes, to encode the claim again.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PQ_KEY_HASH_LEN] {
        &self.0
    }

    /// The account that `identity` and this claim name together: the one
    /// hashing body of [`AccountId::of`], so the formula exists once. A lookup
    /// key and an address, never a proof (module documentation).
    #[must_use]
    pub fn claimed_account(&self, identity: &IdentityPublicKey) -> AccountId {
        // The hash body takes the field type of the parent module; the value
        // lives for this call only and never leaves it.
        account_id_of_parts(&identity.serialize(), &IdentityPqKeyHash(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mothers;

    /// The oracle's `vector1.account_id` row (`tests/vectors/account_id_v2.txt`,
    /// spec section 3.13.7).
    const VECTOR_1_ACCOUNT_ID: [u8; 32] = [
        0x6d, 0xb3, 0xfb, 0xae, 0x35, 0x05, 0xb9, 0x4f, 0x3b, 0xdf, 0x3b, 0x91, 0x89, 0x03, 0xb2,
        0x25, 0x53, 0xdc, 0x7a, 0x04, 0xde, 0x2e, 0x8d, 0xaa, 0x92, 0x73, 0xa1, 0x8d, 0xe6, 0x67,
        0xaa, 0xef,
    ];

    /// The oracle's `vector1.pq_key_hash` row.
    const VECTOR_1_PQ_KEY_HASH: [u8; 32] = [
        0x56, 0xdf, 0xb7, 0x76, 0x40, 0x74, 0x10, 0xba, 0x1a, 0x25, 0xf2, 0x4b, 0x3f, 0xf5, 0x6d,
        0x31, 0x96, 0x61, 0xaf, 0x41, 0x7e, 0x61, 0x27, 0xba, 0x46, 0x9b, 0x82, 0xdc, 0x98, 0x56,
        0xe0, 0xfc,
    ];

    fn vector_1_identity() -> IdentityPublicKey {
        mothers::seed_a()
            .expect("seed")
            .identity()
            .expect("identity")
            .public_key()
            .expect("public key")
    }

    #[test]
    fn the_claimed_account_of_a_verified_pair_is_its_account_id() {
        let claim = ClaimedPqKeyHash::from_bytes(VECTOR_1_PQ_KEY_HASH);
        let account = claim.claimed_account(&vector_1_identity());
        assert_eq!(account.as_bytes(), &VECTOR_1_ACCOUNT_ID);
        let keys = mothers::account_keys_a().expect("keys");
        assert_eq!(&account, keys.account_id());
        assert_eq!(
            claim.as_bytes(),
            IdentityPqKeyHash::of(keys.identity_pq_public_key()).as_bytes()
        );
    }

    #[test]
    fn a_claim_of_another_pq_key_hash_names_another_account() {
        let identity = vector_1_identity();
        let honest = ClaimedPqKeyHash::from_bytes(VECTOR_1_PQ_KEY_HASH);
        let mut other_bytes = VECTOR_1_PQ_KEY_HASH;
        other_bytes[31] ^= 0x01;
        let other = ClaimedPqKeyHash::from_bytes(other_bytes);
        assert_ne!(honest, other);
        assert_ne!(
            honest.claimed_account(&identity),
            other.claimed_account(&identity)
        );
        assert_ne!(
            &other.claimed_account(&identity),
            mothers::account_keys_a().expect("keys").account_id()
        );
    }
}
