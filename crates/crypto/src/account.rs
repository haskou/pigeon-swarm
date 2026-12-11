// SPDX-License-Identifier: AGPL-3.0-only
//! `AccountId`, the public identifier of an account, and `IdentityPqKeyHash`,
//! the hash of the account's ML-DSA-87 identity key that the `AccountId`
//! commits to (spec section 3.13.7, ADR 0001 section 2.9).
//!
//! ```text
//! pq_key_hash = SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || ML-DSA-87 public key)   2 623 bytes in
//! AccountId   = SHA-256("pigeon.account-id.v2" || identity public key || 0x87 || pq_key_hash) 86 bytes in
//! ```
//!
//! Every input has a fixed length and a fixed field order, so one pair of keys
//! has one encoding and one `AccountId`. The classical key comes only from a
//! validated [`IdentityPublicKey`] and the PQ key only from an exact-length
//! [`IdentityPqPublicKey`] (every 2 592-byte string is one key).
// Module-wide because clippy refuses lint attributes on a `use` item
// (`useless_attribute`); `tests/it/public_inventory.rs` fails on any `pub use`
// that `public_items.txt` does not list.
#![expect(
    clippy::pub_use,
    reason = "ADR 0004 section 3: `ACCOUNT_ID_LEN` lives in pigeon-crypto-base, which \
              the key adapter also reads, and keeps its public path here; \
              `public_items.txt` lists the re-export"
)]

use sha2::{Digest, Sha256};

use crate::identity::IdentityPublicKey;
use crate::identity_pq::IdentityPqPublicKey;
use pigeon_keys::curve::PUBLIC_KEY_LEN;

pub mod claim;

/// Domain-separation prefix of the `AccountId` hash input: 20 ASCII bytes, no
/// NUL, no length prefix (spec section 3.13.7). Not an HKDF `info`.
const ACCOUNT_ID_PREFIX: &[u8] = b"pigeon.account-id.v2";

/// Domain-separation prefix of the `pq_key_hash` input: 30 ASCII bytes, no
/// NUL, no length prefix (spec section 3.13.7).
const PQ_KEY_HASH_PREFIX: &[u8] = b"pigeon.identity-pq-key-hash.v1";

/// The key kind byte of an ML-DSA-87 public key, in both hash inputs (spec
/// section 3.13.7). It separates algorithms should another PQ key kind come,
/// and it is none of the libsignal key type bytes (`0x05`, `0x07`, `0x08`,
/// `0x0A`), so a PQ kind never reads as a libsignal key.
const K_MLDSA87: u8 = 0x87;

/// Bytes one `AccountId` hashes: the prefix, the 33-byte identity key, the
/// kind byte and the PQ key hash (spec section 3.13.7). The exact-count tests
/// of `work_count` record it; the assertion pins the value, so a change of the
/// hash input is a compile error here and not a silent change of the count.
const ACCOUNT_ID_HASHED_BYTES: usize =
    ACCOUNT_ID_PREFIX.len() + PUBLIC_KEY_LEN + 1 + PQ_KEY_HASH_LEN;
const _: () = assert!(ACCOUNT_ID_HASHED_BYTES == 86);

/// Length of an `AccountId` in bytes: a full SHA-256 output, never truncated.
pub use pigeon_crypto_base::account::ACCOUNT_ID_LEN;

/// Length of an [`IdentityPqKeyHash`] in bytes: a full SHA-256 output.
pub const PQ_KEY_HASH_LEN: usize = 32;

/// `SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || pk)` of an account's
/// ML-DSA-87 identity public key: the half of the `AccountId` input that
/// commits to the post-quantum key. Public data.
///
/// Its only constructor is [`Self::of`]: no `From<[u8; 32]>`, `Default` or
/// `TryFrom<&[u8]>`, so a value always comes from a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IdentityPqKeyHash([u8; PQ_KEY_HASH_LEN]);

impl IdentityPqKeyHash {
    /// The hash of `identity_pq`.
    #[must_use]
    pub fn of(identity_pq: &IdentityPqPublicKey) -> Self {
        let key_bytes = identity_pq.as_bytes();
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(PQ_KEY_HASH_PREFIX.len() + 1 + key_bytes.len());
        let mut hasher = Sha256::new();
        hasher.update(PQ_KEY_HASH_PREFIX);
        hasher.update([K_MLDSA87]);
        hasher.update(key_bytes);
        Self(hasher.finalize().into())
    }

    /// The 32 hash bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PQ_KEY_HASH_LEN] {
        &self.0
    }
}

/// `SHA-256("pigeon.account-id.v2" || identity_public_key || 0x87 ||
/// pq_key_hash)`: the 32 bytes that identify an account. It commits to both
/// identity keys, so one classical key with another PQ key is another account.
///
/// Public, not a secret. It has two sources, and only the first is a proof.
/// [`Self::of`] computes it from a validated [`IdentityPublicKey`] and an
/// [`IdentityPqKeyHash`] (the hash function takes nothing else), so one account
/// cannot have several `AccountId`s through non-canonical key encodings. The
/// join of a node's stored state (`DeviceListJoin::from_stored_for_account`, then
/// its `account_id`) gives one with no hash and no key: it is as good as that
/// stored state, which the node verified when it stored it, and crafted state
/// gives one from any 32 bytes. Code that must know an account belongs to its
/// keys compares with [`Self::of`].
///
/// The temporary identity of device linking has its own id type, which keeps
/// the classical-only formula and is never an `AccountId`
/// ([`LinkingTemporaryId`](crate::identity_records::linking_bundle::temporary_id::LinkingTemporaryId)).
///
/// Its textual encoding is not frozen here: the UI/SDK card must pick one that
/// is injective.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AccountId([u8; ACCOUNT_ID_LEN]);

impl AccountId {
    /// The account identifier of the identity key `identity` and the PQ key
    /// whose hash is `pq_key_hash`. Both keys must be the account's own pair
    /// (from one seed, or from one verified `IdentityDoc`).
    #[must_use]
    pub fn of(identity: &IdentityPublicKey, pq_key_hash: &IdentityPqKeyHash) -> Self {
        account_id_of_parts(&identity.serialize(), pq_key_hash)
    }

    /// The account named by bytes this crate has compared with a node's stored
    /// join state (`DeviceListJoin::from_stored_for_account`): reading a join
    /// must verify and hash nothing. The second source of the type's
    /// documentation: the bytes come from a fetch request, so they are a
    /// received value, and all that vouches for them is that they equal the
    /// account in a state the node verified at store. No hash proves them, and
    /// crafted state (a deliberate write to the node's store) passes any 32
    /// bytes, so this stays inside the crate and has that one caller.
    pub(crate) const fn from_stored_bytes(bytes: [u8; ACCOUNT_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// The 32 identifier bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.0
    }
}

/// The one hashing body of the `AccountId`: the prefix, the 33 serialized bytes
/// of a validated identity key, the kind byte and the PQ key hash, in that
/// order (86 bytes).
fn account_id_of_parts(
    identity_bytes: &[u8; PUBLIC_KEY_LEN],
    pq_key_hash: &IdentityPqKeyHash,
) -> AccountId {
    // One-line hook: `tools/dev/product-artifact-check.sh` reads only a
    // single-line gated `work_count` call.
    #[cfg(feature = "test-support")]
    crate::work_count::record_hashed_bytes(ACCOUNT_ID_HASHED_BYTES);
    let mut hasher = Sha256::new();
    hasher.update(ACCOUNT_ID_PREFIX);
    hasher.update(identity_bytes);
    hasher.update([K_MLDSA87]);
    hasher.update(pq_key_hash.as_bytes());
    AccountId(hasher.finalize().into())
}

#[cfg(test)]
mod tests;
