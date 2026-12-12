// SPDX-License-Identifier: AGPL-3.0-only
//! The block of the [`RootKey`] and the only way to its use: the [`RootKeyUse`] permission
//! every purpose method takes, and the [`SeedHedge`] a key is drawn with (ADR 0013 row 3).
//!
//! `RootKey` itself stays in the parent, because `public_items.txt` lists it there
//! and a public item in a private module is refused by the inventory (ADR 0001
//! section 2.7 rule 1). Its field is visible to every child of the parent, so the
//! field holds a [`RootKeyBlock`], whose own field is private to this file: a
//! child of the parent reaches the primitive layer's root key only through a
//! method that takes a [`RootKeyUse`]. The bytes of a root key are never read in
//! this crate: the primitive layer draws, opens, seals and hedges it and makes
//! its AES-256-GCM key. This file has no product child module, and its content
//! is held by its reviewed digest in `tests/capability_files.txt`.

use pigeon_crypto_primitives::local_protection::RootKey as PrimitiveRootKey;
use pigeon_keys::aead::WrapKey as AeadWrapKey;
use zeroize::ZeroizeOnDrop;

use super::RootKey;
use super::hedge_key::HedgeUse;
use super::seal::SealUse;
use super::seed_wrap::SeedUse;
use crate::random::process_context::ProcessContext;
use crate::seed::Seed;

/// The root key of the primitive layer, in its locked block. The field is private
/// to this file; a use takes a [`RootKeyUse`].
pub(super) struct RootKeyBlock(PrimitiveRootKey);

impl ZeroizeOnDrop for RootKeyBlock {}

/// The permission to read or write the bytes of a root key. Each variant holds a
/// token whose field is private to the file that makes it, so the three uses are
/// exactly: AES-256-GCM and the nonce hedged over the key (`seal.rs`), the
/// derivation of `HK` (`hedge_key.rs`), the seal of the seed (`seed_wrap.rs`).
/// Each of those files is reviewed by digest (`tests/capability_files.txt`).
pub(super) enum RootKeyUse {
    /// AES-256-GCM under or of the root key, and the nonce of its wrap.
    Seal(SealUse),
    /// The derivation of the client hedge key `HK` (ADR 0013 row 4).
    Hedge(HedgeUse),
    /// The seal and the open of the recovery seed (ADR 0001 \[A27\]).
    Seed(SeedUse),
}

impl RootKey {
    /// A new root key, made in the primitive layer (ADR 0013 row 3): hedged with
    /// the seed and the process context when a seed is in memory
    /// (`pigeon.random.root-key.v1`), otherwise 32 bytes from the aborting OS
    /// draw path (no secret exists yet, ADR 0013 section 3.4).
    pub(super) fn generate(hedge: Option<SeedHedge<'_>>) -> Self {
        Self(RootKeyBlock(match hedge {
            Some(SeedHedge { seed, context }) => seed.hedged_root_key(context),
            None => PrimitiveRootKey::generate(),
        }))
    }

    /// The root key that `primitive` opened, for the use `_permission` names.
    pub(super) fn from_primitive(_permission: RootKeyUse, primitive: PrimitiveRootKey) -> Self {
        Self(RootKeyBlock(primitive))
    }

    /// The primitive layer's root key, for the use `_permission` names: it opens,
    /// seals and hedges, and has no byte exit.
    pub(super) fn primitive(&self, _permission: RootKeyUse) -> &PrimitiveRootKey {
        &self.0.0
    }

    /// The AES-256-GCM key of this root key, for the use `_permission` names.
    pub(super) fn aead_key(&self, _permission: RootKeyUse) -> AeadWrapKey {
        self.0.0.aead_key()
    }

    /// Constant-time equality, for the write check and the tests. It tells one
    /// bit about two keys the caller already holds.
    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.0.0.same_as(&other.0.0)
    }

    /// A root key of the given bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(super) fn from_test_bytes(bytes: [u8; 32]) -> Self {
        Self(RootKeyBlock(PrimitiveRootKey::from_test_bytes(bytes)))
    }

    /// The bytes, for the tests that recompute a value derived from them.
    #[cfg(test)]
    pub(super) fn test_bytes(&self) -> &[u8; 32] {
        self.0.0.test_bytes()
    }
}

/// What a root key is hedged with when the account's seed is in memory (ADR
/// 0013 row 3): the seed (`S`) and the process context of this draw (start
/// time ‖ root-key counter), so the same seed gives a different root key at
/// every draw even when the generator repeats `R`.
#[derive(Clone, Copy)]
pub(crate) struct SeedHedge<'a> {
    /// The seed, `S` of row 3.
    pub(crate) seed: &'a Seed,
    /// The context of this draw, from the process state of the root-key domain.
    pub(crate) context: ProcessContext,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::assert_zeroize_on_drop;

    /// The hand-written `ZeroizeOnDrop` markers are
    /// bound to the field types (the `identity.rs` pattern): if the fields stop
    /// being a `RootKeyBlock` over the primitive layer's root key this does not
    /// compile.
    #[test]
    fn root_key_is_zeroize_on_drop_locked_block() {
        const _: fn(RootKey) -> RootKeyBlock = |RootKey(block)| block;
        const _: fn(RootKeyBlock) -> PrimitiveRootKey = |RootKeyBlock(key)| key;
        assert_zeroize_on_drop::<PrimitiveRootKey>();
        assert_zeroize_on_drop::<RootKeyBlock>();
        assert_zeroize_on_drop::<RootKey>();
        assert_eq!(size_of::<RootKey>(), size_of::<usize>());
    }
}
