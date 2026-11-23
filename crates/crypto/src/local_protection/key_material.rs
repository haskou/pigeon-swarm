// SPDX-License-Identifier: AGPL-3.0-only
//! The block of the [`RootKey`] and the only way to its bytes (card PS-863,
//! holder SL-HOLD863 R): how a root key is drawn, the [`RootKeyUse`] permission
//! every read or write takes, and the [`SeedHedge`] a key is drawn with (ADR 0013
//! row 3).
//!
//! `RootKey` itself stays in the parent, because `public_items.txt` lists it there
//! and a public item in a private module is refused by the inventory (ADR 0001
//! section 2.7 rule 1). Its field is visible to every child of the parent, so the
//! field holds a [`RootKeyBlock`], whose own field is private to this file: a
//! child of the parent reaches no byte of a root key through it. This file has no
//! product child module, and its content is held by its reviewed digest in
//! `tests/capability_files.txt`.

use subtle::ConstantTimeEq as _;
use zeroize::ZeroizeOnDrop;

use super::RootKey;
use super::format::ROOT_KEY_LEN;
use super::hedge_key::HedgeUse;
use super::seal::SealUse;
use super::seed_wrap::SeedUse;
use crate::random;
use crate::random::process_context::ProcessContext;
use crate::secret::Secret;
use crate::seed::Seed;

/// The 32 bytes of a root key in a zeroizing heap block. The field is private to
/// this file; a read or a write takes a [`RootKeyUse`].
pub(super) struct RootKeyBlock(Secret<[u8; ROOT_KEY_LEN]>);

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
    /// A new root key, written in place (ADR 0013 row 3): hedged with the
    /// seed and the process context when a seed is in memory
    /// (`pigeon.random.root-key.v1`), otherwise 32 bytes from the aborting OS
    /// draw path (no secret exists yet, ADR 0013 section 3.4).
    pub(super) fn generate(hedge: Option<SeedHedge<'_>>) -> Self {
        let mut root_key = Self::zeroed();
        match hedge {
            Some(SeedHedge { seed, context }) => {
                seed.hedge_root_key_into(context, root_key.fill_in_place());
            }
            None => random::fill(root_key.fill_in_place()),
        }
        root_key
    }

    /// An all-zero block to open a sealed root key into.
    pub(super) fn zeroed_for(_permission: RootKeyUse) -> Self {
        Self::zeroed()
    }

    /// The bytes, for the use `_permission` names.
    pub(super) fn read(&self, _permission: RootKeyUse) -> &[u8; ROOT_KEY_LEN] {
        self.expose()
    }

    /// The writable block, for the use `_permission` names.
    pub(super) fn write(&mut self, _permission: RootKeyUse) -> &mut [u8; ROOT_KEY_LEN] {
        self.fill_in_place()
    }

    /// Constant-time equality, for the write check and the tests. It tells one
    /// bit about two keys the caller already holds.
    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.expose().ct_eq(other.expose()).into()
    }

    fn zeroed() -> Self {
        Self(RootKeyBlock(Secret::zeroed()))
    }

    fn fill_in_place(&mut self) -> &mut [u8; ROOT_KEY_LEN] {
        self.0.0.fill_in_place()
    }

    fn expose(&self) -> &[u8; ROOT_KEY_LEN] {
        self.0.0.expose()
    }

    /// A root key of the given bytes, for the vectors of the tests.
    #[cfg(test)]
    pub(super) fn from_test_bytes(bytes: [u8; ROOT_KEY_LEN]) -> Self {
        let mut root_key = Self::zeroed();
        root_key.fill_in_place().copy_from_slice(&bytes);
        root_key
    }

    /// The bytes, for the tests that recompute a value derived from them.
    #[cfg(test)]
    pub(super) fn test_bytes(&self) -> &[u8; ROOT_KEY_LEN] {
        self.expose()
    }
}

/// What a root key is hedged with when the account's seed is in memory (ADR
/// 0013 row 3): the seed (`S`) and the process context of this draw (start
/// time ‖ root-key counter), so the same seed gives a different root key at
/// every draw even when the generator repeats `R` (audit finding AUD-CRY L5,
/// card PS-746).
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

    /// Review SL-R-PS021 finding 2: the hand-written `ZeroizeOnDrop` markers are
    /// bound to the field types (the `identity.rs` pattern): if the fields stop
    /// being a `RootKeyBlock` over a `Secret<[u8; 32]>` this does not compile.
    #[test]
    fn root_key_is_zeroize_on_drop_heap_storage() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        const _: fn(RootKey) -> RootKeyBlock = |RootKey(block)| block;
        const _: fn(RootKeyBlock) -> Secret<[u8; ROOT_KEY_LEN]> = |RootKeyBlock(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; ROOT_KEY_LEN]>>();
        assert_zeroize_on_drop::<RootKeyBlock>();
        assert_zeroize_on_drop::<RootKey>();
        assert_eq!(ROOT_KEY_LEN, 32);
        assert_eq!(size_of::<RootKey>(), size_of::<usize>());
        assert_eq!(RootKey::zeroed().expose().len(), ROOT_KEY_LEN);
    }
}
