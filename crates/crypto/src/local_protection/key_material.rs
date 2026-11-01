// SPDX-License-Identifier: AGPL-3.0-only
//! The private side of [`RootKey`]: how a root key is drawn and read inside
//! the crate, and the [`SeedHedge`] it is drawn with (ADR 0013 row 3).
//!
//! Split from the parent module so that `local_protection.rs` keeps the public
//! types and entry points and this file keeps their private construction (card
//! PS-851). The type itself stays in the parent: `public_items.txt` lists it
//! there, and a public item in a private module is refused by the inventory
//! (ADR 0001 section 2.7 rule 1). Everything here is `pub(super)` or
//! `pub(crate)`: no new public item.

use subtle::ConstantTimeEq as _;

use super::RootKey;
use super::format::ROOT_KEY_LEN;
use crate::random;
use crate::random::process_context::ProcessContext;
use crate::secret::Secret;
use crate::seed::Seed;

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

    pub(super) fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    pub(super) fn fill_in_place(&mut self) -> &mut [u8; ROOT_KEY_LEN] {
        self.0.fill_in_place()
    }

    pub(super) fn expose(&self) -> &[u8; ROOT_KEY_LEN] {
        self.0.expose()
    }

    /// Constant-time equality, for the write check and the tests.
    pub(super) fn same_as(&self, other: &Self) -> bool {
        self.expose().ct_eq(other.expose()).into()
    }

    #[cfg(test)]
    pub(super) fn from_test_bytes(bytes: [u8; ROOT_KEY_LEN]) -> Self {
        let mut root_key = Self::zeroed();
        root_key.fill_in_place().copy_from_slice(&bytes);
        root_key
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
