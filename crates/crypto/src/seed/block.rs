// SPDX-License-Identifier: AGPL-3.0-only
//! The zeroizing block that holds the 64 seed characters, and the only reads of
//! it (ADR 0001 sections 2.5 and 2.6).
//!
//! A leaf module with no child outside `cfg(test)` (a private field is visible
//! to child modules), and its field is private, so no other file reads the
//! bytes. Every function here derives from them, checks them, seals them (the
//! provisioning payload, and the store record through a `SeedSealing` only
//! `local_protection::seed_wrap` builds) or, with the creation flow's
//! [`Token`], hands them out. `typed` and `generation` can write a new block
//! through [`SeedBlock::filled`] but never read one. `tests/it/source_rules.rs`
//! refuses any function outside the closed list, and
//! `the_capability_files_match_their_reviewed_digests` fails on any edit until
//! the digest is reviewed. Notes: ADR 0001 section 2.7.4, `seed/block.rs`.

use zeroize::ZeroizeOnDrop;

use super::{SEED_LEN, is_seed_byte};
use crate::creation::Token;
use crate::error::{CryptoError, LocalProtectionError};
use crate::history::error::HistoryError;
use crate::history::keys::HistoryKey;
use crate::identity::IdentityPrivateKey;
use crate::identity_pq::IdentityPqKey;
use crate::local_protection::seed_wrap::{SealedSeed, SeedSealing};
use crate::random::process_context::{ProcessContext, hedged_with_context};
use crate::secret::Secret;
use crate::session::linking::error::ProvisioningError;
use crate::session::linking::plaintext::ProvisioningPlaintext;

/// The 64 canonical seed characters in a locked, zeroizing block.
///
/// Locked storage `Secret<[u8; 64]>` (ADR 0001 section 2.6.1): moving a
/// block moves a pointer. No `Debug`, `Display`, `Clone`, `PartialEq` or
/// `Serialize`.
pub(super) struct SeedBlock(Secret<[u8; SEED_LEN]>);

impl ZeroizeOnDrop for SeedBlock {}

impl SeedBlock {
    /// Makes a new block and lets `fill` write its 64 bytes, in place. The
    /// closure sees only the block it is making, never an existing one; the
    /// block is wiped when `fill` fails.
    pub(super) fn filled<E>(
        fill: impl FnOnce(&mut [u8; SEED_LEN]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut block = Self(Secret::zeroed());
        fill(block.0.fill_in_place())?;
        Ok(block)
    }

    /// Whether all 64 bytes are in the seed alphabet `[0-9a-z]`.
    pub(super) fn is_canonical(&self) -> bool {
        self.0.expose().iter().all(|byte| is_seed_byte(*byte))
    }

    /// The account identity private key (ADR 0001 section 2.3).
    pub(super) fn identity(&self) -> Result<IdentityPrivateKey, CryptoError> {
        IdentityPrivateKey::derive_from_seed(self.0.expose())
    }

    /// The ML-DSA-87 identity signing key of the account (ADR 0012 section 2.8).
    pub(super) fn identity_pq(&self) -> Result<IdentityPqKey, CryptoError> {
        IdentityPqKey::derive_from_seed(self.0.expose())
    }

    /// The history root key of `key_version` (ADR 0019 section 2.3).
    pub(super) fn history_key(&self, key_version: u8) -> Result<HistoryKey, HistoryError> {
        HistoryKey::derive_from_seed(self.0.expose(), key_version)
    }

    /// The raw 64 canonical bytes, for the creation flow only: it takes the
    /// [`Token`] that only `creation.rs` makes (ADR 0001 section 2.5, A2).
    pub(super) fn canonical_bytes(&self, _creation: Token) -> &[u8; SEED_LEN] {
        self.0.expose()
    }

    /// The root key hedged with this seed (ADR 0013 section 3.2, row 3).
    pub(super) fn hedge_root_key_into(&self, context: ProcessContext, root_key: &mut [u8; 32]) {
        hedged_with_context(
            crate::random::ROOT_KEY_DOMAIN,
            self.0.expose(),
            context,
            root_key,
        );
    }

    /// The provisioning exit: the 64 bytes go straight into the provisioning
    /// payload (ADR 0001 section 2.5 \[A1\], ADR 0025 §2.8.1).
    pub(super) fn provision_into(
        &self,
        plaintext: &mut ProvisioningPlaintext,
    ) -> Result<(), ProvisioningError> {
        plaintext.append_secret(self.0.expose())
    }

    /// The persist exit: the 64 bytes go straight into the AEAD of `sealing`
    /// (ADR 0001 section 2.5 \[A1\], \[A27\]).
    pub(super) fn seal_for_store(
        &self,
        sealing: SeedSealing<'_>,
    ) -> Result<SealedSeed, LocalProtectionError> {
        sealing.seal(self.0.expose())
    }
}

#[cfg(test)]
impl SeedBlock {
    /// A zero block, for tests.
    pub(super) fn zeroed() -> Self {
        Self(Secret::zeroed())
    }

    /// The raw bytes, for tests of this crate only.
    pub(super) fn bytes_for_tests(&self) -> &[u8; SEED_LEN] {
        self.0.expose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::assert_zeroize_on_drop;

    /// The `ZeroizeOnDrop` marker above is hand-written, so this test binds
    /// the field type: if the field stops being a `Secret<[u8; 64]>` (and so
    /// stops being wiped by `Secret`'s zeroizing block) this does not compile.
    #[test]
    fn the_seed_block_is_zeroize_on_drop_heap_storage() {
        const _: fn(SeedBlock) -> Secret<[u8; SEED_LEN]> = |SeedBlock(secret)| secret;
        assert_zeroize_on_drop::<Secret<[u8; SEED_LEN]>>();
        assert_zeroize_on_drop::<SeedBlock>();
        // One pointer wide: the 64 bytes live in the locked block, not inline.
        assert_eq!(size_of::<SeedBlock>(), size_of::<usize>());
        assert_eq!(SeedBlock::zeroed().0.expose().len(), SEED_LEN);
    }

    #[test]
    fn a_failed_fill_makes_no_block() {
        let result = SeedBlock::filled(|bytes| {
            bytes.fill(b'a');
            Err::<(), CryptoError>(CryptoError::Internal)
        });
        assert_eq!(result.err(), Some(CryptoError::Internal));
    }

    #[test]
    fn a_block_is_canonical_only_with_alphabet_bytes() {
        let good = SeedBlock::filled(|bytes| {
            bytes.fill(b'7');
            Ok::<(), CryptoError>(())
        })
        .expect("filled");
        assert!(good.is_canonical());
        assert!(!SeedBlock::zeroed().is_canonical());
    }
}
