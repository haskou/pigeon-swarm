// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed (spec §3.1, ADR 0001 sections 2.1 and 2.5).

use crate::error::{CryptoError, SeedError};
use crate::identity::IdentityPrivateKey;
use crate::secret::Secret;
use zeroize::ZeroizeOnDrop;

/// Length of the canonical seed: 64 ASCII bytes in `[0-9a-z]` (ADR 0001 section 2.1).
pub(crate) const SEED_LEN: usize = 64;

/// The recovery seed: the only root secret of an account.
///
/// Heap storage `Box<Zeroizing<[u8; 64]>>` (ADR 0001 section 2.6); no `Debug`,
/// `Display`, `Clone`, `PartialEq` or `Serialize`. The seed is filled in place
/// from the validated input, so moving a `Seed` moves a pointer.
///
/// Implemented so far: strict reading ([`Seed::from_provisioning`]) and the
/// identity derivation ([`Seed::identity`]). Typed-input normalization
/// (`parse_typed`), the creation flow (`creation::begin`, `PendingSeed`) and the
/// history key belong to later cards (ADR 0001 sections 2.2, 2.5).
pub struct Seed(Secret<[u8; SEED_LEN]>);

impl ZeroizeOnDrop for Seed {}

impl Seed {
    /// Reads a seed that arrived by device provisioning: exactly 64 canonical
    /// bytes, **no** normalization (ADR 0001 section 2.2, last paragraph).
    ///
    /// The seed is copied once, into the zeroizing block. The caller keeps the
    /// payload in its own `Zeroizing` buffer and drops it right after.
    ///
    /// # Errors
    ///
    /// [`SeedError::WrongLength`] unless the input is exactly 64 bytes;
    /// [`SeedError::InvalidCharacter`] for the first byte outside `[0-9a-z]`
    /// (upper case is **not** folded here). The error never contains the byte.
    pub fn from_provisioning(payload: &[u8]) -> Result<Self, SeedError> {
        if payload.len() != SEED_LEN {
            return Err(SeedError::WrongLength);
        }
        if let Some(index) = payload.iter().position(|byte| !is_seed_byte(*byte)) {
            return Err(SeedError::InvalidCharacter { index });
        }
        let mut seed = Self(Secret::zeroed());
        seed.0.expose_mut().copy_from_slice(payload);
        Ok(seed)
    }

    /// Derives the account identity private key (ADR 0001 section 2.3).
    ///
    /// Deterministic: the same seed always gives the same key. The key is
    /// re-derived on each call, never cached (rule 3).
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] if HKDF fails, which it does not for 32 bytes.
    pub fn identity(&self) -> Result<IdentityPrivateKey, CryptoError> {
        IdentityPrivateKey::derive_from_seed(self.0.expose())
    }
}

#[cfg(test)]
impl Seed {
    pub(crate) fn zeroed() -> Self {
        Self(Secret::zeroed())
    }
}

/// `[0-9a-z]`, the seed alphabet (36 symbols).
fn is_seed_byte(byte: u8) -> bool {
    byte.is_ascii_digit() || byte.is_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR_ONE: &[u8; SEED_LEN] =
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    /// The `ZeroizeOnDrop` marker above is hand-written, so this test binds
    /// the field type: if the field stops being a `Secret<[u8; 64]>` (and so
    /// stops being wiped by `Secret`'s zeroizing block) this does not compile.
    #[test]
    fn seed_is_zeroize_on_drop_heap_storage() {
        const _: fn(Seed) -> Secret<[u8; SEED_LEN]> = |seed| seed.0;
        assert_zeroize_on_drop::<Secret<[u8; SEED_LEN]>>();
        assert_zeroize_on_drop::<Seed>();
        assert_eq!(SEED_LEN, 64);
        // One pointer wide: the 64 bytes live on the heap.
        assert_eq!(size_of::<Seed>(), size_of::<usize>());
        assert_eq!(Seed::zeroed().0.expose().len(), SEED_LEN);
    }

    #[test]
    fn provisioning_accepts_exactly_64_canonical_bytes() {
        let seed = Seed::from_provisioning(VECTOR_ONE).expect("canonical seed");
        assert_eq!(seed.0.expose(), VECTOR_ONE);
    }

    #[test]
    fn provisioning_rejects_every_length_but_64() {
        for length in [0, 1, 63, 65, 128] {
            let input = vec![b'a'; length];
            assert_eq!(
                Seed::from_provisioning(&input).err(),
                Some(SeedError::WrongLength),
                "length {length}"
            );
        }
    }

    #[test]
    fn provisioning_does_not_fold_case_or_skip_separators() {
        let mut upper = *VECTOR_ONE;
        upper[3] = b'D';
        assert_eq!(
            Seed::from_provisioning(&upper).err(),
            Some(SeedError::InvalidCharacter { index: 3 })
        );
        let mut spaced = *VECTOR_ONE;
        spaced[10] = b' ';
        assert_eq!(
            Seed::from_provisioning(&spaced).err(),
            Some(SeedError::InvalidCharacter { index: 10 })
        );
        let mut non_ascii = *VECTOR_ONE;
        non_ascii[63] = 0xC3;
        assert_eq!(
            Seed::from_provisioning(&non_ascii).err(),
            Some(SeedError::InvalidCharacter { index: 63 })
        );
    }

    #[test]
    fn the_same_seed_derives_the_same_identity_key() {
        let first = Seed::from_provisioning(VECTOR_ONE).expect("seed");
        let second = Seed::from_provisioning(VECTOR_ONE).expect("seed");
        let public_first = first.identity().expect("derive").public_key().expect("key");
        let public_second = second
            .identity()
            .expect("derive")
            .public_key()
            .expect("key");
        assert_eq!(public_first, public_second);
    }
}
