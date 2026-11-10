// SPDX-License-Identifier: AGPL-3.0-only
//! The ML-DSA-65 identity key of the hybrid identity signatures (ADR 0012
//! section 2.8, decision D-SIG and its conditions 3 to 5; card PS-265).
//!
//! - [`IdentityPqKey`] holds the 32-byte FIPS 204 seed ξ, derived from the
//!   account seed under `pigeon.identity-pq.v1`, in a zeroizing heap block, and
//!   the public pairing tag: the 33-byte serialized identity public key of the
//!   same seed, so a signer refuses a PQ key of another seed (ADR 0012 section
//!   2.8). Per
//!   use it builds `<ml_dsa::SigningKey<MlDsa65> as KeyInit>::new(&ξ)`, signs and
//!   drops it at the end of the call; `ml_dsa::SigningKey` derives `Clone` and
//!   has a `Debug`, so it never leaves this module. Its wiping relies on the
//!   `zeroize` features of `ml-dsa` and `shake`, pinned by the compile-time
//!   bounds of `tests::the_wrapper_and_the_zeroize_features_of_ml_dsa_and_shake_are_on`.
//! - Signing is `expanded_key().sign_randomized(message, context, rng)` where
//!   `rng` is `OneShotBlock`: one 32-byte block drawn through ADR 0013's
//!   aborting path (an all-zero block aborts), and an error for any other
//!   request. FIPS 204 hedges it itself: ρ″ = H(K ‖ rnd ‖ μ) (ADR 0013 row 21).
//! - Verification checks exact lengths before any decode (1 952-byte key,
//!   3 309-byte signature, which refuses non-canonical hints and an
//!   out-of-range z) and then calls `verify_with_context`. It never panics on
//!   network input (`tests/it/fuzz_pq_verify.rs`).
//!
//! Residual risk (ADR 0012 condition 9): `ml-dsa` 0.1.1 leaves some stack
//! intermediates unwiped (`rnd` inside `sign_randomized`, ρ″ and the mask y,
//! copies left by a move of the expanded key).

use core::fmt;

use ml_dsa::signature::rand_core::{TryCryptoRng, TryRng};
use ml_dsa::{B32, EncodedVerifyingKey, KeyInit, MlDsa65, Signature, SigningKey, VerifyingKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::derive::{self, DERIVED_KEY_LEN, IDENTITY_PQ_LABEL};
use crate::error::CryptoError;
use crate::identity::IdentityPrivateKey;
use crate::keys::PUBLIC_KEY_LEN;
use crate::random;
use crate::secret::Secret;
use crate::seed::SEED_LEN;

/// Length of an encoded ML-DSA-65 public key (FIPS 204, table 2).
pub const PQ_PUBLIC_KEY_LEN: usize = 1952;
/// Length of an encoded ML-DSA-65 signature (FIPS 204, table 2).
pub const PQ_SIGNATURE_LEN: usize = 3309;
/// Length of the FIPS 204 seed ξ.
const XI_LEN: usize = DERIVED_KEY_LEN;
/// Length of the signing randomness `rnd` (FIPS 204 Algorithm 2).
const RND_LEN: usize = random::BLOCK_LEN;
/// The largest FIPS 204 context string.
pub(crate) const MAX_CONTEXT_LEN: usize = 255;

/// The account's ML-DSA-65 signing key, as its 32-byte seed ξ. A secret type:
/// zeroized on drop, no `Debug`, `Display`, `Clone`, `Serialize` or getter of
/// ξ (compile-fail tests `tests/ui/fail/identity_pq_key_*.rs`, and a field
/// binding test below).
///
/// It also carries the serialized identity public key of the seed it was
/// derived from, so a signer can refuse a pair of keys from two seeds (ADR
/// 0012 section 2.8, Plan: a PQ key not paired with its identity key is
/// refused). Its crate-private derivation computes the tag itself from the
/// same seed bytes as ξ, so no caller can pair ξ with another key.
pub struct IdentityPqKey {
    /// ξ, in a zeroizing heap block.
    xi: Secret<[u8; XI_LEN]>,
    /// The 33-byte serialized identity public key of the same seed. Public.
    paired_identity_key: [u8; PUBLIC_KEY_LEN],
}

impl ZeroizeOnDrop for IdentityPqKey {}

/// An ML-DSA-65 identity public key, 1 952 bytes. Not secret. Every 1 952-byte
/// string decodes to exactly one key, so two keys are compared byte for byte
/// (the pin rule of ADR 0012 section 2.8).
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPqPublicKey(Box<[u8; PQ_PUBLIC_KEY_LEN]>);

impl IdentityPqPublicKey {
    /// Reads a public key received from outside: exactly 1 952 bytes.
    ///
    /// # Errors
    ///
    /// [`CryptoError::InvalidSignature`] for any other length: a key that
    /// cannot have made the signature it comes with, reported like a failed
    /// verification (no detail for a forger).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        let array: [u8; PQ_PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(Self(Box::new(array)))
    }

    /// The 1 952 encoded bytes (a field of `IdentityDoc`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PQ_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// The `ml-dsa` key, decoded from the exact-length encoding.
    fn decode(&self) -> Result<VerifyingKey<MlDsa65>, CryptoError> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(&self.0[..])
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
    }
}

/// Shows only the length, never key bytes (code review of PS-265, criterion 7
/// of PS-020). The key is public, but 1 952 bytes of hex in a log line are
/// noise; compare keys with `==`, not by their printout.
impl fmt::Debug for IdentityPqPublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("IdentityPqPublicKey")
            .field("len", &self.0.len())
            .finish()
    }
}

impl IdentityPqKey {
    /// ξ = HKDF-SHA-256(seed, `pigeon.identity-pq.v1`, 32), in place, paired
    /// with the serialized identity public key of the same `seed`, derived
    /// here (ADR 0012 section 2.8: the tag is not a caller's argument, so a
    /// key of one seed cannot carry the tag of another).
    pub(crate) fn derive_from_seed(seed: &[u8; SEED_LEN]) -> Result<Self, CryptoError> {
        let paired_identity_key = IdentityPrivateKey::derive_from_seed(seed)?
            .public_key()?
            .serialize();
        let mut key = Self {
            xi: Secret::zeroed(),
            paired_identity_key,
        };
        derive::expand_label(seed, IDENTITY_PQ_LABEL, key.xi.fill_in_place())?;
        Ok(key)
    }

    /// A key from a given ξ (the ACVP keyGen vectors), with an explicit tag.
    #[cfg(test)]
    fn from_xi(xi: [u8; XI_LEN], paired_identity_key: [u8; PUBLIC_KEY_LEN]) -> Self {
        let mut key = Self {
            xi: Secret::zeroed(),
            paired_identity_key,
        };
        key.xi.fill_in_place().copy_from_slice(&xi);
        key
    }

    /// The serialized identity public key of the seed this key was derived
    /// from: what a signer compares with its identity key before it signs.
    pub(crate) const fn paired_identity_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.paired_identity_key
    }

    /// The public key.
    ///
    /// # Errors
    ///
    /// [`CryptoError::Internal`] never in practice (ξ always has 32 bytes).
    pub fn public_key(&self) -> Result<IdentityPqPublicKey, CryptoError> {
        let signing_key = self.signing_key()?;
        let encoded = signing_key.expanded_key().verifying_key().encode();
        IdentityPqPublicKey::from_bytes(&encoded).map_err(|_| CryptoError::Internal)
    }

    /// Signs `message` under the FIPS 204 `context` with fresh randomness from
    /// ADR 0013's aborting draw path.
    pub(crate) fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Box<[u8; PQ_SIGNATURE_LEN]>, CryptoError> {
        self.sign_with(message, context, OneShotBlock::drawn())
    }

    /// Signs with the given one-shot randomness (the vectors pass a fixed one).
    fn sign_with(
        &self,
        message: &[u8],
        context: &[u8],
        mut randomness: OneShotBlock,
    ) -> Result<Box<[u8; PQ_SIGNATURE_LEN]>, CryptoError> {
        if context.len() > MAX_CONTEXT_LEN {
            return Err(CryptoError::InvalidDomain);
        }
        let signing_key = self.signing_key()?;
        let signature = signing_key
            .expanded_key()
            .sign_randomized(message, context, &mut randomness)
            .map_err(|_| CryptoError::Internal)?;
        let encoded = signature.encode();
        let array: [u8; PQ_SIGNATURE_LEN] = encoded
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Internal)?;
        Ok(Box::new(array))
    }

    /// `ml-dsa`'s signing key for one use; dropped (and wiped) by the caller
    /// at the end of the call. `KeyInit::new`, not `from_seed`, which the
    /// randomness rules refuse by name (ADR 0012 condition 3).
    fn signing_key(&self) -> Result<SigningKey<MlDsa65>, CryptoError> {
        let xi: &B32 = self
            .xi
            .expose()
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Internal)?;
        Ok(<SigningKey<MlDsa65> as KeyInit>::new(xi))
    }
}

/// Whether `signature` is a valid ML-DSA-65 signature of `message` under
/// `context` by `key`. Lengths are checked before any decode; a malformed
/// signature, a context over 255 bytes or a wrong key is `false`, never a panic.
pub(crate) fn verify(
    key: &IdentityPqPublicKey,
    message: &[u8],
    context: &[u8],
    signature: &[u8],
) -> bool {
    #[cfg(test)]
    tests::VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));
    if signature.len() != PQ_SIGNATURE_LEN || context.len() > MAX_CONTEXT_LEN {
        return false;
    }
    let Ok(signature) = Signature::<MlDsa65>::try_from(signature) else {
        return false;
    };
    key.decode()
        .is_ok_and(|key| key.verify_with_context(message, context, &signature))
}

/// The randomness handed to `sign_randomized`: exactly one 32-byte block, then
/// errors (ADR 0012 condition 4). Never a source of more than one draw.
struct OneShotBlock(Option<Zeroizing<[u8; RND_LEN]>>);

impl OneShotBlock {
    /// One block from ADR 0013's aborting draw path; an all-zero block aborts.
    fn drawn() -> Self {
        let mut block = Zeroizing::new([0_u8; RND_LEN]);
        random::nonzero_block(&mut block);
        Self(Some(block))
    }

    /// A given block (the vectors' `rnd`).
    #[cfg(test)]
    fn given(block: [u8; RND_LEN]) -> Self {
        Self(Some(Zeroizing::new(block)))
    }
}

/// Any request other than the first 32-byte one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OneShotRefused;

impl fmt::Display for OneShotRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the one-shot signing randomness was already used or the wrong size")
    }
}

impl core::error::Error for OneShotRefused {}

impl TryRng for OneShotBlock {
    type Error = OneShotRefused;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Err(OneShotRefused)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Err(OneShotRefused)
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        match self.0.take() {
            Some(block) if destination.len() == RND_LEN => {
                destination.copy_from_slice(&block[..]);
                Ok(())
            }
            _ => Err(OneShotRefused),
        }
    }
}

impl TryCryptoRng for OneShotBlock {}

#[cfg(test)]
pub(crate) mod tests;
