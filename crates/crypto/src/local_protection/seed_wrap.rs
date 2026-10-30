// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery seed, sealed under the root key for the `SQLCipher` store, so a
//! profile reopens with the password alone (spec §3.4 invariant 2: the seed is
//! on disk only inside `SQLCipher`; spec §3.3: everything local is encrypted
//! under the root key). Card PS-826.
//!
//! ```text
//! sealed form     = version (1) ‖ nonce (12) ‖ sealed seed (64) ‖ GCM tag (16)   93 bytes
//! AES-256-GCM key = the root key
//! AAD             = "pigeon.store.seed.v1" ‖ version ‖ account id (32)
//! ```
//!
//! This is the **persist exit** of the seed (ADR 0001 section 2.5 \[A1\]: every
//! exit of the secret encrypts): [`SealedSeed::seal`] for the store to write,
//! [`SealedSeed::open`] to read the seed back. The 64 bytes reach the AEAD
//! through `Seed::seal_for_store`, which reads the block inside `seed/block.rs`
//! and hands it to a `SeedSealing`; only this module can build one, so no
//! other code of the crate gets the bytes through that exit. The seal and the
//! open are libsignal's AES-256-GCM through `signal_crypto`, as for the device
//! key, the private prekeys and the mailbox keys; the layout is theirs with
//! another purpose string, so a sealed seed opens as nothing else and nothing
//! else opens as a seed.
//!
//! **The account id is in the AAD, and is checked again after the tag.** The
//! profile stores its account binding (`account.id.v1`) next to this record;
//! `open` takes that stored id, so a sealed seed of another account copied
//! into the profile does not open. After the tag verifies, the plaintext must
//! be one canonical seed (exactly 64 bytes of `[0-9a-z]`,
//! `Seed::from_provisioning`) whose identity derives the same account id
//! ([`LocalProtectionError::Malformed`] otherwise). The second
//! check does not trust the sealer: a record sealed under the right root key
//! with a wrong id in its AAD is still refused.
//!
//! **Another profile's record does not open.** The root key is drawn per
//! profile (ADR 0013 row 3), so a record moved from another profile, even one
//! of the same account, fails the tag.
//!
//! **The nonce is hedged** (ADR 0013 row 29, section 3.2; domain
//! `pigeon.random.seed-nonce.v1`, ADR 0001 `[A27]`): `S` is the client hedge
//! key `HK` of the root key, `X` the 64 seed bytes (a fixed length, so no
//! length prefix), and the context `u16 BE len(AAD) ‖ AAD`. With a working
//! generator the nonce is a fresh uniform 96-bit value; under a generator
//! stuck on one `R` it is a function of (`HK`, seed, AAD), so two seals under
//! one root key share a nonce only when they seal the same seed for the same
//! account, and then the two records are identical and leak nothing.
//!
//! Residual risk, as for every secret in this crate: the AES key schedule and
//! the GHASH state inside `signal_crypto` have no `Drop` (ADR 0002 section
//! 2.10 R1). The plaintext and the decrypted copy live in `Zeroizing` buffers.

use signal_crypto::{Aes256GcmDecryption, Aes256GcmEncryption};
use zeroize::Zeroizing;

use super::RootKey;
use super::format::{NONCE_LEN, TAG_LEN};
use super::hedge_key::HedgeKey;
use crate::account::{ACCOUNT_ID_LEN, AccountId};
use crate::error::LocalProtectionError;
use crate::random;
use crate::seed::{SEED_LEN, Seed};

/// The purpose string at the start of the AAD (registered in ADR 0001
/// section 2.3 [A4], amendment [A27]).
const SEED_AAD: &[u8] = b"pigeon.store.seed.v1";
/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0012 AG4).
const FORMAT_VERSION: u8 = 1;
/// The floor of the reader (ADR 0012 AG3). The coexistence window of v1 is
/// `[1, 1]`.
const MIN_FORMAT_VERSION: u8 = 1;
const _: () = assert!(MIN_FORMAT_VERSION <= FORMAT_VERSION);

/// Bytes before the ciphertext: the version and the nonce.
const HEADER_LEN: usize = 1 + NONCE_LEN;
/// Length of the AAD: purpose string, format version, account id.
const AAD_LEN: usize = SEED_AAD.len() + 1 + ACCOUNT_ID_LEN;

/// A sealed seed: the stored form, 93 bytes. Not secret.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedSeed([u8; SealedSeed::LEN]);

impl SealedSeed {
    /// The exact length of the stored form.
    pub const LEN: usize = HEADER_LEN + SEED_LEN + TAG_LEN;

    /// Reads a stored sealed seed: a version inside the reader's window first,
    /// then the exact length, so a record of another version gets the version
    /// error whatever its length and reaches no AEAD (ADR 0012 AG3 and AG4).
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::FormatVersionBelowFloor`] or
    /// [`LocalProtectionError::FormatVersionUnknown`] (checked first), and
    /// [`LocalProtectionError::Malformed`] for an empty input or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LocalProtectionError> {
        let Some(&version) = bytes.first() else {
            return Err(LocalProtectionError::Malformed);
        };
        check_version(version)?;
        let bytes: [u8; Self::LEN] = bytes
            .try_into()
            .map_err(|_| LocalProtectionError::Malformed)?;
        Ok(Self(bytes))
    }

    /// The bytes to store.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; Self::LEN] {
        self.0
    }

    /// Seals `seed` under `root_key` for the store, bound to the account the
    /// seed derives, with a nonce hedged with `HK` and bound to the seed and
    /// the AAD (ADR 0013 row 29), and checks that the result opens again to a
    /// seed of the same account (the write check of ADR 0002 section 2.5 step 5).
    ///
    /// The account id is derived here, never taken from the caller, so a
    /// caller cannot seal a seed under another account's AAD.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::Internal`] (unreachable in practice: an
    /// identity derivation or a write check that fails). A generator failure
    /// aborts the process instead (ADR 0013 section 3.6).
    pub fn seal(seed: &Seed, root_key: &RootKey) -> Result<Self, LocalProtectionError> {
        let account_id = account_of(seed)?;
        let sealed = seed.seal_for_store(SeedSealing {
            root_key,
            account_id,
            _only_seed_wrap: (),
        })?;
        // The write check: the record opens, and the seed in it derives the
        // same account (`open` checks it).
        sealed
            .open(root_key, account_id.as_bytes())
            .map_err(|_| LocalProtectionError::Internal)?;
        Ok(sealed)
    }

    /// Opens the sealed seed with the root key just unlocked, for the profile
    /// bound to `account_id`: the 32 bytes of its stored account binding
    /// (`account.id.v1`, the public [`AccountId`] the profile was bound to).
    ///
    /// The order of the checks is fixed: the tag (under the AAD that names
    /// `account_id`), then the canonical form of the plaintext (exactly 64
    /// bytes of `[0-9a-z]`), then the account the seed derives.
    ///
    /// # Errors
    ///
    /// [`LocalProtectionError::WrongPasswordOrFactor`] when the tag does not
    /// verify (another profile's root key, an edited record, or another
    /// `account_id` than the one the seed was sealed for);
    /// [`LocalProtectionError::Malformed`] for a plaintext that is not a
    /// canonical seed or is the seed of another account than `account_id`. No
    /// error carries a seed byte.
    pub fn open(
        &self,
        root_key: &RootKey,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<Seed, LocalProtectionError> {
        let plaintext = self.decrypt(root_key, account_id)?;
        let seed =
            Seed::from_provisioning(&*plaintext).map_err(|_| LocalProtectionError::Malformed)?;
        if account_of(&seed)?.as_bytes() == account_id {
            Ok(seed)
        } else {
            Err(LocalProtectionError::Malformed)
        }
    }

    /// Decrypts the body into a wiped buffer and verifies the tag before the
    /// buffer is returned. On a bad tag the buffer is dropped, and so wiped,
    /// here.
    fn decrypt(
        &self,
        root_key: &RootKey,
        account_id: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<Zeroizing<[u8; SEED_LEN]>, LocalProtectionError> {
        let (header, rest) = self.0.split_at(HEADER_LEN);
        let (body, tag) = rest.split_at(SEED_LEN);
        let (version, nonce) = (header[0], &header[1..]);
        let mut plaintext = Zeroizing::new([0_u8; SEED_LEN]);
        plaintext.copy_from_slice(body);
        let mut decryption =
            Aes256GcmDecryption::new(root_key.expose(), nonce, &aad(version, account_id))
                .map_err(|_| LocalProtectionError::Internal)?;
        decryption.decrypt(&mut *plaintext);
        decryption
            .verify_tag(tag)
            .map_err(|_| LocalProtectionError::WrongPasswordOrFactor)?;
        Ok(plaintext)
    }
}

/// What the seed's block needs to seal itself: the root key and the account
/// id of the AAD. Only this module builds one (its last field is private), so
/// `Seed::seal_for_store` is reachable from [`SealedSeed::seal`] alone, like
/// the creation flow's `Token` (ADR 0001 section 2.5 [A27]).
pub(crate) struct SeedSealing<'a> {
    root_key: &'a RootKey,
    account_id: AccountId,
    _only_seed_wrap: (),
}

impl SeedSealing<'_> {
    /// Seals the 64 bytes of the seed's block. Called only by
    /// `SeedBlock::seal_for_store`, with the block's own bytes.
    ///
    /// The record is built in a wiped buffer: the bytes are copied in and
    /// encrypted in place, so a failure part-way leaves no plaintext behind.
    pub(crate) fn seal(
        self,
        seed_bytes: &[u8; SEED_LEN],
    ) -> Result<SealedSeed, LocalProtectionError> {
        seal_bytes(self.root_key, self.account_id.as_bytes(), seed_bytes)
    }
}

/// The record `version ‖ nonce ‖ ciphertext ‖ tag` of `seed_bytes` under
/// `root_key`, with `account_id` in the AAD. Takes the id as bytes so the
/// tests can seal under an id the bytes do not derive (the post-tag check).
fn seal_bytes(
    root_key: &RootKey,
    account_id: &[u8; ACCOUNT_ID_LEN],
    seed_bytes: &[u8; SEED_LEN],
) -> Result<SealedSeed, LocalProtectionError> {
    let associated_data = aad(FORMAT_VERSION, account_id);
    let nonce = hedged_nonce(root_key, seed_bytes, &associated_data)?;
    let mut record = Zeroizing::new([0_u8; SealedSeed::LEN]);
    record[0] = FORMAT_VERSION;
    record[1..HEADER_LEN].copy_from_slice(&nonce);
    let (_, rest) = record.split_at_mut(HEADER_LEN);
    let (body, tag) = rest.split_at_mut(SEED_LEN);
    body.copy_from_slice(seed_bytes);
    let mut encryption = Aes256GcmEncryption::new(root_key.expose(), &nonce, &associated_data)
        .map_err(|_| LocalProtectionError::Internal)?;
    encryption.encrypt(body);
    tag.copy_from_slice(&encryption.compute_tag());
    Ok(SealedSeed(*record))
}

/// The account id of `seed` (ADR 0001 section 2.9).
fn account_of(seed: &Seed) -> Result<AccountId, LocalProtectionError> {
    let identity = seed
        .identity()
        .and_then(|private| private.public_key())
        .map_err(|_| LocalProtectionError::Internal)?;
    Ok(AccountId::of(&identity))
}

/// The format version must lie in `[MIN_FORMAT_VERSION, FORMAT_VERSION]`
/// (ADR 0012 AG3 and AG4). Checked first, on the one cleartext byte.
const fn check_version(version: u8) -> Result<(), LocalProtectionError> {
    if version < MIN_FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionBelowFloor)
    } else if version > FORMAT_VERSION {
        Err(LocalProtectionError::FormatVersionUnknown)
    } else {
        Ok(())
    }
}

/// The AAD: purpose string, the format `version` of the record (read from the
/// record when opening, so a later v2 reader still opens a v1 record), then
/// the account id.
fn aad(version: u8, account_id: &[u8; ACCOUNT_ID_LEN]) -> [u8; AAD_LEN] {
    let mut aad = [0_u8; AAD_LEN];
    aad[..SEED_AAD.len()].copy_from_slice(SEED_AAD);
    aad[SEED_AAD.len()] = version;
    aad[SEED_AAD.len() + 1..].copy_from_slice(account_id);
    aad
}

/// The nonce of ADR 0013 row 29: `S = HK` of `root_key`, `X` = the 64 seed
/// bytes, context `u16 BE len(AAD) ‖ AAD`, from a fresh `R`.
fn hedged_nonce(
    root_key: &RootKey,
    seed_bytes: &[u8; SEED_LEN],
    associated_data: &[u8; AAD_LEN],
) -> Result<[u8; NONCE_LEN], LocalProtectionError> {
    let prefix =
        random::length_prefix(associated_data).map_err(|_| LocalProtectionError::Internal)?;
    let hedge_key = HedgeKey::derive(root_key)?;
    let mut nonce = [0_u8; NONCE_LEN];
    random::hedged(
        random::SEED_NONCE_DOMAIN,
        hedge_key.expose(),
        seed_bytes,
        &[&prefix, associated_data],
        &mut nonce,
    );
    Ok(nonce)
}

#[cfg(test)]
mod tests;
