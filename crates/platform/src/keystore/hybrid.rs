// SPDX-License-Identifier: AGPL-3.0-only
//! The parts of the port that only a hybrid kind uses (ADR 0008 section 2.7):
//! a kind whose key is two keys of one chip, a P-256 key and an ML-KEM-1024
//! key, so its factor needs both results.
//!
//! [`HybridLocator`] is the one encoding of its locator payload:
//! `ciphertext (1568) ‖ u16 BE length ‖ P-256 key file (1..=1024) ‖ u16 BE
//! length ‖ ML-KEM key file (1..=5120)`, with no byte after it. The file around
//! it (version and kind) is `pigeon-store`'s. A payload of any other shape is
//! refused here, before a chip is asked. Bytes only: nothing here derives.

#[cfg(test)]
mod tests;

use super::{FactorSourceError, KeyLocator, KeyLossReason, TemporaryReason};

/// Length of the ML-KEM-1024 ciphertext of the locator (FIPS 203 table 3).
pub const CIPHERTEXT_LEN: usize = 1568;
/// Length of the ML-KEM-1024 public key a chip returns (FIPS 203 table 3).
pub const KEM_PUBLIC_KEY_LEN: usize = 1568;
/// Length of the P-256 peer point: SEC1 uncompressed.
pub const PEER_POINT_LEN: usize = 65;
/// Length of each half of the raw output: the x-coordinate of the P-256
/// result, big-endian, and the ML-KEM-1024 shared secret.
pub const HALF_LEN: usize = 32;
/// The largest P-256 key file a locator holds.
pub const ECDH_KEY_FILE_MAX_LEN: usize = 1024;
/// The largest ML-KEM-1024 key file a locator holds.
pub const KEM_KEY_FILE_MAX_LEN: usize = 5120;

/// The two keys a chip just made: the state that finds each one again and the
/// ML-KEM public key to encapsulate to. No secret key byte in the clear.
pub struct HybridKey {
    /// The state that finds the P-256 key.
    pub ecdh_key_file: Vec<u8>,
    /// The state that finds the ML-KEM-1024 key.
    pub kem_key_file: Vec<u8>,
    /// The ML-KEM-1024 encapsulation key as FIPS 203 writes it.
    pub kem_public_key: Box<[u8; KEM_PUBLIC_KEY_LEN]>,
}

/// How many bytes an adapter wrote into each half of the raw output. Two
/// counts and no sum, so a short half cannot hide behind a long one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HalvesWritten {
    /// Bytes of the P-256 half, from offset 0.
    pub ecdh: usize,
    /// Bytes of the ML-KEM half, from offset [`HALF_LEN`].
    pub kem: usize,
}

/// A locator payload of a hybrid kind, read whole and in its one encoding.
#[derive(Clone, Copy)]
pub struct HybridLocator<'a> {
    ciphertext: &'a [u8; CIPHERTEXT_LEN],
    ecdh_key_file: &'a [u8],
    kem_key_file: &'a [u8],
}

impl<'a> HybridLocator<'a> {
    /// The payload of a new key.
    ///
    /// # Errors
    ///
    /// [`TemporaryReason::AdapterFault`] for a key file that is empty or above
    /// its limit: a chip that returned one made no key this program can use.
    pub fn encode(
        ciphertext: &[u8; CIPHERTEXT_LEN],
        ecdh_key_file: &[u8],
        kem_key_file: &[u8],
    ) -> Result<KeyLocator, FactorSourceError> {
        let mut payload = ciphertext.to_vec();
        for (key_file, max_len) in [
            (ecdh_key_file, ECDH_KEY_FILE_MAX_LEN),
            (kem_key_file, KEM_KEY_FILE_MAX_LEN),
        ] {
            let length = key_file_len(key_file, max_len).ok_or(FAULTY_KEY_FILE)?;
            payload.extend_from_slice(&length.to_be_bytes());
            payload.extend_from_slice(key_file);
        }
        Ok(KeyLocator::new(payload))
    }

    /// Reads the payload of `locator`.
    ///
    /// # Errors
    ///
    /// [`KeyLossReason::KeyRejected`] for every payload that
    /// [`Self::encode`] does not write.
    pub fn decode(locator: &'a KeyLocator) -> Result<Self, FactorSourceError> {
        Self::read(locator.bytes()).ok_or(UNUSABLE_LOCATOR)
    }

    /// The three parts of `payload`; `None` unless they are all of it.
    fn read(payload: &'a [u8]) -> Option<Self> {
        let (ciphertext, rest) = payload.split_first_chunk()?;
        let (ecdh_key_file, rest) = split_key_file(rest, ECDH_KEY_FILE_MAX_LEN)?;
        let (kem_key_file, rest) = split_key_file(rest, KEM_KEY_FILE_MAX_LEN)?;
        rest.is_empty().then_some(Self {
            ciphertext,
            ecdh_key_file,
            kem_key_file,
        })
    }

    /// The ML-KEM-1024 ciphertext the chip decapsulates.
    #[must_use]
    pub const fn ciphertext(&self) -> &'a [u8; CIPHERTEXT_LEN] {
        self.ciphertext
    }

    /// The state that finds the P-256 key.
    #[must_use]
    pub const fn ecdh_key_file(&self) -> &'a [u8] {
        self.ecdh_key_file
    }

    /// The state that finds the ML-KEM-1024 key.
    #[must_use]
    pub const fn kem_key_file(&self) -> &'a [u8] {
        self.kem_key_file
    }
}

/// A chip that returned a key file of another size made no key this program
/// can use.
const FAULTY_KEY_FILE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);
/// A payload outside the one encoding finds no key (ADR 0008 section 2.10).
const UNUSABLE_LOCATOR: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);

/// The length to write before `key_file`; `None` for an empty one or one above
/// `max_len`. The one size rule of the encoder and the decoder.
fn key_file_len(key_file: &[u8], max_len: usize) -> Option<u16> {
    let length = u16::try_from(key_file.len()).ok()?;
    (1..=max_len).contains(&key_file.len()).then_some(length)
}

/// The key file at the start of `bytes`, after its length, and what follows it.
fn split_key_file(bytes: &[u8], max_len: usize) -> Option<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk()?;
    let (key_file, rest) = rest.split_at_checked(u16::from_be_bytes(*length).into())?;
    key_file_len(key_file, max_len).map(|_| (key_file, rest))
}
