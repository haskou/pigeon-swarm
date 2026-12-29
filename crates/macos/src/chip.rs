// SPDX-License-Identifier: AGPL-3.0-only
//! The two keys of the kind `macos-se-hybrid` in the security chip of a Mac, a P-256 key and an
//! ML-KEM-1024 key (ADR 0004 section 15, ADR 0008 section 2.7): what a call takes, what it
//! answers and why it failed.
//!
//! The calls are `probe`, `create` and `derive`, on macOS only. Each one waits for the chip with
//! no bound of its own. A key exists for a program only as its key file, which the chip encrypts;
//! no call deletes a key, because nothing but the key file is stored. The leaf decides nothing: a
//! failure is the step that failed, and the caller says what that means for the key.
//!
//! The calls go to the Swift part (`swift/chip.swift`), which exists for Apple silicon only. On
//! an Intel Mac every call answers [`ChipError::Absent`].

/// The longest P-256 key file `create` returns and `derive` takes.
pub const ECDH_KEY_FILE_MAX_LEN: usize = 1024;
/// The longest ML-KEM-1024 key file `create` returns and `derive` takes.
pub const KEM_KEY_FILE_MAX_LEN: usize = 5120;
/// The length of an ML-KEM-1024 public key (FIPS 203 table 3).
pub const KEM_PUBLIC_KEY_LEN: usize = 1568;
/// The length of an ML-KEM-1024 ciphertext (FIPS 203 table 3).
pub const CIPHERTEXT_LEN: usize = 1568;
/// The length of a P-256 point: SEC1 uncompressed.
pub const PEER_POINT_LEN: usize = 65;
/// The length of each result.
pub const HALF_LEN: usize = 32;

/// Two new keys of the chip. No secret in the clear.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeys {
    /// The key file of the P-256 key.
    pub ecdh_key_file: Vec<u8>,
    /// The key file of the ML-KEM-1024 key.
    pub kem_key_file: Vec<u8>,
    /// The ML-KEM-1024 public key as FIPS 203 writes it.
    pub kem_public_key: Box<[u8; KEM_PUBLIC_KEY_LEN]>,
}

/// What `derive` asks the chip with. No secret in the clear.
#[derive(Debug, Clone, Copy)]
pub struct Question<'a> {
    /// The key file of the P-256 key.
    pub ecdh_key_file: &'a [u8],
    /// The key file of the ML-KEM-1024 key.
    pub kem_key_file: &'a [u8],
    /// The point for the P-256 key.
    pub peer: &'a [u8; PEER_POINT_LEN],
    /// The ciphertext for the ML-KEM-1024 key.
    pub ciphertext: &'a [u8; CIPHERTEXT_LEN],
}

/// The memory of the caller for the two results, which are secrets: the Swift part writes there
/// and nowhere else. No `Debug`.
pub struct Halves<'a> {
    /// The x-coordinate of the P-256 result, big-endian.
    pub ecdh: &'a mut [u8; HALF_LEN],
    /// The ML-KEM-1024 shared secret.
    pub kem: &'a mut [u8; HALF_LEN],
}

/// The two counts of a call: the bytes of each result, or of each key file. The caller of `probe`
/// and `derive` compares each count with [`HALF_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Written {
    /// Bytes for the P-256 key.
    pub ecdh: usize,
    /// Bytes for the ML-KEM-1024 key.
    pub kem: usize,
}

/// The step at which a call failed. It carries no error text and no byte of a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipError {
    /// This Mac has no such chip, or its macOS is older than 26.
    Absent,
    /// An input has a length the call does not take.
    InputLength,
    /// The system made no access control value.
    AccessControl,
    /// The chip made no P-256 key.
    MakeEcdhKey,
    /// The chip made no ML-KEM-1024 key.
    MakeKemKey,
    /// The P-256 key file of a new key has this length: empty or too long.
    EcdhKeyFileSize(usize),
    /// The ML-KEM-1024 key file of a new key has this length: empty or too long.
    KemKeyFileSize(usize),
    /// The ML-KEM-1024 public key of a new key has another length.
    PublicKeySize,
    /// The P-256 key file was refused.
    LoadEcdhKey,
    /// The ML-KEM-1024 key file was refused.
    LoadKemKey,
    /// The peer point was refused.
    PeerPoint,
    /// The P-256 key was loaded and refused its use.
    KeyAgreement,
    /// The ML-KEM-1024 key was loaded and refused its use.
    Decapsulation,
    /// The P-256 result has this length, not 32.
    EcdhHalfLength(usize),
    /// The ML-KEM-1024 result has this length, not 32.
    KemHalfLength(usize),
    /// The Swift part answered with a number that no step has.
    Unknown(i32),
}

/// Reads the answer number of the Swift part (`Answer` of `swift/chip.swift`) with the two counts
/// that came beside it.
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) const fn read_answer(number: i32, written: Written) -> Result<Written, ChipError> {
    Err(match number {
        0 => return Ok(written),
        1 => ChipError::Absent,
        2 => ChipError::InputLength,
        3 => ChipError::AccessControl,
        4 => ChipError::MakeEcdhKey,
        5 => ChipError::MakeKemKey,
        6 => ChipError::EcdhKeyFileSize(written.ecdh),
        7 => ChipError::KemKeyFileSize(written.kem),
        8 => ChipError::PublicKeySize,
        9 => ChipError::LoadEcdhKey,
        10 => ChipError::LoadKemKey,
        11 => ChipError::PeerPoint,
        12 => ChipError::KeyAgreement,
        13 => ChipError::Decapsulation,
        14 => ChipError::EcdhHalfLength(written.ecdh),
        15 => ChipError::KemHalfLength(written.kem),
        other => ChipError::Unknown(other),
    })
}

/// The first `written` bytes of a key file buffer; `None` for zero and for more than it holds.
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn key_file(buffer: &[u8], written: usize) -> Option<Vec<u8>> {
    (written > 0)
        .then(|| buffer.get(..written))
        .flatten()
        .map(<[u8]>::to_vec)
}

/// Whether the Swift part takes the lengths of the two key files of `question`.
#[cfg(any(test, all(target_os = "macos", target_arch = "aarch64")))]
pub(crate) fn has_valid_lengths(question: &Question<'_>) -> bool {
    (1..=ECDH_KEY_FILE_MAX_LEN).contains(&question.ecdh_key_file.len())
        && (1..=KEM_KEY_FILE_MAX_LEN).contains(&question.kem_key_file.len())
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub use crate::sys::chip::{create, derive, probe};

#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
pub use without_chip::{create, derive, probe};

/// The three calls on an Intel Mac, which has no Swift part.
#[cfg(any(test, all(target_os = "macos", not(target_arch = "aarch64"))))]
mod without_chip {
    use super::{ChipError, Halves, NewKeys, Question, Written};

    /// Answers that there is no chip.
    ///
    /// # Errors
    ///
    /// [`ChipError::Absent`], always.
    pub const fn probe(_out: &mut Halves<'_>) -> Result<Written, ChipError> {
        Err(ChipError::Absent)
    }

    /// Answers that there is no chip.
    ///
    /// # Errors
    ///
    /// [`ChipError::Absent`], always.
    pub const fn create() -> Result<NewKeys, ChipError> {
        Err(ChipError::Absent)
    }

    /// Answers that there is no chip.
    ///
    /// # Errors
    ///
    /// [`ChipError::Absent`], always.
    pub const fn derive(
        _question: &Question<'_>,
        _out: &mut Halves<'_>,
    ) -> Result<Written, ChipError> {
        Err(ChipError::Absent)
    }
}

#[cfg(test)]
mod tests;
