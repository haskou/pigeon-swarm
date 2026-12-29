// SPDX-License-Identifier: AGPL-3.0-only
//! The calls to the Swift part `swift/chip.swift`, which `build.rs` compiles and links (ADR 0004
//! section 15). Every buffer is Rust memory of a fixed size that starts zeroed and lives until the
//! call returns; the Swift part keeps no pointer to it.

use crate::chip::{
    CIPHERTEXT_LEN, ChipError, ECDH_KEY_FILE_MAX_LEN, HALF_LEN, Halves, KEM_KEY_FILE_MAX_LEN,
    KEM_PUBLIC_KEY_LEN, NewKeys, PEER_POINT_LEN, Question, Written, has_valid_lengths, key_file,
    read_answer,
};

// `UInt` of Swift is `usize` and `Int32` is `i32`. The arrays are the lengths that the Swift part
// reads or writes without being told.
unsafe extern "C" {
    fn pigeon_chip_probe(
        ecdh: *mut [u8; HALF_LEN],
        ecdh_written: *mut usize,
        kem: *mut [u8; HALF_LEN],
        kem_written: *mut usize,
    ) -> i32;

    fn pigeon_chip_create(
        ecdh_key_file: *mut u8,
        ecdh_capacity: usize,
        ecdh_written: *mut usize,
        kem_key_file: *mut u8,
        kem_capacity: usize,
        kem_written: *mut usize,
        kem_public_key: *mut [u8; KEM_PUBLIC_KEY_LEN],
    ) -> i32;

    fn pigeon_chip_derive(
        ecdh_key_file: *const u8,
        ecdh_key_file_length: usize,
        kem_key_file: *const u8,
        kem_key_file_length: usize,
        peer: *const [u8; PEER_POINT_LEN],
        ciphertext: *const [u8; CIPHERTEXT_LEN],
        ecdh: *mut [u8; HALF_LEN],
        ecdh_written: *mut usize,
        kem: *mut [u8; HALF_LEN],
        kem_written: *mut usize,
    ) -> i32;
}

/// Asks the chip to make two throwaway keys, to load them from their key files and to use both.
/// Nothing is stored. The results are secrets of no worth, written to `out` like any other.
///
/// # Errors
///
/// [`ChipError::Absent`] for a Mac without the chip or with an older macOS, else the step that
/// failed.
pub fn probe(out: &mut Halves<'_>) -> Result<Written, ChipError> {
    let mut written = Written::default();
    // SAFETY: the four pointers are live, writable and of the types the Swift function writes,
    // and no two of them overlap: each comes from its own unique borrow.
    let answer = unsafe {
        pigeon_chip_probe(
            &raw mut *out.ecdh,
            &raw mut written.ecdh,
            &raw mut *out.kem,
            &raw mut written.kem,
        )
    };
    read_answer(answer, written)
}

/// Makes a new P-256 key and a new ML-KEM-1024 key in the chip. Nothing is stored: a caller that
/// drops the key files has lost the keys.
///
/// # Errors
///
/// [`ChipError::Absent`] for a Mac without the chip or with an older macOS, else the step that
/// failed.
pub fn create() -> Result<NewKeys, ChipError> {
    let mut ecdh = vec![0; ECDH_KEY_FILE_MAX_LEN];
    let mut kem = vec![0; KEM_KEY_FILE_MAX_LEN];
    let mut written = Written::default();
    let mut kem_public_key = Box::new([0; KEM_PUBLIC_KEY_LEN]);
    // SAFETY: every pointer is live and writable, each buffer has the capacity given beside it
    // (the public key: the 1568 bytes the Swift function writes), and no two of them overlap.
    let answer = unsafe {
        pigeon_chip_create(
            ecdh.as_mut_ptr(),
            ecdh.len(),
            &raw mut written.ecdh,
            kem.as_mut_ptr(),
            kem.len(),
            &raw mut written.kem,
            &raw mut *kem_public_key,
        )
    };
    let written = read_answer(answer, written)?;
    Ok(NewKeys {
        ecdh_key_file: key_file(&ecdh, written.ecdh)
            .ok_or(ChipError::EcdhKeyFileSize(written.ecdh))?,
        kem_key_file: key_file(&kem, written.kem).ok_or(ChipError::KemKeyFileSize(written.kem))?,
        kem_public_key,
    })
}

/// Asks the chip for both results of `question` and has them written to `out`. After an error
/// `out` may hold one of them.
///
/// # Errors
///
/// [`ChipError::InputLength`] for a key file outside its limits (the chip is not asked), else the
/// step that failed.
pub fn derive(question: &Question<'_>, out: &mut Halves<'_>) -> Result<Written, ChipError> {
    if !has_valid_lengths(question) {
        return Err(ChipError::InputLength);
    }
    let mut written = Written::default();
    // SAFETY: the inputs are live for the call, each key file with its length beside it and the
    // two arrays with the length the Swift function reads; the outputs are live, writable, of the
    // types it writes, and come from unique borrows, so nothing overlaps them.
    let answer = unsafe {
        pigeon_chip_derive(
            question.ecdh_key_file.as_ptr(),
            question.ecdh_key_file.len(),
            question.kem_key_file.as_ptr(),
            question.kem_key_file.len(),
            &raw const *question.peer,
            &raw const *question.ciphertext,
            &raw mut *out.ecdh,
            &raw mut written.ecdh,
            &raw mut *out.kem,
            &raw mut written.kem,
        )
    };
    read_answer(answer, written)
}

#[cfg(test)]
mod tests;
