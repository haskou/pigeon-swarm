// SPDX-License-Identifier: AGPL-3.0-only
//! The header of an encrypted history object (ADR 0019 sections 2.5, 2.7 and 2.9).
//!
//! ```text
//! offset  length  field            values
//! 0       1       format_version   1 (0 reserved)
//! 1       1       cipher_id        1 = AES-256-GCM, 64 KiB STREAM chunks (0 reserved)
//! 2       1       key_version      1 = pigeon.history.v1 (0 reserved)
//! 3       32      object_id        any, fresh per encryption
//! ```
//!
//! [`HistoryHeader`] is the only way to hold these 35 bytes. It has private
//! fields and no `Default`, and its two constructors ([`HistoryHeader::parse`]
//! and [`HistoryHeader::from_parts`]) run the floor and the newest-value checks
//! of ADR 0019 section 2.9, so a value that exists has passed them. Whatever
//! derives a key from the header (the next card of the history format) must take
//! a `&HistoryHeader`, which makes it impossible to reach a key derivation with
//! an unparsed or refused header (ADR 0019 section 2.7 step 9, ADR 0012 AG3 and
//! AG4). This module itself derives nothing and names no hash, KDF or AEAD.
//!
//! The three version bytes are read here only to refuse what this build does not
//! accept; the security decision is the authentication of the same bytes in the
//! AAD and in the HKDF `info` (ADR 0019 section 2.5, ADR 0012 AG1).

mod chunks;
pub mod error;
pub(crate) mod keys;
mod object_id;
pub mod open;
pub mod padded;
pub mod seal;

use error::HistoryError;

/// Length of the header in bytes (ADR 0019 section 2.5).
pub const HEADER_LEN: usize = 35;
/// Length of the object id in bytes (ADR 0019 section 2.4).
pub const OBJECT_ID_LEN: usize = 32;
/// The newest format version: the one the writer writes and the highest the
/// reader accepts (ADR 0019 section 2.9, ADR 0012 AG4).
pub const FORMAT_VERSION: u8 = 1;
/// The newest cipher id (section 2.2 suite of ADR 0019): same role as [`FORMAT_VERSION`].
pub const CIPHER_ID: u8 = 1;
/// The newest key version (`pigeon.history.v1`): same role as [`FORMAT_VERSION`].
pub const KEY_VERSION: u8 = 1;

/// The floor of the reader for the format version. It only goes up, by a
/// decision-log row and a release note (ADR 0012 AG3, ADR 0019 section 2.9).
const MIN_FORMAT_VERSION: u8 = 1;
/// The floor of the reader for the cipher id; same rules as [`MIN_FORMAT_VERSION`].
const MIN_CIPHER_ID: u8 = 1;
/// The floor of the reader for the key version; same rules as [`MIN_FORMAT_VERSION`].
const MIN_KEY_VERSION: u8 = 1;

// `0` is reserved in every field and never valid (ADR 0019 section 2.5, ADR 0012
// AG2), and a floor above the newest value would refuse what the writer writes.
const _: () = assert!(1 <= MIN_FORMAT_VERSION && MIN_FORMAT_VERSION <= FORMAT_VERSION);
const _: () = assert!(1 <= MIN_CIPHER_ID && MIN_CIPHER_ID <= CIPHER_ID);
const _: () = assert!(1 <= MIN_KEY_VERSION && MIN_KEY_VERSION <= KEY_VERSION);
const _: () = assert!(HEADER_LEN == 3 + OBJECT_ID_LEN);

/// A history object header that passed the floors and the newest-value checks.
///
/// It holds no secret: the object id is public (ADR 0019 section 2.7 step 6
/// compares it as public bytes). It cannot be built by a struct literal or by
/// `Default`; use [`HistoryHeader::current`], [`HistoryHeader::from_parts`] or
/// [`HistoryHeader::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryHeader {
    format_version: u8,
    cipher_id: u8,
    key_version: u8,
    object_id: [u8; OBJECT_ID_LEN],
}

impl HistoryHeader {
    /// The header a writer writes: the newest value of every field and the
    /// given object id.
    #[must_use]
    pub const fn current(object_id: [u8; OBJECT_ID_LEN]) -> Self {
        Self {
            format_version: FORMAT_VERSION,
            cipher_id: CIPHER_ID,
            key_version: KEY_VERSION,
            object_id,
        }
    }

    /// Builds a header from explicit values, refusing what a reader would refuse.
    /// The checks run in the order of ADR 0019 section 2.7: format version,
    /// cipher id, key version.
    ///
    /// # Errors
    ///
    /// [`HistoryError::FormatVersionBelowFloor`], [`HistoryError::FormatVersionUnknown`],
    /// [`HistoryError::CipherBelowFloor`], [`HistoryError::CipherUnknown`],
    /// [`HistoryError::KeyVersionBelowFloor`] or [`HistoryError::KeyVersionUnknown`].
    pub fn from_parts(
        format_version: u8,
        cipher_id: u8,
        key_version: u8,
        object_id: [u8; OBJECT_ID_LEN],
    ) -> Result<Self, HistoryError> {
        check_format_version(format_version)?;
        check_cipher_id(cipher_id)?;
        check_key_version(key_version)?;
        Ok(Self {
            format_version,
            cipher_id,
            key_version,
            object_id,
        })
    }

    /// Reads the header at the start of a stored object, in the order of ADR 0019
    /// section 2.7 steps 1 to 5. Bytes after the first 35 (the chunks) are not
    /// looked at here.
    ///
    /// 1. an empty input is `Malformed`;
    /// 2. the format version, on the first byte alone and before the length, so an
    ///    object of another version gets the version error whatever its length;
    /// 3. fewer than 35 bytes is `Malformed`;
    /// 4. the cipher id;
    /// 5. the key version.
    ///
    /// # Errors
    ///
    /// [`HistoryError::Malformed`] for an empty or short input, otherwise the
    /// version, cipher or key-version error of [`HistoryHeader::from_parts`].
    pub fn parse(object: &[u8]) -> Result<Self, HistoryError> {
        let Some(&format_version) = object.first() else {
            return Err(HistoryError::Malformed);
        };
        check_format_version(format_version)?;
        let Some((header, _chunks)) = object.split_first_chunk::<HEADER_LEN>() else {
            return Err(HistoryError::Malformed);
        };
        let [_, cipher_id, key_version, object_id @ ..] = *header;
        Self::from_parts(format_version, cipher_id, key_version, object_id)
    }

    /// The 35 header bytes, as they are stored, authenticated and bound into the
    /// object key (ADR 0019 sections 2.3 and 2.5).
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut bytes = [0_u8; HEADER_LEN];
        bytes[0] = self.format_version;
        bytes[1] = self.cipher_id;
        bytes[2] = self.key_version;
        let mut index = 0;
        while index < OBJECT_ID_LEN {
            bytes[3 + index] = self.object_id[index];
            index += 1;
        }
        bytes
    }

    /// The format version, always inside the reader's window.
    #[must_use]
    pub const fn format_version(&self) -> u8 {
        self.format_version
    }

    /// The cipher id, always inside the reader's window.
    #[must_use]
    pub const fn cipher_id(&self) -> u8 {
        self.cipher_id
    }

    /// The key version, always inside the reader's window.
    #[must_use]
    pub const fn key_version(&self) -> u8 {
        self.key_version
    }

    /// The object id.
    #[must_use]
    pub const fn object_id(&self) -> &[u8; OBJECT_ID_LEN] {
        &self.object_id
    }
}

fn check_format_version(value: u8) -> Result<(), HistoryError> {
    if value < MIN_FORMAT_VERSION {
        Err(HistoryError::FormatVersionBelowFloor)
    } else if value > FORMAT_VERSION {
        Err(HistoryError::FormatVersionUnknown)
    } else {
        Ok(())
    }
}

fn check_cipher_id(value: u8) -> Result<(), HistoryError> {
    if value < MIN_CIPHER_ID {
        Err(HistoryError::CipherBelowFloor)
    } else if value > CIPHER_ID {
        Err(HistoryError::CipherUnknown)
    } else {
        Ok(())
    }
}

fn check_key_version(value: u8) -> Result<(), HistoryError> {
    if value < MIN_KEY_VERSION {
        Err(HistoryError::KeyVersionBelowFloor)
    } else if value > KEY_VERSION {
        Err(HistoryError::KeyVersionUnknown)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod pq6_tests;
#[cfg(test)]
mod seal_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vector_tests;
