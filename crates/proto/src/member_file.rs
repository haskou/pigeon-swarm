// SPDX-License-Identifier: AGPL-3.0-only
//! The file that brings an account into a private network: the signed `IdentityDoc` and
//! `DeviceList` of the account, both public.
//!
//! Layout (ADR 0038 section 2.2): the length of the `IdentityDoc` in 4 bytes, big-endian,
//! its wire bytes, then the `DeviceList` in the same form, and nothing after it. The client
//! that joins makes the bytes and the node of the owner reads them, so both use this module.
//! It moves bytes only: whoever reads the records checks their signatures.

use thiserror::Error;

use crate::identity_records::MAX_RECORD_BYTES;

/// The bytes of the length before a record.
const LENGTH_BYTES: usize = 4;

/// The largest file: two records of the largest size.
pub const MAX_MEMBER_FILE_BYTES: usize = 2 * (LENGTH_BYTES + MAX_RECORD_BYTES);

/// Why the bytes are not a member file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MemberFileError {
    /// A record is empty or longer than a record may be.
    #[error("a record in the file is not 1 to {MAX_RECORD_BYTES} bytes long")]
    RecordSize,
    /// The file ends inside a record.
    #[error("the file ends inside a record")]
    Truncated,
    /// Something follows the two records.
    #[error("the file has more than the two records of an account")]
    TrailingBytes,
}

/// The two records of one account, as they are in the file; nothing about them is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberRecords<'a> {
    /// The wire bytes of the signed `IdentityDoc`.
    pub identity_doc: &'a [u8],
    /// The wire bytes of the signed `DeviceList`.
    pub device_list: &'a [u8],
}

impl<'a> MemberRecords<'a> {
    /// The bytes of the file with these two records.
    ///
    /// # Errors
    /// [`MemberFileError::RecordSize`]: a record is empty or too long.
    pub fn to_file(&self) -> Result<Vec<u8>, MemberFileError> {
        let mut file = Vec::new();
        for record in [self.identity_doc, self.device_list] {
            let length = u32::try_from(record.len())
                .ok()
                .filter(|_| is_record_size(record.len()))
                .ok_or(MemberFileError::RecordSize)?;
            file.extend(length.to_be_bytes());
            file.extend(record);
        }
        Ok(file)
    }

    /// The records in `file`, the whole content of a file.
    ///
    /// # Errors
    /// [`MemberFileError`]: the bytes do not have the layout.
    pub fn from_file(file: &'a [u8]) -> Result<Self, MemberFileError> {
        let (identity_doc, rest) = record(file)?;
        let (device_list, rest) = record(rest)?;
        if !rest.is_empty() {
            return Err(MemberFileError::TrailingBytes);
        }
        Ok(Self {
            identity_doc,
            device_list,
        })
    }
}

fn is_record_size(length: usize) -> bool {
    (1..=MAX_RECORD_BYTES).contains(&length)
}

/// The record at the start of `bytes`, and what follows it. The length is checked before
/// it is used.
fn record(bytes: &[u8]) -> Result<(&[u8], &[u8]), MemberFileError> {
    let (length, rest) = bytes
        .split_first_chunk::<LENGTH_BYTES>()
        .ok_or(MemberFileError::Truncated)?;
    let length = usize::try_from(u32::from_be_bytes(*length))
        .ok()
        .filter(|length| is_record_size(*length))
        .ok_or(MemberFileError::RecordSize)?;
    rest.split_at_checked(length)
        .ok_or(MemberFileError::Truncated)
}

#[cfg(test)]
mod tests;
