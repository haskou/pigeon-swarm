// SPDX-License-Identifier: AGPL-3.0-only
//! The file that `network-member add` takes: the signed `IdentityDoc` and `DeviceList` of
//! one account, both public.
//!
//! Layout (ADR 0038 section 2.2): the length of the `IdentityDoc` in 4 bytes, big-endian,
//! its wire bytes, then the `DeviceList` in the same form, and nothing after it.

use std::{
    fs::File,
    io::{self, Read as _},
    path::Path,
};

use pigeon_proto::identity_records::MAX_RECORD_BYTES;

/// The bytes of the length before a record.
const LENGTH_BYTES: usize = 4;

/// The largest file: two records of the largest size.
pub const MAX_MEMBER_FILE_BYTES: usize = 2 * (LENGTH_BYTES + MAX_RECORD_BYTES);

/// Why the file is refused.
#[derive(Debug, thiserror::Error)]
pub enum MemberFileError {
    /// The file could not be read.
    #[error("the file cannot be read")]
    Read(#[from] io::Error),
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

/// The two records of one account, as they were in the file; nothing about them is
/// checked yet.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct MemberRecords {
    pub(super) identity_doc: Vec<u8>,
    pub(super) device_list: Vec<u8>,
}

/// The records in the file at `path`. At most one byte over the largest file is read.
pub(super) fn read(path: &Path) -> Result<MemberRecords, MemberFileError> {
    let most = u64::try_from(MAX_MEMBER_FILE_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    File::open(path)?
        .take(most.saturating_add(1))
        .read_to_end(&mut bytes)?;
    parse(&bytes)
}

fn parse(bytes: &[u8]) -> Result<MemberRecords, MemberFileError> {
    let (identity_doc, rest) = record(bytes)?;
    let (device_list, rest) = record(rest)?;
    if !rest.is_empty() {
        return Err(MemberFileError::TrailingBytes);
    }
    Ok(MemberRecords {
        identity_doc: identity_doc.to_vec(),
        device_list: device_list.to_vec(),
    })
}

/// The record at the start of `bytes`, and what follows it. The length is checked before
/// it is used.
fn record(bytes: &[u8]) -> Result<(&[u8], &[u8]), MemberFileError> {
    let (length, rest) = bytes
        .split_first_chunk::<LENGTH_BYTES>()
        .ok_or(MemberFileError::Truncated)?;
    let length = usize::try_from(u32::from_be_bytes(*length))
        .ok()
        .filter(|length| (1..=MAX_RECORD_BYTES).contains(length))
        .ok_or(MemberFileError::RecordSize)?;
    rest.split_at_checked(length)
        .ok_or(MemberFileError::Truncated)
}

#[cfg(test)]
mod tests;
