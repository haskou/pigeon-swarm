// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded read of the file that `network-member add` takes. Its layout is
//! [`pigeon_proto::member_file`].

use std::{
    fs::File,
    io::{self, Read as _},
    path::Path,
};

use pigeon_proto::member_file::{self, MAX_MEMBER_FILE_BYTES};

/// Why the file is refused.
#[derive(Debug, thiserror::Error)]
pub enum MemberFileError {
    /// The file could not be read.
    #[error("the file cannot be read")]
    Read(#[from] io::Error),
    /// The content is not the two records of an account.
    #[error(transparent)]
    Layout(#[from] member_file::MemberFileError),
}

/// The content of the file at `path`. At most one byte over the largest file is read, so a
/// longer one is refused by its layout.
pub(super) fn read(path: &Path) -> Result<Vec<u8>, MemberFileError> {
    let most = u64::try_from(MAX_MEMBER_FILE_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    File::open(path)?
        .take(most.saturating_add(1))
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
