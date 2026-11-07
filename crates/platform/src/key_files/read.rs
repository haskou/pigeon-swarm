// SPDX-License-Identifier: AGPL-3.0-only
//! The bounded read of a key file, a locator or the attempt list (ADR 0008
//! section 2.10): the whole file, refused before any byte past the caller's
//! cap is read. Moved out of `key_files` unchanged (card PS-976, file-size
//! limit); the parent re-exports both items.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::Path;

/// Why a key file could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// The file does not exist.
    NotFound,
    /// The file is larger than the caller's cap; nothing past the cap was read.
    TooLarge,
    /// Any other I/O failure (permission, device).
    Io(io::Error),
}

/// Reads `path` whole, refusing a file larger than `max_len` bytes before
/// reading past the cap (ADR 0008 section 2.10: 4096 for locators).
///
/// # Errors
///
/// [`ReadError::NotFound`], [`ReadError::TooLarge`] or [`ReadError::Io`].
pub fn read_bounded(path: &Path, max_len: usize) -> Result<Vec<u8>, ReadError> {
    let file = File::open(path).map_err(|error| match error.kind() {
        io::ErrorKind::NotFound => ReadError::NotFound,
        _ => ReadError::Io(error),
    })?;
    let cap = u64::try_from(max_len).unwrap_or(u64::MAX).saturating_add(1);
    let mut bytes = Vec::new();
    file.take(cap)
        .read_to_end(&mut bytes)
        .map_err(ReadError::Io)?;
    if bytes.len() > max_len {
        return Err(ReadError::TooLarge);
    }
    Ok(bytes)
}
