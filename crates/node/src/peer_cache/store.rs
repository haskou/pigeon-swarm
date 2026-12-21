// SPDX-License-Identifier: AGPL-3.0-only
//! The file adapter of the peer cache: the one place that reads and writes it.
//!
//! The read is bounded by the size cap before a byte is decoded. A file that is
//! too large, unreadable or not canonical is not loaded: the node starts with
//! an empty cache and one log line that names the reason and holds no byte of
//! the file. The write replaces the file atomically (a temporary file, then a
//! rename, then a sync of the directory), so a stop in the middle leaves the
//! old file.

use std::{io, path::Path};

use pigeon_net::dial_filter::DialPolicy;
use pigeon_platform::key_files::{ReadError, read_bounded, write_user_file};

use super::{PeerCache, PeerCacheCap, PeerCacheFileError, max_file_bytes};

/// The name of the cache file in the data directory.
pub const FILE_NAME: &str = "peer-cache.bin";

impl PeerCache {
    /// The cache in the file at `path`, or an empty cache when there is no
    /// file, or when it is refused (logged once, without its content).
    #[must_use]
    pub fn load(path: &Path, cap: PeerCacheCap, policy: DialPolicy) -> Self {
        let limit = usize::try_from(max_file_bytes(cap)).unwrap_or(usize::MAX);
        let refused = match read_bounded(path, limit) {
            Err(ReadError::NotFound) => return Self::empty(cap, policy),
            Err(ReadError::TooLarge) => PeerCacheFileError::TooLarge.to_string(),
            Err(ReadError::Io(error)) => format!("the file cannot be read ({:?})", error.kind()),
            Ok(bytes) => match Self::decode(&bytes, cap, policy) {
                Ok(cache) => return cache,
                Err(error) => error.to_string(),
            },
        };
        tracing::warn!(reason = %refused, "the peer cache file is not loaded; starting with an empty cache");
        Self::empty(cap, policy)
    }

    /// Replaces the file at `path` with this cache: an owner-only temporary
    /// file, synced, renamed over the file, and the directory synced, so a stop
    /// in the middle leaves the old file.
    ///
    /// # Errors
    /// The I/O error when the directory is not writable.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        write_user_file(path, &self.encode())
    }
}

#[cfg(test)]
mod tests;
