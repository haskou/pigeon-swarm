// SPDX-License-Identifier: AGPL-3.0-only
//! The answer of the owner-only check of a file on every target that is not
//! unix.
//!
//! Off unix nothing in this crate can prove a file owner-only yet, so the check
//! answers [`io::ErrorKind::Unsupported`] with no file-system call: never
//! `true` (fail closed). A target's own implementation replaces it. The module
//! is also compiled natively under `cfg(test)`. The `test-support` helper
//! `permission_bits_of` answers fail-open for the mode tests of other crates,
//! and no product decision reads it. The file calls themselves (create,
//! restrict, the barrier, the lock sidecar) answer in `pigeon_fsio`. Their
//! gates: ADR 0008 section 2.10.2, `key_files/off_unix.rs`.

use std::fs::Metadata;
use std::io;

/// The text of every refusal here: no path, no secret.
const UNSUPPORTED: &str = "owner-only files are not supported on this platform yet";

/// Whether the file of `metadata` is owner-only: no answer, never `true`.
pub(super) fn metadata_is_owner_only(_metadata: &Metadata) -> io::Result<bool> {
    Err(io::Error::new(io::ErrorKind::Unsupported, UNSUPPORTED))
}

/// Test support only: the mode every key file has on unix, so a mode test reads
/// one answer on every platform. Fail-open on purpose; no product code reads it.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn permission_bits_of(_metadata: &Metadata) -> u32 {
    /// The mode of every key file (ADR 0008 sections 2.1 and 2.10).
    const OWNER_ONLY_MODE: u32 = 0o600;
    OWNER_ONLY_MODE
}

#[cfg(test)]
mod tests;

/// The fail-open answer of the test-support helper, pinned so a change is
/// seen: no product code reads it.
#[cfg(test)]
mod test_support_answers {
    use super::permission_bits_of;

    #[test]
    fn the_reported_mode_is_the_owner_only_mode() {
        let directory = tempfile::tempdir().expect("tempdir");
        let metadata = std::fs::metadata(directory.path()).expect("metadata");

        assert_eq!(permission_bits_of(&metadata), 0o600);
    }
}
