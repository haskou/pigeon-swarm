// SPDX-License-Identifier: AGPL-3.0-only
//! The off-unix answer of the owner-only check: `io::ErrorKind::Unsupported`,
//! never `true`, and no file-system call.
//!
//! The module is compiled under `cfg(any(test, not(unix)))`, so this body runs
//! natively on Linux.

use std::io;

use super::metadata_is_owner_only;

/// The answer for a file that really is owner-only is still `Unsupported`:
/// off unix nothing proves it, so no file is reported owner-only.
#[test]
fn off_unix_no_file_is_reported_owner_only() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db.rootkey");
    let mut file = crate::key_files::create_new_private(&path)
        .expect("a real key file")
        .into_file();
    io::Write::write_all(&mut file, b"wrapped root key").expect("bytes");
    let metadata = std::fs::metadata(&path).expect("metadata");

    let answer = metadata_is_owner_only(&metadata);

    assert!(matches!(answer, Err(error) if error.kind() == io::ErrorKind::Unsupported));
}
