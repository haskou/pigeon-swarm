// SPDX-License-Identifier: AGPL-3.0-only
//! The answers of the key-file open, its facts and the lock sidecar of the data
//! directory on every target that is not Linux: [`io::ErrorKind::Unsupported`]
//! with no file-system call, never success (fail closed). The node runs on
//! Linux only (spec section 4.1), and the descriptor calls of these functions
//! are Linux calls. The module is also compiled natively under `cfg(test)`.

use std::fs::File;
use std::io;
use std::path::Path;

use crate::key_file::KeyFileFacts;

/// The refusal every item answers.
fn unsupported() -> io::Error {
    io::ErrorKind::Unsupported.into()
}

/// The open of a key file: nothing is opened.
pub(crate) fn open_key_file(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

/// The facts of an open key file: none are read.
pub(crate) fn key_file_facts(_file: &File) -> io::Result<KeyFileFacts> {
    Err(unsupported())
}

/// The open of the lock sidecar of a data directory: nothing is created.
pub(crate) fn open_data_dir_sidecar(_path: &Path) -> io::Result<File> {
    Err(unsupported())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_unsupported<T>(result: &io::Result<T>) -> bool {
        matches!(result, Err(error) if error.kind() == io::ErrorKind::Unsupported)
    }

    #[test]
    fn off_linux_a_key_file_is_not_opened() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("operator.key");
        pigeon_test_support::files::write(&path, b"key").expect("plant");

        assert!(is_unsupported(&open_key_file(&path)));
    }

    #[test]
    fn off_linux_no_facts_are_read() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("operator.key");
        pigeon_test_support::files::write(&path, b"key").expect("plant");
        let file = File::open(&path).expect("open");

        assert!(is_unsupported(&key_file_facts(&file)));
    }

    #[test]
    fn off_linux_the_data_directory_sidecar_is_not_created() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("node.lock");

        assert!(is_unsupported(&open_data_dir_sidecar(&path)));
        assert!(!path.exists(), "nothing is created");
    }
}
