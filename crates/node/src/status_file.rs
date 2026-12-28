// SPDX-License-Identifier: AGPL-3.0-only
//! The status file on disk: the only I/O of the health mechanism.
//!
//! The node replaces the file atomically (write a temporary file, then
//! rename), so `health` never reads a half-written status. Reads are bounded
//! by [`MAX_STATUS_BYTES`].

use std::{
    fs::{self, File},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};

use crate::status::{MAX_STATUS_BYTES, NodeStatus, STATUS_FILE};

/// Result of reading the status file.
#[derive(Debug, PartialEq, Eq)]
pub enum StatusRead {
    /// The file content, at most [`MAX_STATUS_BYTES`] bytes.
    Text(String),
    /// The file is larger than [`MAX_STATUS_BYTES`] or is not UTF-8.
    Invalid,
}

fn status_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATUS_FILE)
}

/// The file [`write_status`] writes before renaming it over the status file
/// (`node-status.txt.tmp`).
fn temporary_path(data_dir: &Path) -> PathBuf {
    status_path(data_dir).with_extension("txt.tmp")
}

/// Replaces the status file in `data_dir` with `status`.
///
/// # Errors
/// The I/O error when the directory is not writable (read-only filesystem,
/// disk full, ...).
pub fn write_status(data_dir: &Path, status: &NodeStatus) -> io::Result<()> {
    let target = status_path(data_dir);
    let temporary = temporary_path(data_dir);
    let mut file = File::create(&temporary)?;
    file.write_all(status.render().as_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, &target)
}

/// Reads the status file of `data_dir`, never more than [`MAX_STATUS_BYTES`].
///
/// # Errors
/// The I/O error, including `NotFound` when no node published a status.
pub fn read_status(data_dir: &Path) -> io::Result<StatusRead> {
    let mut bytes = Vec::new();
    File::open(status_path(data_dir))?
        .take(MAX_STATUS_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATUS_BYTES {
        return Ok(StatusRead::Invalid);
    }
    Ok(String::from_utf8(bytes).map_or(StatusRead::Invalid, StatusRead::Text))
}

/// Deletes the status file and the temporary file of an interrupted write;
/// absent is fine. A node does this at start (a file left by a crashed
/// predecessor must not vouch for the new process) and at a clean stop.
///
/// # Errors
/// The I/O error, except `NotFound`.
pub fn remove_status(data_dir: &Path) -> io::Result<()> {
    remove_if_present(&status_path(data_dir))?;
    remove_if_present(&temporary_path(data_dir))
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MailboxAdmissionMode;

    const STATUS: NodeStatus = NodeStatus {
        updated_unix_secs: 7,
        listen_addresses: 1,
        store_writable: true,
        admission: MailboxAdmissionMode::Closed,
        registered_mailboxes: 0,
        max_mailboxes: 0,
        authenticated_peers: 0,
        relay_bytes: 0,
        forwarded_bytes: 0,
        forwarding_refused: 0,
    };

    #[test]
    fn a_written_status_is_read_back() {
        let dir = tempfile::tempdir().unwrap();
        write_status(dir.path(), &STATUS).unwrap();
        assert_eq!(
            read_status(dir.path()).unwrap(),
            StatusRead::Text(STATUS.render())
        );
    }

    #[test]
    fn writing_replaces_the_file_and_leaves_no_temporary() {
        let dir = tempfile::tempdir().unwrap();
        write_status(dir.path(), &STATUS).unwrap();
        let newer = NodeStatus {
            updated_unix_secs: 8,
            ..STATUS
        };
        write_status(dir.path(), &newer).unwrap();
        assert_eq!(
            read_status(dir.path()).unwrap(),
            StatusRead::Text(newer.render())
        );
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [STATUS_FILE]);
    }

    #[test]
    fn a_missing_file_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_status(dir.path()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_oversized_file_is_invalid_without_being_read_whole() {
        let dir = tempfile::tempdir().unwrap();
        let big = vec![b'a'; usize::try_from(MAX_STATUS_BYTES).unwrap() + 1];
        fs::write(dir.path().join(STATUS_FILE), big).unwrap();
        assert_eq!(read_status(dir.path()).unwrap(), StatusRead::Invalid);
        let exact = vec![b'a'; usize::try_from(MAX_STATUS_BYTES).unwrap()];
        fs::write(dir.path().join(STATUS_FILE), exact).unwrap();
        assert!(matches!(
            read_status(dir.path()).unwrap(),
            StatusRead::Text(_)
        ));
    }

    #[test]
    fn a_file_that_is_not_utf8_is_invalid() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(STATUS_FILE), [0xff, 0xfe]).unwrap();
        assert_eq!(read_status(dir.path()).unwrap(), StatusRead::Invalid);
    }

    #[test]
    fn removing_deletes_the_file_and_tolerates_its_absence() {
        let dir = tempfile::tempdir().unwrap();
        remove_status(dir.path()).unwrap();
        write_status(dir.path(), &STATUS).unwrap();
        remove_status(dir.path()).unwrap();
        assert_eq!(
            read_status(dir.path()).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn removing_also_deletes_the_temporary_file_of_an_interrupted_write() {
        let dir = tempfile::tempdir().unwrap();
        write_status(dir.path(), &STATUS).unwrap();
        let temporary = dir.path().join("node-status.txt.tmp");
        fs::write(&temporary, "half-written").unwrap();
        remove_status(dir.path()).unwrap();
        assert!(!temporary.exists(), "the temporary file is gone");
        assert!(!dir.path().join(STATUS_FILE).exists());
    }

    #[test]
    fn removing_deletes_a_lone_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        let temporary = dir.path().join("node-status.txt.tmp");
        fs::write(&temporary, "half-written").unwrap();
        remove_status(dir.path()).unwrap();
        assert!(!temporary.exists());
    }

    #[test]
    fn removing_reports_an_error_other_than_absence() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file should be: `remove_file` fails, and not
        // with `NotFound`.
        fs::create_dir(dir.path().join(STATUS_FILE)).unwrap();
        assert!(remove_status(dir.path()).is_err());
    }

    #[test]
    fn writing_into_a_missing_directory_fails() {
        let dir = tempfile::tempdir().unwrap();
        assert!(write_status(&dir.path().join("absent"), &STATUS).is_err());
    }
}
