// SPDX-License-Identifier: AGPL-3.0-only
//! `durable_rename` on Windows: a flush of the source file, `MoveFileExW` with write-through,
//! then a flush of the moved file. What the flags are and why is in [`crate::rename`].

use std::fs::OpenOptions;
use std::io;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

use super::wide::path_to_wide;
use crate::rename::{DestinationPolicy, move_file_flags};

/// Moves the file `from` to `to` on the same volume and returns only after the move itself
/// and the content of the moved file are on the disk, in the three steps of the power-loss
/// rule: `FlushFileBuffers` on `from` (so the new name never points at unflushed data),
/// `MoveFileExW` with write-through, then `FlushFileBuffers` on `to`. `from` must be a file
/// the caller can open for writing; a directory is refused.
///
/// With [`DestinationPolicy::CreateOnly`] an existing destination fails the call with
/// `io::ErrorKind::AlreadyExists` and leaves both files as they were, so of several
/// concurrent callers with one destination exactly one succeeds.
///
/// A move across volumes fails (the flag set never allows the copy-and-delete fallback).
///
/// # Errors
/// Any error of opening or flushing `from` (nothing has moved then), any error of
/// `MoveFileExW`, as the `io::Error` the standard library builds from the system code, and
/// any error of opening or flushing the destination afterwards. An error from the last
/// flush means the destination already holds the new name but that its durability is not
/// proven: the caller treats it as a failed barrier and reports no success.
pub fn durable_rename(from: &Path, to: &Path, policy: DestinationPolicy) -> io::Result<()> {
    let from_wide = path_to_wide(from)?;
    let to_wide = path_to_wide(to)?;
    let flags = move_file_flags(policy);
    flush_file(from)?;
    // SAFETY: both pointers come from NUL-terminated `Vec<u16>` values that are alive and
    // not moved until the call returns; `MoveFileExW` only reads them.
    let moved = unsafe { MoveFileExW(from_wide.as_ptr(), to_wide.as_ptr(), flags) };
    if moved == 0 {
        return Err(io::Error::last_os_error());
    }
    flush_file(to)
}

/// `FlushFileBuffers` on the file at `path`, which needs write access; opening for writing
/// neither creates nor truncates it.
fn flush_file(path: &Path) -> io::Result<()> {
    OpenOptions::new().write(true).open(path)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::durable_rename;
    use crate::rename::DestinationPolicy;
    use std::fs;
    use std::io::ErrorKind;

    fn write(path: &std::path::Path, text: &str) {
        fs::write(path, text).unwrap();
    }

    #[test]
    fn a_replacing_rename_moves_the_file_over_an_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        write(&from, "new");
        write(&to, "old");
        durable_rename(&from, &to, DestinationPolicy::ReplaceExisting).unwrap();
        assert_eq!(fs::read_to_string(&to).unwrap(), "new");
        assert!(!from.exists());
    }

    #[test]
    fn a_create_only_rename_to_a_new_name_moves_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        write(&from, "new");
        durable_rename(&from, &to, DestinationPolicy::CreateOnly).unwrap();
        assert_eq!(fs::read_to_string(&to).unwrap(), "new");
    }

    #[test]
    fn a_create_only_rename_over_an_existing_file_fails_with_already_exists_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        write(&from, "loser");
        write(&to, "winner");
        let error = durable_rename(&from, &to, DestinationPolicy::CreateOnly).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&to).unwrap(), "winner");
        assert_eq!(fs::read_to_string(&from).unwrap(), "loser");
    }

    #[test]
    fn a_missing_source_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let error = durable_rename(
            &dir.path().join("absent"),
            &dir.path().join("to"),
            DestinationPolicy::ReplaceExisting,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
    }

    #[test]
    fn a_directory_source_is_refused_and_stays_where_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        fs::create_dir(&from).unwrap();
        let error = durable_rename(&from, &to, DestinationPolicy::CreateOnly).unwrap_err();
        assert_ne!(error.kind(), ErrorKind::NotFound);
        assert!(from.is_dir());
        assert!(!to.exists());
    }

    #[test]
    fn a_path_with_a_nul_is_refused_before_any_call() {
        let dir = tempfile::tempdir().unwrap();
        let error = durable_rename(
            std::path::Path::new("a\0b"),
            &dir.path().join("to"),
            DestinationPolicy::CreateOnly,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn of_two_concurrent_create_only_renames_exactly_one_wins() {
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("to");
        let results: Vec<_> = (0..8)
            .map(|index| {
                let from = dir.path().join(format!("from-{index}"));
                write(&from, &format!("contender {index}"));
                let to = to.clone();
                std::thread::spawn(move || {
                    durable_rename(&from, &to, DestinationPolicy::CreateOnly)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        let winners = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(winners, 1, "{results:?}");
        for result in results.iter().filter_map(|result| result.as_ref().err()) {
            assert_eq!(result.kind(), ErrorKind::AlreadyExists);
        }
    }
}
