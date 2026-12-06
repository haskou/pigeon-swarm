// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the judged read: the judgement on plain answers on every host; on a unix host the
//! refusal of a link, a dangling link, a directory and a FIFO (without blocking), and the plain
//! reads of the judged descriptor; on a Linux host the refusal of a file on procfs, a volume the
//! Linux gates refuse. The macOS access control entry is planted in `acl/tests.rs`.

use std::io;

use super::{GRANTING_FILE, NOT_A_REGULAR_FILE, judge_opened};

/// A clause that must not be asked.
fn never<T>() -> io::Result<T> {
    panic!("asked although an earlier clause refused")
}

#[test]
fn a_regular_file_on_a_volume_with_owners_and_no_granting_entry_passes() {
    judge_opened(true, || Ok(()), || Ok(false)).expect("passes");
}

/// A file that is no regular file is refused before its volume or its list is asked.
#[test]
fn a_file_that_is_no_regular_file_is_refused_first() {
    let refusal = judge_opened(false, never, never).expect_err("refused");
    assert_eq!(refusal.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(refusal.to_string(), NOT_A_REGULAR_FILE);
}

/// The refusal of the volume is the answer, and the list is not asked.
#[test]
fn a_refused_volume_fails_the_judgement_before_the_list() {
    let refusal = judge_opened(
        true,
        || Err(io::Error::from(io::ErrorKind::Unsupported)),
        never,
    )
    .expect_err("refused");
    assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
}

#[test]
fn a_list_that_grants_access_is_refused() {
    let refusal = judge_opened(true, || Ok(()), || Ok(true)).expect_err("refused");
    assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(refusal.to_string(), GRANTING_FILE);
}

/// Fail closed: a list that could not be read never passes.
#[test]
fn a_list_that_cannot_be_read_stays_its_error() {
    let refusal = judge_opened(
        true,
        || Ok(()),
        || Err(io::Error::from(io::ErrorKind::NotFound)),
    )
    .expect_err("no verdict");
    assert_eq!(refusal.kind(), io::ErrorKind::NotFound);
}

/// The refusals name no path and no file.
#[test]
fn the_refusals_are_fixed_lines() {
    assert_eq!(
        NOT_A_REGULAR_FILE,
        "a file of the profile is not a regular file"
    );
    assert!(GRANTING_FILE.starts_with("a file of the profile gives another user access"));
}

#[cfg(unix)]
mod on_unix {
    use std::io;
    use std::path::Path;

    use super::super::{NOT_A_REGULAR_FILE, open_judged, read_bounded_unjudged, refuse_link};
    use crate::key_files::{ReadError, read_bounded};

    /// Whether `read` is the refusal of a link or of a file that is no regular file.
    fn is_not_a_regular_file<T>(read: Result<T, ReadError>) -> bool {
        matches!(
            read,
            Err(ReadError::Io(error))
                if error.kind() == io::ErrorKind::InvalidInput
                    && error.to_string() == NOT_A_REGULAR_FILE
        )
    }

    /// A key file reached through a link is refused, and the file the link names still reads by
    /// its own name (the control); so is a link to nothing, which is no absence.
    #[test]
    fn a_link_in_the_place_of_a_file_of_the_profile_is_refused() {
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("elsewhere");
        crate::test_files::write(&real, b"wrap").expect("file");
        let linked = directory.path().join("profile.db.rootkey");
        crate::test_files::symlink(&real, &linked).expect("symlink");
        let dangling = directory.path().join("profile.db.locator-10");
        crate::test_files::symlink(directory.path().join("missing"), &dangling)
            .expect("symlink to nothing");

        assert_eq!(read_bounded(&real, 64).expect("control"), b"wrap");
        assert!(is_not_a_regular_file(read_bounded(&linked, 64)));
        assert!(is_not_a_regular_file(read_bounded(&dangling, 64)));
    }

    /// The open answers `ELOOP` for a link; only that code is turned into the fixed refusal.
    #[test]
    fn only_the_answer_of_a_link_becomes_the_refusal() {
        let looped = refuse_link(io::Error::from_raw_os_error(
            rustix::io::Errno::LOOP.raw_os_error(),
        ));
        assert_eq!(looped.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(looped.to_string(), NOT_A_REGULAR_FILE);
        let denied = refuse_link(io::Error::from(io::ErrorKind::PermissionDenied));
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_directory_in_the_place_of_a_file_of_the_profile_is_refused() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.t1-attempts");
        crate::test_files::create_dir(&path).expect("directory");

        assert!(is_not_a_regular_file(read_bounded(&path, 64)));
    }

    /// A FIFO in the place of a key file is refused, and the open does not wait for a writer.
    #[test]
    fn a_fifo_in_the_place_of_a_file_of_the_profile_is_refused_without_blocking() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        let made = crate::test_files::command("mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo");
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = sender.send(is_not_a_regular_file(read_bounded(&path, 64)));
        });

        let refused = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the read does not block");
        assert!(refused);
    }

    /// The descriptor that passed is read as a plain file: `O_NONBLOCK` is off again.
    #[test]
    fn a_judged_file_is_read_without_the_non_blocking_flag() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        crate::test_files::write(&path, b"wrap").expect("file");

        let file = open_judged(&path).expect("judged");

        let flags = rustix::fs::fcntl_getfl(&file).expect("flags");
        assert!(!flags.contains(rustix::fs::OFlags::NONBLOCK), "{flags:?}");
    }

    #[test]
    fn a_missing_file_is_told_apart_from_a_refusal() {
        let directory = tempfile::tempdir().expect("tempdir");
        assert!(matches!(
            read_bounded(&directory.path().join("missing"), 10),
            Err(ReadError::NotFound)
        ));
    }

    /// The reader of the Linux volume judgement follows links and judges nothing; it keeps the
    /// cap and tells an absence apart.
    #[test]
    fn the_unjudged_reader_follows_a_link_and_keeps_the_cap() {
        let directory = tempfile::tempdir().expect("tempdir");
        let real = directory.path().join("value");
        crate::test_files::write(&real, b"12345").expect("file");
        let linked = directory.path().join("linked");
        crate::test_files::symlink(&real, &linked).expect("symlink");

        assert_eq!(read_bounded_unjudged(&linked, 5).expect("read"), b"12345");
        assert!(matches!(
            read_bounded_unjudged(&linked, 4),
            Err(ReadError::TooLarge)
        ));
        assert!(matches!(
            read_bounded_unjudged(Path::new("/nonexistent/value"), 4),
            Err(ReadError::NotFound)
        ));
    }
}

/// On Linux the read asks the volume gates on the descriptor it reads: `/proc/self/environ` is
/// a regular file whose bits say owner-only (0400) on procfs, which the gates refuse; a file in
/// the temporary directory (tmpfs in `./dev`) is the control.
#[cfg(target_os = "linux")]
#[test]
fn a_file_on_a_volume_the_linux_gates_refuse_is_not_read() {
    use crate::key_files::{ReadError, read_bounded};
    let directory = tempfile::tempdir().expect("tempdir");
    let control = directory.path().join("profile.db.rootkey");
    crate::test_files::write(&control, b"wrap").expect("file");
    assert_eq!(read_bounded(&control, 64).expect("control"), b"wrap");

    let refused = read_bounded(std::path::Path::new("/proc/self/environ"), 1 << 20);

    let Err(ReadError::Io(error)) = refused else {
        panic!("not the refusal of the volume: {refused:?}");
    };
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert_eq!(
        error.to_string(),
        crate::key_files::volume::linux::UNKNOWN_TYPE
    );
}
