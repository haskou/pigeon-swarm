// SPDX-License-Identifier: AGPL-3.0-only
//! Thin wrappers of the `std::fs` mutators and readers and of
//! `std::process::Command::new` for the tests of other members: a test plants,
//! changes, removes or reads a file, or starts a test helper, through these functions.
//!
//! Each function returns what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. None is for product code: no member names this
//! crate outside `[dev-dependencies]` (ADR 0004 section 9).

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions, Permissions, ReadDir},
    io,
    path::Path,
    process::Command,
};

/// Reads the whole file at `path`, as `std::fs::read`.
///
/// # Errors
/// The error of the call.
pub fn read(path: impl AsRef<Path>) -> io::Result<Vec<u8>> {
    std::fs::read(path)
}

/// Reads the whole file at `path` as text, as `std::fs::read_to_string`.
///
/// # Errors
/// The error of the call.
pub fn read_to_string(path: impl AsRef<Path>) -> io::Result<String> {
    std::fs::read_to_string(path)
}

/// Lists the directory `path`, as `std::fs::read_dir`.
///
/// # Errors
/// The error of the call.
pub fn read_dir(path: impl AsRef<Path>) -> io::Result<ReadDir> {
    std::fs::read_dir(path)
}

/// Writes `contents` at `path`, replacing the file, as `std::fs::write`.
///
/// # Errors
/// The error of the call.
pub fn write(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<()> {
    std::fs::write(path, contents)
}

/// Creates the directory `path`, as `std::fs::create_dir`.
///
/// # Errors
/// The error of the call.
pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    std::fs::create_dir(path)
}

/// Creates the directory `path` and its missing parents, as `std::fs::create_dir_all`.
///
/// # Errors
/// The error of the call.
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    std::fs::create_dir_all(path)
}

/// Removes the file at `path`, as `std::fs::remove_file`.
///
/// # Errors
/// The error of the call.
pub fn remove_file(path: impl AsRef<Path>) -> io::Result<()> {
    std::fs::remove_file(path)
}

/// Removes the empty directory `path`, as `std::fs::remove_dir`.
///
/// # Errors
/// The error of the call.
pub fn remove_dir(path: impl AsRef<Path>) -> io::Result<()> {
    std::fs::remove_dir(path)
}

/// Removes the directory `path` and everything in it, as `std::fs::remove_dir_all`.
///
/// # Errors
/// The error of the call.
pub fn remove_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    std::fs::remove_dir_all(path)
}

/// Copies the file `from` to `to`, as `std::fs::copy`.
///
/// # Errors
/// The error of the call.
pub fn copy(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<u64> {
    std::fs::copy(from, to)
}

/// Creates `to` as a second name of the file `from`, as `std::fs::hard_link`.
///
/// # Errors
/// The error of the call.
pub fn hard_link(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    std::fs::hard_link(from, to)
}

/// Renames `from` onto `to`, as `std::fs::rename`.
///
/// # Errors
/// The error of the call.
pub fn rename(from: impl AsRef<Path>, to: impl AsRef<Path>) -> io::Result<()> {
    std::fs::rename(from, to)
}

/// Sets the permissions of `path`, as `std::fs::set_permissions`.
///
/// # Errors
/// The error of the call.
pub fn set_permissions(path: impl AsRef<Path>, permissions: Permissions) -> io::Result<()> {
    std::fs::set_permissions(path, permissions)
}

/// Creates or truncates the file `path` and opens it for writing, as `File::create`.
///
/// # Errors
/// The error of the call.
pub fn create_file(path: impl AsRef<Path>) -> io::Result<File> {
    File::create(path)
}

/// Opens `path` for appending, creating it when it is missing: the file standing for
/// standard output in a test.
///
/// # Errors
/// The error of the call.
pub fn open_for_append(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

/// Opens `path` for writing, creating it when it is missing and keeping what it
/// holds: the advisory-lock file of a test slot.
///
/// # Errors
/// The error of the call.
pub fn open_lock_file(path: impl AsRef<Path>) -> io::Result<File> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
}

/// Opens `path` with `options`, as `OpenOptions::open`: a terminal test opens the far
/// end of a pseudo-terminal.
///
/// # Errors
/// The error of the call.
pub fn open_with(options: &OpenOptions, path: impl AsRef<Path>) -> io::Result<File> {
    options.open(path)
}

/// A command that runs `program`, as `std::process::Command::new`: a test runs its
/// own binary again in a child, or starts a test helper or a system tool.
#[must_use]
pub fn command(program: impl AsRef<OsStr>) -> Command {
    Command::new(program)
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::path::{Path, PathBuf};

    use super::*;

    /// A folder of one test under the system temporary directory, empty at the start and
    /// removed on drop. This crate depends on nothing (ADR 0004 section 9), so it keeps this
    /// small copy of a temporary directory; set-up and clean-up call `std::fs` itself, never
    /// the wrapper under test, so a wrong wrapper cannot leave files behind.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("pigeon-test-support-{}-{name}", std::process::id()));
            drop(std::fs::remove_dir_all(&directory));
            std::fs::create_dir_all(&directory).unwrap();
            Self(directory)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        /// A path below a folder that does not exist, so every call on it fails.
        fn missing(&self) -> PathBuf {
            self.0.join("missing/entry")
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    fn read_bytes(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    /// The error kind of a call that must fail because its path is missing.
    fn missing_kind<T: std::fmt::Debug>(result: io::Result<T>) -> io::ErrorKind {
        result.expect_err("a missing path is an error").kind()
    }

    // One test per wrapper: the call is made (its effect or its value) and its error is
    // handed back; what `std` does beyond that is not tested here.

    #[test]
    fn read_returns_the_bytes_and_the_error() {
        let scratch = Scratch::new("read");
        std::fs::write(scratch.path("data"), b"bytes").unwrap();
        assert_eq!(read(scratch.path("data")).unwrap(), b"bytes");
        assert_eq!(
            missing_kind(read(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn read_to_string_returns_the_text_and_the_error() {
        let scratch = Scratch::new("read-to-string");
        std::fs::write(scratch.path("data"), "text").unwrap();
        assert_eq!(read_to_string(scratch.path("data")).unwrap(), "text");
        std::fs::write(scratch.path("binary"), [0xff, 0xfe]).unwrap();
        assert_eq!(
            missing_kind(read_to_string(scratch.path("binary"))),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            missing_kind(read_to_string(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn read_dir_lists_the_entries_and_returns_the_error() {
        let scratch = Scratch::new("read-dir");
        std::fs::write(scratch.path("one"), b"x").unwrap();
        std::fs::create_dir(scratch.path("two")).unwrap();
        let mut names: Vec<String> = read_dir(&scratch.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, ["one", "two"]);
        assert_eq!(
            missing_kind(read_dir(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn write_writes_the_file_and_returns_the_error() {
        let scratch = Scratch::new("write");
        write(scratch.path("data"), b"bytes").unwrap();
        assert_eq!(read_bytes(&scratch.path("data")), b"bytes");
        assert_eq!(
            missing_kind(write(scratch.missing(), b"x")),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn create_dir_makes_the_directory_and_returns_the_error() {
        let scratch = Scratch::new("create-dir");
        create_dir(scratch.path("made")).unwrap();
        assert!(scratch.path("made").is_dir());
        assert_eq!(
            missing_kind(create_dir(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn create_dir_all_makes_the_directories_and_returns_the_error() {
        let scratch = Scratch::new("create-dir-all");
        create_dir_all(scratch.path("a/b")).unwrap();
        assert!(scratch.path("a/b").is_dir());
        std::fs::write(scratch.path("file"), b"x").unwrap();
        assert!(create_dir_all(scratch.path("file/below")).is_err());
    }

    #[test]
    fn remove_file_removes_the_file_and_returns_the_error() {
        let scratch = Scratch::new("remove-file");
        std::fs::write(scratch.path("data"), b"x").unwrap();
        remove_file(scratch.path("data")).unwrap();
        assert!(!scratch.path("data").exists());
        assert_eq!(
            missing_kind(remove_file(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn remove_dir_removes_the_directory_and_returns_the_error() {
        let scratch = Scratch::new("remove-dir");
        std::fs::create_dir(scratch.path("empty")).unwrap();
        remove_dir(scratch.path("empty")).unwrap();
        assert!(!scratch.path("empty").exists());
        assert_eq!(
            missing_kind(remove_dir(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn remove_dir_all_removes_the_tree_and_returns_the_error() {
        let scratch = Scratch::new("remove-dir-all");
        std::fs::create_dir_all(scratch.path("tree/inner")).unwrap();
        remove_dir_all(scratch.path("tree")).unwrap();
        assert!(!scratch.path("tree").exists());
        assert_eq!(
            missing_kind(remove_dir_all(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn copy_returns_the_byte_count_and_the_error() {
        let scratch = Scratch::new("copy");
        std::fs::write(scratch.path("source"), b"seven b").unwrap();
        assert_eq!(
            copy(scratch.path("source"), scratch.path("target")).unwrap(),
            7
        );
        assert_eq!(read_bytes(&scratch.path("target")), b"seven b");
        let error = copy(scratch.missing(), scratch.path("other"));
        assert_eq!(missing_kind(error), io::ErrorKind::NotFound);
    }

    #[test]
    fn hard_link_names_the_file_twice_and_returns_the_error() {
        let scratch = Scratch::new("hard-link");
        std::fs::write(scratch.path("source"), b"linked").unwrap();
        hard_link(scratch.path("source"), scratch.path("link")).unwrap();
        assert_eq!(read_bytes(&scratch.path("link")), b"linked");
        let error = hard_link(scratch.missing(), scratch.path("other"));
        assert_eq!(missing_kind(error), io::ErrorKind::NotFound);
    }

    #[test]
    fn rename_moves_the_file_and_returns_the_error() {
        let scratch = Scratch::new("rename");
        std::fs::write(scratch.path("from"), b"moved").unwrap();
        rename(scratch.path("from"), scratch.path("to")).unwrap();
        assert_eq!(read_bytes(&scratch.path("to")), b"moved");
        let error = rename(scratch.missing(), scratch.path("other"));
        assert_eq!(missing_kind(error), io::ErrorKind::NotFound);
    }

    #[test]
    fn set_permissions_sets_them_and_returns_the_error() {
        let scratch = Scratch::new("permissions");
        std::fs::write(scratch.path("data"), b"x").unwrap();
        let mut permissions = std::fs::metadata(scratch.path("data"))
            .unwrap()
            .permissions();
        permissions.set_readonly(true);
        set_permissions(scratch.path("data"), permissions.clone()).unwrap();
        assert!(
            std::fs::metadata(scratch.path("data"))
                .unwrap()
                .permissions()
                .readonly()
        );
        let error = set_permissions(scratch.missing(), permissions);
        assert_eq!(missing_kind(error), io::ErrorKind::NotFound);
    }

    #[test]
    fn create_file_truncates_the_file_and_returns_the_error() {
        let scratch = Scratch::new("create");
        std::fs::write(scratch.path("data"), b"old content").unwrap();
        create_file(scratch.path("data"))
            .unwrap()
            .write_all(b"new")
            .unwrap();
        assert_eq!(read_bytes(&scratch.path("data")), b"new");
        assert_eq!(
            missing_kind(create_file(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn open_for_append_creates_or_appends_and_returns_the_error() {
        let scratch = Scratch::new("append");
        let path = scratch.path("standard-output");
        open_for_append(&path).unwrap().write_all(b"one").unwrap();
        open_for_append(&path).unwrap().write_all(b"two").unwrap();
        assert_eq!(read_bytes(&path), b"onetwo");
        assert_eq!(
            missing_kind(open_for_append(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn open_lock_file_creates_or_keeps_the_file_and_returns_the_error() {
        let scratch = Scratch::new("lock");
        drop(open_lock_file(scratch.path("new.lock")).unwrap());
        assert!(scratch.path("new.lock").is_file());
        std::fs::write(scratch.path("slot.lock"), b"kept").unwrap();
        drop(open_lock_file(scratch.path("slot.lock")).unwrap());
        assert_eq!(read_bytes(&scratch.path("slot.lock")), b"kept");
        assert_eq!(
            missing_kind(open_lock_file(scratch.missing())),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn open_with_opens_with_the_options_and_returns_the_error() {
        let scratch = Scratch::new("open-with");
        std::fs::write(scratch.path("data"), b"read back").unwrap();
        let mut options = OpenOptions::new();
        options.read(true);
        let mut text = String::new();
        open_with(&options, scratch.path("data"))
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "read back");
        let error = open_with(&options, scratch.missing());
        assert_eq!(missing_kind(error), io::ErrorKind::NotFound);
    }

    #[test]
    fn command_runs_the_named_program() {
        let status = command("sh").args(["-c", "exit 3"]).status().unwrap();
        assert_eq!(status.code(), Some(3));
    }
}
