// SPDX-License-Identifier: AGPL-3.0-only
//! Thin wrappers of the `std::fs` mutators and of `std::process::Command::new`
//! for the tests of other members: a test plants, changes or removes a file of its
//! temporary directory, or starts a test helper, through these functions.
//!
//! Each function returns what the call returns, so a test keeps its own `unwrap`
//! or assertion on the result. None is for product code: no member names this
//! crate outside `[dev-dependencies]` (ADR 0004 section 9).

use std::{
    ffi::OsStr,
    fs::{File, OpenOptions, Permissions},
    io,
    path::Path,
    process::Command,
};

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
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use super::*;

    /// A folder of one test under the system temporary directory, empty at the start and
    /// removed on drop. Set-up and clean-up call `std::fs` itself, never the wrapper under
    /// test, so a wrong wrapper cannot leave files behind.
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
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            drop(std::fs::remove_dir_all(&self.0));
        }
    }

    fn read(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    #[test]
    fn write_replaces_the_content_of_a_file() {
        let scratch = Scratch::new("write");
        let path = scratch.path("data");

        write(&path, b"first").unwrap();
        write(&path, b"second").unwrap();

        assert_eq!(read(&path), b"second");
        assert!(write(scratch.path("missing/data"), b"x").is_err());
    }

    #[test]
    fn create_dir_makes_one_directory_and_refuses_a_missing_parent() {
        let scratch = Scratch::new("create-dir");
        let path = scratch.path("made");

        create_dir(&path).unwrap();

        assert!(path.is_dir());
        assert!(create_dir(&path).is_err());
        assert!(create_dir(scratch.path("no-parent/made")).is_err());
    }

    #[test]
    fn create_dir_all_makes_the_missing_parents() {
        let scratch = Scratch::new("create-dir-all");
        let path = scratch.path("a/b/c");

        create_dir_all(&path).unwrap();

        assert!(path.is_dir());
    }

    #[test]
    fn remove_file_deletes_the_file_and_refuses_a_missing_one() {
        let scratch = Scratch::new("remove-file");
        let path = scratch.path("data");
        std::fs::write(&path, b"x").unwrap();

        remove_file(&path).unwrap();

        assert!(!path.exists());
        assert!(remove_file(&path).is_err());
    }

    #[test]
    fn remove_dir_deletes_an_empty_directory_and_refuses_a_full_or_missing_one() {
        let scratch = Scratch::new("remove-dir");
        let empty = scratch.path("empty");
        let full = scratch.path("full");
        std::fs::create_dir(&empty).unwrap();
        std::fs::create_dir(&full).unwrap();
        std::fs::write(full.join("data"), b"x").unwrap();

        remove_dir(&empty).unwrap();

        assert!(!empty.exists());
        assert!(remove_dir(&full).is_err());
        assert!(full.is_dir());
        assert!(remove_dir(&empty).is_err());
    }

    #[test]
    fn remove_dir_all_deletes_the_directory_with_its_content() {
        let scratch = Scratch::new("remove-dir-all");
        let tree = scratch.path("tree");
        std::fs::create_dir_all(tree.join("inner")).unwrap();
        std::fs::write(tree.join("inner/data"), b"x").unwrap();

        remove_dir_all(&tree).unwrap();

        assert!(!tree.exists());
        assert!(remove_dir_all(&tree).is_err());
    }

    #[test]
    fn copy_returns_the_byte_count_and_writes_the_content() {
        let scratch = Scratch::new("copy");
        let source = scratch.path("source");
        let target = scratch.path("target");
        std::fs::write(&source, b"seven b").unwrap();

        let copied = copy(&source, &target).unwrap();

        assert_eq!(copied, 7);
        assert_eq!(read(&target), b"seven b");
        assert_eq!(read(&source), b"seven b");
        assert!(copy(scratch.path("missing"), scratch.path("other")).is_err());
    }

    #[test]
    fn hard_link_gives_a_second_name_to_the_same_file() {
        let scratch = Scratch::new("hard-link");
        let source = scratch.path("source");
        let link = scratch.path("link");
        std::fs::write(&source, b"before").unwrap();

        hard_link(&source, &link).unwrap();
        std::fs::write(&source, b"after").unwrap();

        assert_eq!(read(&link), b"after");
        assert!(hard_link(scratch.path("missing"), scratch.path("other")).is_err());
    }

    #[test]
    fn rename_moves_the_file_and_refuses_a_missing_source() {
        let scratch = Scratch::new("rename");
        let from = scratch.path("from");
        let to = scratch.path("to");
        std::fs::write(&from, b"moved").unwrap();

        rename(&from, &to).unwrap();

        assert!(!from.exists());
        assert_eq!(read(&to), b"moved");
        assert!(rename(&from, &to).is_err());
    }

    #[test]
    fn set_permissions_changes_the_permissions_of_the_file() {
        let scratch = Scratch::new("permissions");
        let path = scratch.path("data");
        std::fs::write(&path, b"x").unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        assert!(!permissions.readonly());

        permissions.set_readonly(true);
        set_permissions(&path, permissions).unwrap();

        let changed = std::fs::metadata(&path).unwrap().permissions();
        assert!(changed.readonly());
        assert!(set_permissions(scratch.path("missing"), changed).is_err());
    }

    #[test]
    fn open_for_append_creates_a_missing_file_and_keeps_what_it_holds() {
        let scratch = Scratch::new("append");
        let path = scratch.path("standard-output");

        open_for_append(&path).unwrap().write_all(b"one").unwrap();
        open_for_append(&path).unwrap().write_all(b"two").unwrap();

        assert_eq!(read(&path), b"onetwo");
    }

    #[test]
    fn open_lock_file_keeps_the_content_of_an_existing_file() {
        let scratch = Scratch::new("lock-keeps");
        let path = scratch.path("slot.lock");
        std::fs::write(&path, b"kept").unwrap();

        drop(open_lock_file(&path).unwrap());

        assert_eq!(read(&path), b"kept");
    }

    #[test]
    fn open_lock_file_creates_a_missing_file() {
        let scratch = Scratch::new("lock-creates");
        let path = scratch.path("slot.lock");

        drop(open_lock_file(&path).unwrap());

        assert!(path.is_file());
    }

    #[test]
    fn create_file_truncates_an_existing_file() {
        let scratch = Scratch::new("create");
        let path = scratch.path("data");
        std::fs::write(&path, b"old content").unwrap();

        drop(create_file(&path).unwrap());

        assert_eq!(read(&path), b"");
    }
}
