// SPDX-License-Identifier: AGPL-3.0-only
//! Tests of the access control list checks: the pure refusals on every host, the real judgement,
//! directory refusal, clear and restriction on a macOS host. Every planted entry is planted with
//! `/bin/chmod +a` and proved by a control first, so a check that always answers "nothing" fails.
//! The private bodies are called directly, so these run with the target gate closed.

use std::io;

use super::{
    DIRECTORY_CHANGED, ENTRY_REMAINS, GRANTING_DIRECTORY, NOT_A_REGULAR_FILE, refuse_changed,
    refuse_granting, refuse_irregular, refuse_remaining,
};

/// A descriptor of another directory than the one the name showed is refused: its list would be
/// the answer for a directory nobody judged.
#[test]
fn a_descriptor_of_another_directory_is_refused() {
    refuse_changed(true).expect("the same directory");
    let refusal = refuse_changed(false).expect_err("another directory");
    assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(refusal.to_string(), DIRECTORY_CHANGED);
}

#[test]
fn a_verdict_that_grants_is_refused_and_one_that_grants_nothing_passes() {
    refuse_granting(Ok(false), GRANTING_DIRECTORY).expect("nothing granted");
    let refusal = refuse_granting(Ok(true), GRANTING_DIRECTORY).expect_err("granted");
    assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(refusal.to_string(), GRANTING_DIRECTORY);
}

/// Fail closed: a list that could not be read never passes, and the error is the one of the read.
#[test]
fn a_verdict_that_could_not_be_reached_stays_its_error() {
    let unreadable = io::Error::from(io::ErrorKind::Unsupported);
    let refusal = refuse_granting(Err(unreadable), GRANTING_DIRECTORY).expect_err("no verdict");
    assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
}

#[test]
fn an_entry_left_after_the_clear_is_refused() {
    refuse_remaining(Ok(false)).expect("nothing left");
    let refusal = refuse_remaining(Ok(true)).expect_err("left");
    assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(refusal.to_string(), ENTRY_REMAINS);
    let unreadable = io::Error::from(io::ErrorKind::NotFound);
    assert_eq!(
        refuse_remaining(Err(unreadable))
            .expect_err("no read")
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn only_a_regular_file_is_opened_to_be_judged() {
    refuse_irregular(true).expect("a regular file");
    let refusal = refuse_irregular(false).expect_err("a FIFO or a directory");
    assert_eq!(refusal.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(refusal.to_string(), NOT_A_REGULAR_FILE);
}

/// The refusals name no path and no file.
#[test]
fn the_refusals_are_fixed_lines() {
    assert_eq!(
        GRANTING_DIRECTORY,
        "the directory gives another user access through an access control entry (`ls -le` shows it, `chmod -N` removes it)"
    );
    assert_eq!(
        ENTRY_REMAINS,
        "an access control entry could not be removed"
    );
}

/// A target that keeps no list a 0600 file could be widened by (Linux, Android) and a target off
/// unix answer "nothing granted" for a file and a directory, clear nothing, and judge a path as it
/// is. Run on every host, so a changed answer is seen where the target itself runs no test.
#[test]
fn a_target_without_a_list_grants_nothing_and_judges_the_path_as_it_is() {
    use super::no_list;
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("file");
    crate::test_files::write(&path, b"x").expect("write");
    let file = std::fs::File::open(&path).expect("open");
    assert!(!no_list::grants_access(&file).expect("an answer"));
    let named = std::fs::symlink_metadata(directory.path()).expect("lstat");
    assert!(!no_list::directory_grants_access(directory.path(), &named).expect("an answer"));
    no_list::clear_and_verify(&file).expect("nothing to clear");
    assert!(no_list::open_to_judge(&path).expect("an answer").is_none());
}

/// Fail closed: a unix target whose list this crate does not read answers every check with
/// `Unsupported`, never "nothing granted" and never success. Run on every host.
#[test]
fn a_unix_target_whose_list_is_not_read_answers_every_check_unsupported() {
    use super::unread::{self, LIST_NOT_READ};
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("file");
    crate::test_files::write(&path, b"x").expect("write");
    let file = std::fs::File::open(&path).expect("open");
    let named = std::fs::symlink_metadata(directory.path()).expect("lstat");
    let refusals = [
        unread::grants_access(&file).map(drop),
        unread::directory_grants_access(directory.path(), &named).map(drop),
        unread::clear_and_verify(&file),
        unread::open_to_judge(&path).map(drop),
    ];
    for refusal in refusals {
        let refusal = refusal.expect_err("no answer on this target");
        assert_eq!(refusal.kind(), io::ErrorKind::Unsupported);
        assert_eq!(refusal.to_string(), LIST_NOT_READ);
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod on_macos {
    use std::fs::{self, File};
    use std::io;
    use std::os::fd::AsFd as _;
    use std::path::Path;

    use crate::key_files::read::GRANTING_FILE;
    use crate::key_files::{
        ReadError, check_profile_directory, create_new_private, file_is_owner_only, is_owner_only,
        read_bounded, restrict_to_owner, write_atomically_at,
    };

    /// Whether `result` is the refusal of a file whose list may grant access.
    fn is_granting_file(result: &io::Result<bool>) -> bool {
        matches!(
            result,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied
                && error.to_string() == GRANTING_FILE
        )
    }

    /// The inheritable entry of the repro of the gate notes: every user may read every file and
    /// directory created below.
    pub(crate) const INHERITABLE_ALLOW: &str = "everyone allow read,file_inherit,directory_inherit";

    /// Adds `entry` to the list of `path` with `/bin/chmod +a` and proves it is there.
    pub(crate) fn plant(path: &Path, entry: &str) {
        let status = crate::test_files::command("/bin/chmod")
            .arg("+a")
            .arg(entry)
            .arg(path)
            .status()
            .expect("run chmod");
        assert!(status.success(), "chmod +a {entry}");
        // Listed, not opened: a planted "deny read" keeps even the owner from opening it.
        let listing = crate::test_files::command("/bin/ls")
            .arg("-led")
            .arg(path)
            .output()
            .expect("run ls");
        let listing = String::from_utf8_lossy(&listing.stdout);
        let kind = if entry.contains(" allow ") {
            " allow "
        } else {
            " deny "
        };
        assert!(
            listing.contains(kind),
            "control: {entry} is planted: {listing}"
        );
    }

    /// The entries of the list of `path`, read through `pigeon_darwin`.
    pub(crate) fn entries_of(path: &Path) -> Vec<pigeon_darwin::acl::EntryTag> {
        let file = File::open(path).expect("open");
        pigeon_darwin::acl::read(file.as_fd())
            .expect("read")
            .entries()
            .to_vec()
    }

    /// The list of a directory is read on a descriptor that must be the directory the walk's
    /// `lstat` saw: given the `lstat` of another directory (a name swapped between the two), the
    /// read is refused, never answered for the directory nobody judged. The control passes the
    /// directory's own `lstat`.
    #[test]
    fn the_list_of_a_directory_is_refused_when_the_descriptor_is_another_directory() {
        use crate::key_files::acl::{DIRECTORY_CHANGED, directory_grants_access};
        let judged = tempfile::tempdir().expect("tempdir");
        let other = tempfile::tempdir().expect("tempdir");
        let named = fs::symlink_metadata(judged.path()).expect("lstat");
        assert!(
            !directory_grants_access(judged.path(), &named).expect("control: the same directory"),
            "control: no entry"
        );

        let elsewhere = fs::symlink_metadata(other.path()).expect("lstat");
        let refusal =
            directory_grants_access(judged.path(), &elsewhere).expect_err("another directory");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(refusal.to_string(), DIRECTORY_CHANGED);
    }

    /// A file of the profile with an "allow" entry is refused by the check of a path, not
    /// reported as wide (only wide bits are); the open file of the CLI is still answered
    /// `false`.
    #[test]
    fn a_file_with_an_allow_entry_is_refused_not_reported() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"wrap").expect("write");
        assert!(
            is_owner_only(&path).expect("judged"),
            "control: 0600, no entry"
        );

        plant(&path, "everyone allow read");

        assert!(is_granting_file(&is_owner_only(&path)));
        let file = File::open(&path).expect("open");
        assert!(!file_is_owner_only(&file).expect("judged"));
    }

    /// The read of a key file judges the list of the descriptor it reads: an "allow" entry
    /// refuses the read, so the unlock never reads past it. The control reads the same file
    /// before the entry.
    #[test]
    fn a_key_file_with_an_allow_entry_is_not_read() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"wrap").expect("write");
        assert_eq!(read_bounded(&path, 64).expect("control"), b"wrap");

        plant(&path, "everyone allow read");

        let refused = read_bounded(&path, 64);
        let Err(ReadError::Io(error)) = refused else {
            panic!("not the refusal of the list: {refused:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), GRANTING_FILE);
    }

    #[test]
    fn a_deny_only_entry_keeps_a_file_owner_only_and_readable() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"wrap").expect("write");

        plant(&path, "everyone deny delete");

        assert!(is_owner_only(&path).expect("judged"));
        let file = File::open(&path).expect("open");
        assert!(file_is_owner_only(&file).expect("judged"));
        assert_eq!(read_bounded(&path, 64).expect("read"), b"wrap");
    }

    /// A file the platform creates loses the entry it inherits, an "allow" one (which would widen
    /// it) and a "deny" one (which would lock the owner out), and the owner still reads it.
    #[test]
    fn a_file_created_in_a_directory_with_inheritable_entries_carries_none() {
        for entry in [
            INHERITABLE_ALLOW,
            "everyone deny read,file_inherit,only_inherit",
        ] {
            let directory = tempfile::tempdir().expect("tempdir");
            plant(directory.path(), entry);
            // The control is listed, not opened: an inherited "deny read" keeps even the owner
            // from opening it, which is why the platform clears it.
            let control = directory.path().join("control");
            crate::test_files::write(&control, b"x").expect("control file");
            let listing = crate::test_files::command("/bin/ls")
                .arg("-le")
                .arg(&control)
                .output()
                .expect("run ls");
            let listing = String::from_utf8_lossy(&listing.stdout);
            assert!(
                listing.contains("inherited"),
                "control: {entry} is inherited: {listing}"
            );

            let path = directory.path().join("profile.db.locator-01");
            write_atomically_at(&path, b"locator").expect("write");

            assert_eq!(entries_of(&path), [], "{entry}");
            assert_eq!(fs::read(&path).expect("the owner reads it"), b"locator");
        }
    }

    #[test]
    fn create_new_private_refuses_a_directory_with_an_allow_entry_and_creates_nothing() {
        for entry in [INHERITABLE_ALLOW, "everyone allow add_file"] {
            let directory = tempfile::tempdir().expect("tempdir");
            plant(directory.path(), entry);
            let path = directory.path().join("profile.db");

            let refusal = create_new_private(&path).expect_err("refused");

            assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied, "{entry}");
            assert!(!path.exists(), "{entry}: nothing is created");
        }
    }

    /// A deny-only directory (a stock home carries `everyone deny delete`) is accepted, and the
    /// new database file has no entry.
    #[test]
    fn a_directory_with_only_deny_entries_is_accepted() {
        let directory = tempfile::tempdir().expect("tempdir");
        plant(directory.path(), "everyone deny delete");
        let path = directory.path().join("profile.db");

        drop(create_new_private(&path).expect("created"));

        assert_eq!(entries_of(&path), []);
    }

    #[test]
    fn restrict_to_owner_removes_an_allow_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("profile.db.rootkey");
        write_atomically_at(&path, b"wrap").expect("write");
        crate::test_files::set_permissions(&path, fs::Permissions::from_mode(0o644))
            .expect("chmod");
        plant(&path, "everyone allow read");
        assert!(is_granting_file(&is_owner_only(&path)), "control");

        restrict_to_owner(&path).expect("restricted");

        assert_eq!(entries_of(&path), []);
        assert!(is_owner_only(&path).expect("judged"));
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn the_profile_directory_check_refuses_an_allow_entry_and_accepts_a_deny_entry() {
        let plain = tempfile::tempdir().expect("tempdir");
        check_profile_directory(&plain.path().join("profile.db")).expect("plain");

        let denying = tempfile::tempdir().expect("tempdir");
        plant(denying.path(), "everyone deny delete");
        check_profile_directory(&denying.path().join("profile.db")).expect("deny only");

        let allowing = tempfile::tempdir().expect("tempdir");
        plant(allowing.path(), INHERITABLE_ALLOW);
        let refusal =
            check_profile_directory(&allowing.path().join("profile.db")).expect_err("refused");
        assert_eq!(refusal.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read_dir(allowing.path()).expect("list").count(), 0);
    }

    /// A path that names a FIFO is refused before it is opened: the check never blocks on it.
    #[test]
    fn a_fifo_is_refused_without_being_opened() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("fifo");
        let status = crate::test_files::command("/usr/bin/mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(status.success());

        let refusal = is_owner_only(&path).expect_err("not a regular file");

        assert_eq!(refusal.kind(), io::ErrorKind::InvalidInput);
    }
}
