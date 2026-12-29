// SPDX-License-Identifier: AGPL-3.0-only
//! The temporary files beside a key file or a locator (ADR 0008 section 2.10).
//!
//! A rewrite writes `<file>.tmp` and a creation writes `<file>.tmp-<digits>`. A crash leaves
//! such a file behind, and it holds a sealed wrap. So [`swept_path`], the one way the mutators
//! of a target reach its file, removes them first:
//!
//! - before a removal, and a failure keeps the file. The invariant is that a file that is gone
//!   has no temporary left;
//! - before a rewrite, and a failure leaves the file unchanged.
//!
//! A creation that stopped after its link leaves the key file with two names, which the judgement
//! of the profile folder refuses. [`remove_second_names_of_key_file`] clears those alone, before
//! that judgement.
//!
//! **The binding rule.** The name removed is always rebuilt from the path of the target and the
//! digits found, never taken from the listing. The listing is compared ignoring ASCII case. The
//! digits are never parsed, so no number is too long and leading zeros match. The bytes of a
//! temporary are never read. Every sweep holds the profile lock, so no writer of this file is
//! in flight.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pigeon_fsio::barrier::directory_of;

use super::{KeyFileTarget, SiblingFile, TargetRole, remove_at, temporary_path};
#[cfg(unix)]
use crate::{data_dir::DataDirError, profile_lock::ProfileLock};

/// What stands between a file name and the digits of a numbered temporary.
pub(super) const NUMBERED_MARK: &str = ".tmp-";

/// The path of `target`, once the temporaries of its file are gone.
///
/// # Errors
///
/// The first failure of the sweep (see [`remove_temporaries`]).
pub(super) fn swept_path(target: KeyFileTarget<'_>) -> io::Result<PathBuf> {
    let role = target.role();
    let path = target.into_path()?;
    if holds_temporaries(role) {
        remove_temporaries(&path)?;
    }
    Ok(path)
}

/// Whether the file of `role` can have temporaries: the product writes them only
/// for the key file, the locators, the mark of a question to the chip and the
/// attempt list (whose own writers sweep them, module `attempt_list`), and a file
/// of another name (a user's `notes.db.tmp` beside a database) is not ours to
/// remove. Wildcard-free: a new form of [`SiblingFile`] does not compile here
/// until it is decided.
fn holds_temporaries(role: TargetRole) -> bool {
    match role {
        TargetRole::Sibling(
            SiblingFile::KeyFile
            | SiblingFile::Locator(_)
            | SiblingFile::AttemptList
            | SiblingFile::ChipAsked,
        ) => true,
        TargetRole::Database
        | TargetRole::Sibling(
            SiblingFile::Wal
            | SiblingFile::Shm
            | SiblingFile::Journal
            | SiblingFile::Staging
            | SiblingFile::StagingJournal,
        ) => false,
    }
}

/// `<base>-<digits>`, the numbered temporary of the fixed name `base`.
pub(super) fn numbered_path(base: &Path, digits: &str) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push("-");
    name.push(digits);
    PathBuf::from(name)
}

/// The file name of `temporary`, for [`DataDirError::Sweep`].
#[cfg(unix)]
pub(super) fn entry_name(temporary: &Path) -> String {
    temporary
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
}

/// The digits when `entry` names a numbered temporary of `file_name`: the name
/// and the mark in any ASCII case, then one or more ASCII digits to the end. The
/// bytes are compared as they are, so an entry that is not text matches nothing.
fn numbered_digits<'entry>(file_name: &OsStr, entry: &'entry OsStr) -> Option<&'entry str> {
    let file_name = file_name.as_encoded_bytes();
    let (name, rest) = entry.as_encoded_bytes().split_at_checked(file_name.len())?;
    let (mark, digits) = rest.split_at_checked(NUMBERED_MARK.len())?;
    let is_numbered = name.eq_ignore_ascii_case(file_name)
        && mark.eq_ignore_ascii_case(NUMBERED_MARK.as_bytes())
        && !digits.is_empty()
        && digits.iter().all(u8::is_ascii_digit);
    is_numbered
        .then_some(digits)
        .and_then(|digits| std::str::from_utf8(digits).ok())
}

/// Removes `<path>.tmp` and every `<path>.tmp-<digits>`. Every one is tried, and
/// the first failure is returned after the last attempt.
pub(super) fn remove_temporaries(path: &Path) -> io::Result<()> {
    let base = temporary_path(path)?;
    let mut first_failure = remove_at(&base).err();
    let (found, listing_failure) = list_numbered(path);
    if let Some(failure) = listing_failure {
        first_failure.get_or_insert(failure);
    }
    for digits in found {
        if let Err(failure) = remove_at(&numbered_path(&base, &digits)) {
            first_failure.get_or_insert(failure);
        }
    }
    first_failure.map_or(Ok(()), Err)
}

/// Removes every `<key file>.tmp-<digits>` that is the key file of `lock` itself
/// under a second name, when the key file belongs to `user`. The key file keeps
/// its own name, and a temporary that is another file stays for the sweep of the
/// next rewrite or removal. `folder` names the profile folder in the error.
///
/// A listing that fails removes nothing or not all: the judgement of the entries,
/// which reads the folder itself, then refuses what is left.
///
/// # Errors
///
/// [`DataDirError::Sweep`] for the first temporary that cannot be removed.
#[cfg(unix)]
pub(crate) fn remove_second_names_of_key_file(
    folder: &Path,
    lock: &mut ProfileLock,
    user: u32,
) -> Result<(), DataDirError> {
    let not_named = |source| DataDirError::Read {
        path: folder.to_owned(),
        source,
    };
    let key_file = lock
        .sibling_target(SiblingFile::KeyFile)
        .into_path()
        .map_err(not_named)?;
    let base = temporary_path(&key_file).map_err(not_named)?;
    let (found, _) = list_numbered(&key_file);
    for digits in found {
        let temporary = numbered_path(&base, &digits);
        if is_second_name(&temporary, &key_file, user) {
            remove_at(&temporary).map_err(|source| DataDirError::Sweep {
                path: folder.to_owned(),
                entry: entry_name(&temporary),
                source,
            })?;
        }
    }
    Ok(())
}

/// Whether `temporary` is the regular file `key_file` of `user` under another
/// name: the same inode of the same device, no link followed.
#[cfg(unix)]
fn is_second_name(temporary: &Path, key_file: &Path, user: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    let (Ok(temporary), Ok(key_file)) = (
        fs::symlink_metadata(temporary),
        fs::symlink_metadata(key_file),
    ) else {
        return false;
    };
    key_file.is_file()
        && key_file.uid() == user
        && (temporary.dev(), temporary.ino()) == (key_file.dev(), key_file.ino())
}

/// Whether `<path>.tmp` or a `<path>.tmp-<digits>` is there, by the names the sweep
/// removes (`remove_temporaries`), ignoring ASCII case, so on a volume that tells
/// case apart it may also see a temporary of a neighbour, which the sweep leaves. A
/// link counts as itself. Reads only; no byte of a temporary is read.
///
/// # Errors
///
/// A name that cannot be read or a listing that fails, never taken for an absence. A
/// directory that is gone holds nothing.
pub fn has_temporaries(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(temporary_path(path)?) {
        Ok(_) => return Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match list_numbered(path) {
        (found, _) if !found.is_empty() => Ok(true),
        (_, Some(failure)) => Err(failure),
        (_, None) => Ok(false),
    }
}

/// The digits of every numbered temporary of `path`, and the first failure of the
/// listing: the removals come after it, because a directory changed while it is
/// read may skip entries. A directory that is gone holds nothing, so a repeated
/// removal stays a success; any other failure counts, because a listing that
/// stops early must not look like a clean directory.
fn list_numbered(path: &Path) -> (Vec<String>, Option<io::Error>) {
    let Some(file_name) = path.file_name() else {
        return (Vec::new(), None);
    };
    let entries = match fs::read_dir(directory_of(path)) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return (Vec::new(), None),
        Err(error) => return (Vec::new(), Some(error)),
    };
    let mut found = Vec::new();
    let mut first_failure = None;
    for entry in entries {
        match entry {
            Ok(entry) => {
                found.extend(numbered_digits(file_name, &entry.file_name()).map(str::to_owned));
            }
            Err(failure) => {
                first_failure.get_or_insert(failure);
            }
        }
    }
    (found, first_failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_files::{read_bounded, remove, write_atomically};
    use crate::profile_lock::ProfileLock;

    const KEY_FILE: &str = "profile.db.rootkey";
    const LOCK_SIDECAR: &str = "profile.db.lock";

    /// A temporary directory with the lock of `profile.db` in it held.
    fn locked_profile() -> (tempfile::TempDir, ProfileLock) {
        let directory = tempfile::tempdir().expect("tempdir");
        let lock = ProfileLock::acquire(&directory.path().join("profile.db")).expect("lock");
        (directory, lock)
    }

    fn plant(directory: &Path, names: &[&str]) {
        for name in names {
            pigeon_test_support::files::write(directory.join(name), b"sealed wrap").expect("plant");
        }
    }

    /// The names in `directory` that are text, sorted.
    fn listing(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .expect("list")
            .filter_map(|entry| entry.expect("entry").file_name().into_string().ok())
            .collect();
        names.sort();
        names
    }

    fn sorted<'name>(names: &[&'name str]) -> Vec<&'name str> {
        let mut names = names.to_vec();
        names.sort_unstable();
        names
    }

    #[test]
    fn each_name_the_sweep_removes_is_seen_alone_and_stays() {
        for name in [
            "profile.db.rootkey.tmp",
            "profile.db.rootkey.tmp-0",
            "profile.db.rootkey.tmp-007",
            "PROFILE.db.rootkey.TMP-12",
            "profile.db.rootkey.tmp-18446744073709551616",
        ] {
            let directory = tempfile::tempdir().expect("tempdir");
            plant(directory.path(), &[name]);

            let seen = has_temporaries(&directory.path().join(KEY_FILE)).expect("look");

            assert!(seen, "{name}");
            assert_eq!(listing(directory.path()), [name]);
        }
    }

    #[test]
    fn a_name_the_sweep_leaves_is_no_temporary() {
        let directory = tempfile::tempdir().expect("tempdir");
        plant(
            directory.path(),
            &[
                KEY_FILE,
                "profile.db.rootkey.tmp-",
                "profile.db.rootkey.tmp-1a",
                "profile.db.rootkey.tmp2",
                "profile.db.locator-10.tmp",
                "xprofile.db.rootkey.tmp-1",
            ],
        );

        assert!(!has_temporaries(&directory.path().join(KEY_FILE)).expect("look"));
        assert!(!has_temporaries(&directory.path().join("gone").join(KEY_FILE)).expect("look"));
    }

    #[test]
    fn a_folder_that_cannot_be_read_is_an_error_and_never_an_absence() {
        let directory = tempfile::tempdir().expect("tempdir");
        plant(directory.path(), &["a-file"]);

        let looked = has_temporaries(&directory.path().join("a-file").join(KEY_FILE));

        assert!(looked.is_err(), "{looked:?}");
    }

    /// The name of a file may hold 255 bytes on the volumes the product runs on. This
    /// one fits, and with `.tmp` it does not, while its folder lists without a failure.
    #[test]
    fn a_temporary_name_the_volume_refuses_is_an_error_and_never_an_absence() {
        let directory = tempfile::tempdir().expect("tempdir");
        let longest = "k".repeat(255);
        plant(directory.path(), &[&longest]);

        let looked = has_temporaries(&directory.path().join(&longest));

        assert!(looked.is_err(), "{looked:?}");
    }

    #[test]
    fn removing_a_key_file_removes_its_fixed_and_numbered_temporaries() {
        let (directory, mut lock) = locked_profile();
        plant(
            directory.path(),
            &[
                KEY_FILE,
                "profile.db.rootkey.tmp",
                "profile.db.rootkey.tmp-0",
                "profile.db.rootkey.tmp-12",
                "profile.db.rootkey.tmp-007",
                "profile.db.rootkey.tmp-18446744073709551616",
            ],
        );

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");

        assert_eq!(listing(directory.path()), [LOCK_SIDECAR]);
    }

    #[test]
    fn removing_a_locator_removes_its_temporaries_and_those_of_no_other_file() {
        let (directory, mut lock) = locked_profile();
        let others = [
            "profile.db.locator-01.tmp-3",
            "profile.db.rootkey.tmp",
            LOCK_SIDECAR,
        ];
        plant(directory.path(), &others[..2]);
        plant(
            directory.path(),
            &[
                "profile.db.locator-10",
                "profile.db.locator-10.tmp",
                "profile.db.locator-10.tmp-3",
            ],
        );

        remove(lock.sibling_target(SiblingFile::Locator(0x10))).expect("remove");

        assert_eq!(listing(directory.path()), sorted(&others));
    }

    #[test]
    fn temporaries_go_when_their_file_is_already_missing() {
        let (directory, mut lock) = locked_profile();
        plant(
            directory.path(),
            &["profile.db.rootkey.tmp", "profile.db.rootkey.tmp-3"],
        );

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");

        assert_eq!(listing(directory.path()), [LOCK_SIDECAR]);
    }

    #[test]
    fn names_that_are_not_temporaries_stay() {
        let (directory, mut lock) = locked_profile();
        let others = [
            "profile.db.rootkey.tmp-",
            "profile.db.rootkey.tmp-1a",
            "profile.db.rootkey.tmp-1.bak",
            "profile.db.rootkey.tmp-\u{0663}",
            "profile.db.rootkey.tmpx",
            "profile.db.rootkey.tmp.tmp",
            "profile.db.rootkey.tmp-3.tmp",
        ];
        plant(directory.path(), &others);
        plant(directory.path(), &[KEY_FILE]);
        #[cfg(unix)]
        let not_text = plant_a_name_that_is_not_text(directory.path());

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");

        let mut left = others.to_vec();
        left.push(LOCK_SIDECAR);
        assert_eq!(listing(directory.path()), sorted(&left));
        #[cfg(unix)]
        if let Some(not_text) = not_text {
            assert!(not_text.exists(), "an entry that is not text is skipped");
        }
    }

    /// Plants `<key file>.tmp-<0xff>`. `None` where the volume refuses a name
    /// that is not UTF-8 (APFS); the Linux volumes the tests run on accept it.
    #[cfg(unix)]
    fn plant_a_name_that_is_not_text(directory: &Path) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = directory.join(OsStr::from_bytes(b"profile.db.rootkey.tmp-\xff"));
        pigeon_test_support::files::write(&path, b"sealed wrap")
            .ok()
            .map(|()| path)
    }

    #[test]
    fn the_temporaries_of_a_neighbour_name_stay() {
        let directory = tempfile::tempdir().expect("tempdir");
        let mut lock = ProfileLock::acquire(&directory.path().join("profile")).expect("lock");
        let neighbours = [
            "profilex.rootkey.tmp-3",
            "xprofile.rootkey.tmp-3",
            "profile.rootkeyx.tmp-3",
        ];
        plant(directory.path(), &neighbours);

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");

        let mut left = neighbours.to_vec();
        left.push("profile.lock");
        assert_eq!(listing(directory.path()), sorted(&left));
    }

    #[test]
    fn a_name_in_another_ascii_case_gives_its_digits() {
        assert_eq!(
            numbered_digits(
                OsStr::new("profile.db.rootkey"),
                OsStr::new("PROFILE.DB.ROOTKEY.TMP-12")
            ),
            Some("12")
        );
        // The Kelvin sign folds to `k` in Unicode, not in ASCII.
        assert_eq!(
            numbered_digits(OsStr::new("rootkey"), OsStr::new("root\u{212A}ey.tmp-12")),
            None
        );
    }

    /// Whether `directory` is on a volume that folds ASCII case.
    fn volume_folds_case(directory: &Path) -> bool {
        let probe = directory.join("CaseProbe");
        pigeon_test_support::files::write(&probe, b"").expect("probe");
        let folds = directory.join("caseprobe").exists();
        pigeon_test_support::files::remove_file(&probe).expect("remove the probe");
        folds
    }

    #[test]
    fn another_ascii_spelling_goes_only_where_the_volume_folds_it() {
        let (directory, mut lock) = locked_profile();
        let folds = volume_folds_case(directory.path());
        let spelled = directory.path().join("Profile.db.rootkey.tmp-3");
        pigeon_test_support::files::write(&spelled, b"sealed wrap").expect("plant");

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");

        assert_eq!(spelled.exists(), !folds);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_at_a_temporary_name_goes_and_its_target_stays() {
        let (directory, mut lock) = locked_profile();
        let elsewhere = tempfile::tempdir().expect("tempdir");
        let linked = elsewhere.path().join("linked");
        pigeon_test_support::files::write(&linked, b"not ours").expect("write");
        let live = directory.path().join("profile.db.rootkey.tmp-3");
        let dangling = directory.path().join("profile.db.rootkey.tmp-4");
        pigeon_fsio::test_files::symlink(&linked, &live).expect("symlink");
        pigeon_fsio::test_files::symlink(elsewhere.path().join("missing"), &dangling)
            .expect("symlink");

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("remove");

        assert!(fs::symlink_metadata(&live).is_err());
        assert!(fs::symlink_metadata(&dangling).is_err());
        assert_eq!(fs::read(&linked).expect("read"), b"not ours");
    }

    /// 64 temporaries, with a directory, which a removal of a file cannot remove,
    /// at the first, at the last and at every 8th: the order of a listing is not
    /// known, so a removal that stopped at its first failure leaves regular files.
    #[test]
    fn a_directory_at_a_temporary_name_keeps_the_file_and_the_rest_are_tried() {
        const TEMPORARIES: u32 = 64;
        let is_directory = |number: u32| number == TEMPORARIES - 1 || number.is_multiple_of(8);
        let (directory, mut lock) = locked_profile();
        plant(directory.path(), &[KEY_FILE]);
        let path_of = |number: u32| {
            directory
                .path()
                .join(format!("profile.db.rootkey.tmp-{number}"))
        };
        for number in 0..TEMPORARIES {
            if is_directory(number) {
                pigeon_test_support::files::create_dir(path_of(number)).expect("directory");
            } else {
                pigeon_test_support::files::write(path_of(number), b"sealed wrap").expect("plant");
            }
        }

        let removal = remove(lock.sibling_target(SiblingFile::KeyFile));

        assert!(removal.is_err());
        assert!(directory.path().join(KEY_FILE).exists());
        for number in 0..TEMPORARIES {
            assert_eq!(path_of(number).exists(), is_directory(number), "{number}");
        }
    }

    /// A failure on the fixed
    /// temporary is a failure too, and the numbered ones are still tried.
    #[test]
    fn a_directory_at_the_fixed_temporary_keeps_the_file_and_the_numbered_ones_go() {
        let (directory, mut lock) = locked_profile();
        plant(directory.path(), &[KEY_FILE, "profile.db.rootkey.tmp-3"]);
        pigeon_test_support::files::create_dir(directory.path().join("profile.db.rootkey.tmp"))
            .expect("directory");

        let removal = remove(lock.sibling_target(SiblingFile::KeyFile));

        assert!(removal.is_err());
        assert!(directory.path().join(KEY_FILE).exists());
        assert!(!directory.path().join("profile.db.rootkey.tmp-3").exists());
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_keeps_the_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let (directory, mut lock) = locked_profile();
        plant(directory.path(), &[KEY_FILE]);
        pigeon_test_support::files::set_permissions(
            directory.path(),
            fs::Permissions::from_mode(0o300),
        )
        .expect("chmod");
        // Root reads a directory of any mode: then there is nothing to prove.
        let refused = fs::read_dir(directory.path()).is_err();
        let removal = refused.then(|| remove(lock.sibling_target(SiblingFile::KeyFile)));
        pigeon_test_support::files::set_permissions(
            directory.path(),
            fs::Permissions::from_mode(0o700),
        )
        .expect("chmod back");

        if let Some(removal) = removal {
            assert_eq!(
                removal.expect_err("not listed").kind(),
                io::ErrorKind::PermissionDenied
            );
            assert!(directory.path().join(KEY_FILE).exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_that_is_gone_is_not_a_failure() {
        let (directory, mut lock) = locked_profile();
        pigeon_test_support::files::remove_dir_all(directory.path()).expect("remove the directory");

        remove(lock.sibling_target(SiblingFile::KeyFile)).expect("nothing is there");
    }

    #[test]
    fn targets_without_temporaries_leave_names_like_temporaries() {
        let (directory, mut lock) = locked_profile();
        let siblings = [
            SiblingFile::Wal,
            SiblingFile::Shm,
            SiblingFile::Journal,
            SiblingFile::Staging,
            SiblingFile::StagingJournal,
        ];
        let mut left = vec![LOCK_SIDECAR.to_owned()];
        let tails = siblings.map(SiblingFile::suffix);
        for tail in std::iter::once("").chain(tails.iter().map(String::as_str)) {
            let file = format!("profile.db{tail}");
            let (fixed, numbered) = (format!("{file}.tmp"), format!("{file}.tmp-3"));
            plant(directory.path(), &[&file, &fixed, &numbered]);
            left.extend([fixed, numbered]);
        }
        left.sort();

        remove(lock.database_target()).expect("remove the database");
        for sibling in siblings {
            remove(lock.sibling_target(sibling)).expect("remove");
        }

        assert_eq!(listing(directory.path()), left);
    }

    #[test]
    fn a_rewrite_removes_a_numbered_temporary_that_holds_an_older_wrap() {
        let (directory, mut lock) = locked_profile();
        let key_file = directory.path().join(KEY_FILE);
        let link = directory.path().join("profile.db.rootkey.tmp-12");
        write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"old wrap").expect("write");
        pigeon_test_support::files::hard_link(&key_file, &link).expect("the link a crash leaves");

        write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"new wrap").expect("rewrite");

        assert!(!link.exists());
        assert_eq!(read_bounded(&key_file, 64).expect("read"), b"new wrap");
    }

    #[test]
    fn a_rewrite_that_cannot_clear_a_temporary_changes_nothing() {
        let (directory, mut lock) = locked_profile();
        let key_file = directory.path().join(KEY_FILE);
        write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"old wrap").expect("write");
        pigeon_test_support::files::create_dir(directory.path().join("profile.db.rootkey.tmp-12"))
            .expect("directory");

        let rewrite = write_atomically(lock.sibling_target(SiblingFile::KeyFile), b"new wrap");

        assert!(rewrite.is_err());
        assert_eq!(read_bounded(&key_file, 64).expect("read"), b"old wrap");
    }
}
