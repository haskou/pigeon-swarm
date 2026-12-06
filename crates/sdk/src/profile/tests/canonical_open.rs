// SPDX-License-Identifier: AGPL-3.0-only
//! The database is opened at the canonical path the profile lock judged
//! (`KeyFiles::open_database`), never at the spelling the caller gave: an
//! unlock and a creation whose profile directory is replaced after the lock was
//! taken, and before the database is opened, are refused. The replacement holds
//! a copy of every file, so an open at the spelled path would succeed: only the
//! check of the directory the lock judged refuses it.

use std::sync::atomic::{AtomicBool, Ordering};

use pigeon_platform::key_files::StagingPromotion;
use pigeon_store::error::StoreError;

use super::*;
use crate::error::StoreCause;

/// Moves `directory` aside and puts a new directory of the same name in its
/// place, holding a copy of every file of the old one: the same names, other
/// inodes, the directory the lock judged no longer at its path.
fn replace_with_a_copy(directory: &Path) {
    let aside = directory.with_extension("aside");
    test_files::rename(directory, &aside).unwrap();
    test_files::create_dir(directory).unwrap();
    for entry in std::fs::read_dir(&aside).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            test_files::copy(entry.path(), directory.join(entry.file_name())).unwrap();
        }
    }
}

/// Replaces the profile directory once, at the first call of the method it
/// waits on: after the unlock's password check (`restrict_to_owner`, before the
/// database is opened) or after the commit of a creation (`promote_staging`,
/// before the database is opened).
struct ReplacesTheDirectory {
    directory: PathBuf,
    done: AtomicBool,
}

impl ReplacesTheDirectory {
    fn of(directory: &Path) -> Self {
        Self {
            directory: directory.to_owned(),
            done: AtomicBool::new(false),
        }
    }

    fn replace_once(&self) {
        if !self.done.swap(true, Ordering::SeqCst) {
            replace_with_a_copy(&self.directory);
        }
    }
}

/// Waits on the restriction of an unlock.
struct AtTheUnlock(ReplacesTheDirectory);

impl FileOverrides for AtTheUnlock {
    fn restrict_to_owner(&self, path: &Path) -> io::Result<()> {
        self.0.replace_once();
        PlatformFiles.restrict_to_owner(path)
    }
}

/// Waits on the commit of a creation.
struct AtTheCommit(ReplacesTheDirectory);

impl FileOverrides for AtTheCommit {
    fn promote_staging(&self, promotion: StagingPromotion<'_>) -> io::Result<()> {
        PlatformFiles.promote_staging(promotion)?;
        self.0.replace_once();
        Ok(())
    }
}

/// Whether `opened` is the refusal of a directory replaced after the lock.
fn is_replaced_directory(opened: &Result<Profile, ProfileError>) -> bool {
    matches!(
        opened,
        Err(ProfileError::Store(StoreCause(StoreError::Io(
            io::ErrorKind::PermissionDenied
        ))))
    )
}

/// A directory below the temporary directory, so that it can be replaced.
fn profile_directory(root: &tempfile::TempDir) -> PathBuf {
    let directory = root.path().join("profile");
    test_files::create_dir(&directory).unwrap();
    directory
}

#[test]
fn an_unlock_whose_directory_was_replaced_after_the_lock_opens_no_database() {
    let root = tempfile::tempdir().unwrap();
    let directory = profile_directory(&root);
    let path = directory.join("profile.db");
    drop(Profile::open_or_create(&path, PASSWORD.as_bytes(), SEED).unwrap());
    let control = Forwarding(AtTheUnlock(ReplacesTheDirectory::of(&directory)));
    control.0.0.done.store(true, Ordering::SeqCst);
    drop(open_with(&path, &control, &quiet_environment()).expect("control: no replacement"));

    let files = Forwarding(AtTheUnlock(ReplacesTheDirectory::of(&directory)));
    let opened = open_with(&path, &files, &quiet_environment());

    assert!(
        files.0.0.done.load(Ordering::SeqCst),
        "the directory was replaced"
    );
    assert!(is_replaced_directory(&opened), "{:?}", opened.err());
}

#[test]
fn a_creation_whose_directory_was_replaced_after_the_lock_opens_no_database() {
    let root = tempfile::tempdir().unwrap();
    let directory = profile_directory(&root);
    let path = directory.join("profile.db");

    let files = Forwarding(AtTheCommit(ReplacesTheDirectory::of(&directory)));
    let opened = open_with(&path, &files, &quiet_environment());

    assert!(
        files.0.0.done.load(Ordering::SeqCst),
        "the directory was replaced"
    );
    assert!(
        directory.join("profile.db").is_file(),
        "control: the copy holds the database an open at the spelling would find"
    );
    assert!(is_replaced_directory(&opened), "{:?}", opened.err());
}
