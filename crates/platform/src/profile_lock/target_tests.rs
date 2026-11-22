// SPDX-License-Identifier: AGPL-3.0-only
//! The target refusal at the profile lock (card PS-1469, holder note
//! SL-HOLD-M15-UNIX): a refused target gets [`LockError::TargetRefused`]
//! before the database path is looked at, before the sidecar is created and
//! before any lock is tried.
//!
//! The refusal is driven through the seam `ProfileLock::acquire_after`, which
//! takes the clearance [`ProfileLock::acquire`] reads from
//! `target_gate::clear_this_build`; a refused clearance is the unit value
//! `Err(TargetRefused)`, so every case runs natively on Linux.

use std::path::{Path, PathBuf};

use super::{LockError, ProfileLock};
use crate::target_gate::TargetRefused;

/// The entries of `directory`, so a test can show that a refusal made none.
fn entries_of(directory: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("list")
        .map(|entry| entry.expect("entry").path())
        .collect();
    entries.sort();
    entries
}

fn is_the_target_refusal(result: &Result<ProfileLock, LockError>) -> bool {
    matches!(result, Err(LockError::TargetRefused(TargetRefused)))
}

#[test]
fn a_refused_target_takes_no_lock_and_creates_no_sidecar() {
    let directory = tempfile::tempdir().expect("tempdir");

    let refused =
        ProfileLock::acquire_after(Err(TargetRefused), &directory.path().join("profile.db"));

    assert!(is_the_target_refusal(&refused), "{refused:?}");
    assert_eq!(entries_of(directory.path()), Vec::<PathBuf>::new());
}

/// Each path below makes the lock fail its own way once the path is looked at
/// (a missing parent, a reserved name, no file name); a refused target answers
/// the target refusal for all of them, so the refusal comes first.
#[test]
fn a_refused_target_is_refused_before_the_path_is_looked_at() {
    let directory = tempfile::tempdir().expect("tempdir");
    for path in [
        directory.path().join("missing").join("profile.db"),
        directory.path().join("profile.db.rootkey"),
        directory.path().join("profile.db.lock"),
        PathBuf::from("/"),
    ] {
        let refused = ProfileLock::acquire_after(Err(TargetRefused), &path);

        assert!(
            is_the_target_refusal(&refused),
            "{}: {refused:?}",
            path.display()
        );
    }
    assert_eq!(entries_of(directory.path()), Vec::<PathBuf>::new());
}

/// A dangling link would be refused as `InvalidInput` after the path is looked
/// at; a refused target answers the target refusal and follows nothing.
#[cfg(unix)]
#[test]
fn a_refused_target_follows_no_link() {
    let directory = tempfile::tempdir().expect("tempdir");
    let link = directory.path().join("link.db");
    crate::test_files::symlink("profile.db", &link).expect("symlink");

    let refused = ProfileLock::acquire_after(Err(TargetRefused), &link);

    assert!(is_the_target_refusal(&refused), "{refused:?}");
    assert_eq!(entries_of(directory.path()), vec![link]);
}

/// The refusal comes before the lock is tried: a lock another handle holds
/// would be `AlreadyHeld`, and the refused target never gets that far.
#[test]
fn a_refused_target_is_refused_even_while_another_handle_holds_the_lock() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    let _held = ProfileLock::acquire(&database).expect("the first lock");

    let refused = ProfileLock::acquire_after(Err(TargetRefused), &database);

    assert!(is_the_target_refusal(&refused), "{refused:?}");
}

/// The clearance of this build takes the lock as before the refusal existed:
/// one holder, a second open refused, the sidecar beside the database.
#[cfg(target_os = "linux")]
#[test]
fn a_cleared_target_takes_the_lock_as_before() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");

    let _lock = ProfileLock::acquire_after(crate::target_gate::clear_this_build(), &database)
        .expect("the lock of a cleared target");

    assert!(matches!(
        ProfileLock::acquire(&database),
        Err(LockError::AlreadyHeld)
    ));
    assert!(directory.path().join("profile.db.lock").exists());
}

/// The lock refusal prints the one line of the target refusal: no path.
#[test]
fn the_lock_refusal_prints_the_line_of_the_target_refusal() {
    assert_eq!(
        LockError::TargetRefused(TargetRefused).to_string(),
        TargetRefused.to_string()
    );
}
