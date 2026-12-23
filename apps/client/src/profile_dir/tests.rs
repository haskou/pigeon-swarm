// SPDX-License-Identifier: AGPL-3.0-only
//! The wiring of the profile folder to the platform judgement. The cases of
//! the judgement itself (modes, links, ancestors, entries) are the platform's
//! (`data_dir` tests); here only what this module adds.

use std::error::Error as _;
use std::path::Path;

use pigeon_platform::data_dir::{
    DataDirError, HeldFolderError, private_tempdir, set_permission_bits,
};
use pigeon_platform::profile_lock::LockError;
use pigeon_platform::target_gate::TargetRefused;
use pigeon_test_support::files;

use super::{NotPrepared, ProfileDirError, not_prepared, prepare};

fn link(original: &Path, link: &Path) {
    let made = files::command("ln")
        .arg("-s")
        .arg(original)
        .arg(link)
        .status()
        .expect("ln starts");
    assert!(made.success(), "ln -s failed");
}

#[test]
fn the_folder_kept_is_the_one_the_parent_resolves_to() {
    let guard = private_tempdir().expect("a private folder");
    let parent = std::fs::canonicalize(guard.path()).expect("resolved");
    let real = parent.join("real");
    files::create_dir(&real).expect("real folder");
    set_permission_bits(&real, 0o700).expect("mode");
    let alias = parent.join("alias");
    link(&real, &alias);

    // A link above the folder is followed once, so every later open uses the
    // resolved name.
    let (folder, _lock) = prepare(&alias.join("profile")).expect("a folder to use");
    assert_eq!(folder, real.join("profile"));
}

#[test]
fn a_refusal_of_the_platform_is_this_error_with_the_platform_cause() {
    let guard = private_tempdir().expect("a private folder");
    let alias = guard.path().join("alias");
    link(guard.path(), &alias);

    let refusal = prepare(&alias).expect_err("a link is refused");

    let NotPrepared::Refused(error) = refusal else {
        panic!("not a refusal of the folder: {refusal:?}");
    };
    assert!(matches!(error, ProfileDirError::Folder(_)));
    assert_eq!(error.to_string(), "the profile folder was refused");
    let cause = error.source().expect("the cause of the platform");
    assert!(cause.to_string().contains("symbolic link"), "{cause}");
}

/// The answer of a platform that judges no folder.
fn unsupported() -> HeldFolderError {
    HeldFolderError::Folder(DataDirError::Unsupported {
        path: Path::new("/profile").to_owned(),
    })
}

#[test]
fn a_folder_nobody_judges_on_a_refused_target_is_the_refusal_of_the_target() {
    let typed = Path::new("/profile");

    let refusal = not_prepared(typed, unsupported(), Some(TargetRefused));

    assert!(
        matches!(
            &refusal,
            NotPrepared::NotLocked { folder, cause: LockError::TargetRefused(_) }
                if folder == typed
        ),
        "{refusal:?}"
    );
}

#[test]
fn a_folder_nobody_judges_on_an_admitted_target_is_refused_as_unjudged() {
    let refusal = not_prepared(Path::new("/profile"), unsupported(), None);

    let NotPrepared::Refused(error) = refusal else {
        panic!("not a refusal of the folder: {refusal:?}");
    };
    assert!(matches!(error, ProfileDirError::Unjudged(_)));
    assert_eq!(
        error.to_string(),
        "the profile folder cannot be judged on this platform"
    );
    assert!(error.source().is_some());
}

#[test]
fn every_other_refusal_of_the_folder_stays_one_on_either_target() {
    let path = || Path::new("/profile").to_owned();
    for target_refused in [Some(TargetRefused), None] {
        let refusals = [
            DataDirError::Symlink { path: path() },
            DataDirError::Missing { path: path() },
            DataDirError::NotOwned {
                path: path(),
                owner: 0,
                user: 1000,
            },
        ];
        for refused in refusals {
            let refusal = not_prepared(&path(), HeldFolderError::Folder(refused), target_refused);
            assert!(
                matches!(refusal, NotPrepared::Refused(ProfileDirError::Folder(_))),
                "{refusal:?} on a target refused = {target_refused:?}"
            );
        }
    }
}
