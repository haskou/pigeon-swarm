// SPDX-License-Identifier: AGPL-3.0-only
//! The wiring of the profile folder to the platform judgement. The cases of
//! the judgement itself (modes, links, ancestors, entries) are the platform's
//! (`data_dir` tests); here only what this module adds.

use std::error::Error as _;
use std::path::Path;

use pigeon_platform::data_dir::{DataDirError, private_tempdir, set_permission_bits};
use pigeon_test_support::files;

use super::{ProfileDirError, prepare, resolved};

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
    assert_eq!(
        prepare(&alias.join("profile")).expect("a folder to use"),
        real.join("profile")
    );
}

#[test]
fn a_refusal_of_the_platform_is_this_error_with_the_platform_cause() {
    let guard = private_tempdir().expect("a private folder");
    let alias = guard.path().join("alias");
    link(guard.path(), &alias);

    let error = prepare(&alias).expect_err("a link is refused");

    assert!(matches!(error, ProfileDirError::Folder(_)));
    assert_eq!(error.to_string(), "the profile folder was refused");
    let cause = error.source().expect("the cause of the platform");
    assert!(cause.to_string().contains("symbolic link"), "{cause}");
}

#[test]
fn a_target_the_gate_refuses_goes_on_with_the_path_as_typed() {
    let typed = Path::new("/profile");
    let unsupported = DataDirError::Unsupported {
        path: typed.to_owned(),
    };

    assert_eq!(
        resolved(typed, Err(unsupported), true).expect("kept"),
        typed
    );
}

#[test]
fn a_target_the_gate_admits_never_goes_on_unjudged() {
    let typed = Path::new("/profile");
    let unsupported = DataDirError::Unsupported {
        path: typed.to_owned(),
    };

    let error = resolved(typed, Err(unsupported), false).expect_err("an unjudged folder");

    assert!(matches!(error, ProfileDirError::Unjudged(_)));
    assert_eq!(
        error.to_string(),
        "the profile folder cannot be judged on this platform"
    );
    assert!(error.source().is_some());
}

#[test]
fn every_other_refusal_of_the_platform_ends_the_start_on_either_target() {
    let typed = Path::new("/profile");
    for target_refused in [true, false] {
        let refusals = [
            DataDirError::Symlink {
                path: typed.to_owned(),
            },
            DataDirError::Missing {
                path: typed.to_owned(),
            },
            DataDirError::NotOwned {
                path: typed.to_owned(),
                owner: 0,
                user: 1000,
            },
        ];
        for refused in refusals {
            assert!(
                matches!(
                    resolved(typed, Err(refused), target_refused),
                    Err(ProfileDirError::Folder(_))
                ),
                "the refusal was taken on a target refused = {target_refused}"
            );
        }
    }
}
