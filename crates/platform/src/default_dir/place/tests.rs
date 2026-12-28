// SPDX-License-Identifier: AGPL-3.0-only
//! The rule over given variables and homes, and the steps on the disk below a
//! temporary directory. No test reads the environment or a real home.

use std::fs;
use std::os::unix::fs::MetadataExt as _;

use pigeon_fsio::test_files::symlink;
use rustix::{fs::Mode, io::Errno, process::umask};

use super::*;
use crate::data_dir::{DataDirError, prepare, private_tempdir, set_permission_bits};

const HOME: &str = "/home/ana";

/// The rule on Linux for these values, `None` for one that is not there.
fn linux(data_home: Option<&str>, home: Option<&str>) -> Result<Place, DefaultDirError> {
    on_linux(data_home.map(OsString::from), home.map(PathBuf::from))
}

fn macos(home: Option<&str>) -> Result<Place, DefaultDirError> {
    on_macos(home.map(PathBuf::from))
}

fn relative(base: &str) -> Result<Place, DefaultDirError> {
    Err(DefaultDirError::RelativeBase {
        base: PathBuf::from(base),
    })
}

fn linux_home_place(base: &Path) -> Place {
    Place {
        base: base.to_owned(),
        parents: &[".local", "share"],
        folder: "pigeon-swarm",
    }
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

// ---- the rule on Linux ----

#[test]
fn linux_takes_xdg_data_home_and_makes_no_parent_there() {
    let expected = Place {
        base: PathBuf::from("/data"),
        parents: &[],
        folder: "pigeon-swarm",
    };
    assert_eq!(linux(Some("/data"), Some(HOME)).unwrap(), expected);
    assert_eq!(linux(Some("/data"), None).unwrap(), expected);
}

#[test]
fn linux_takes_local_share_of_the_home_when_xdg_data_home_is_unset_or_empty() {
    let expected = linux_home_place(Path::new(HOME));
    assert_eq!(linux(None, Some(HOME)).unwrap(), expected);
    assert_eq!(linux(Some(""), Some(HOME)).unwrap(), expected);
}

#[test]
fn linux_refuses_a_relative_value_and_never_falls_back_to_the_home() {
    assert_eq!(linux(Some("data"), Some(HOME)), relative("data"));
    assert_eq!(linux(Some("./data"), Some(HOME)), relative("./data"));
    assert_eq!(linux(None, Some("ana")), relative("ana"));
}

#[test]
fn linux_refuses_a_missing_or_empty_home() {
    assert_eq!(linux(None, None), Err(DefaultDirError::NoHome));
    assert_eq!(linux(None, Some("")), Err(DefaultDirError::NoHome));
}

// ---- the rule on macOS ----

#[test]
fn macos_takes_application_support_of_the_home_and_makes_no_parent() {
    assert_eq!(
        macos(Some("/Users/ana")).unwrap(),
        Place {
            base: PathBuf::from("/Users/ana/Library/Application Support"),
            parents: &[],
            folder: "Pigeon Swarm",
        }
    );
}

#[test]
fn macos_refuses_a_missing_an_empty_and_a_relative_home() {
    assert_eq!(macos(None), Err(DefaultDirError::NoHome));
    assert_eq!(macos(Some("")), Err(DefaultDirError::NoHome));
    assert_eq!(macos(Some("ana")), relative("ana"));
}

// ---- the parents on the disk ----

#[test]
fn a_missing_base_is_refused_and_not_made() {
    let tmp = private_tempdir().unwrap();
    let missing = tmp.path().join("disk");
    let base = missing.to_str().unwrap();
    let support = missing.join("Library/Application Support");
    let cases = [
        (linux(Some(base), None), &missing),
        (linux(None, Some(base)), &missing),
        (macos(Some(base)), &support),
    ];
    for (place, refused) in cases {
        assert_eq!(
            place.unwrap().with_parents_made(),
            Err(DefaultDirError::BaseUnavailable {
                base: refused.clone()
            })
        );
        assert!(!missing.exists());
    }
}

#[test]
fn a_base_that_is_a_file_is_refused() {
    let tmp = private_tempdir().unwrap();
    let base = tmp.path().join("file");
    pigeon_test_support::files::write(&base, b"").unwrap();
    assert_eq!(
        linux_home_place(&base).with_parents_made(),
        Err(DefaultDirError::BaseUnavailable { base })
    );
}

#[test]
fn missing_parents_are_made_with_mode_0700_under_any_umask_and_the_folder_is_not() {
    for mask in [0o000, 0o002, 0o277] {
        let tmp = private_tempdir().unwrap();
        // The umask is process-wide: nextest runs each test in a process of its
        // own, and it is restored before any assert.
        let previous = umask(Mode::from_raw_mode(mask));
        let folder = linux_home_place(tmp.path()).with_parents_made();
        umask(previous);
        let folder = folder.unwrap();
        assert_eq!(folder, tmp.path().join(".local/share/pigeon-swarm"));
        assert_eq!(mode_of(&tmp.path().join(".local")), 0o700);
        assert_eq!(mode_of(&tmp.path().join(".local/share")), 0o700);
        assert!(!folder.exists());
    }
}

#[test]
fn a_parent_that_exists_keeps_its_mode() {
    let tmp = private_tempdir().unwrap();
    linux_home_place(tmp.path()).with_parents_made().unwrap();
    let local = tmp.path().join(".local");
    assert!(set_permission_bits(&local, 0o755).unwrap());
    linux_home_place(tmp.path()).with_parents_made().unwrap();
    assert_eq!(mode_of(&local), 0o755);
}

#[test]
fn a_parent_that_cannot_be_made_is_refused_with_its_path_and_error_number() {
    let tmp = private_tempdir().unwrap();
    pigeon_test_support::files::write(tmp.path().join(".local"), b"").unwrap();
    assert_eq!(
        linux_home_place(tmp.path()).with_parents_made(),
        Err(DefaultDirError::ParentNotMade {
            parent: tmp.path().join(".local/share"),
            os_error: Some(Errno::NOTDIR.raw_os_error()),
        })
    );
}

// ---- the folder as `data_dir` judges it ----

/// A home whose parents are made, and its profile folder, not made yet.
fn home_with_parents() -> (tempfile::TempDir, PathBuf) {
    let tmp = private_tempdir().unwrap();
    let folder = linux_home_place(tmp.path()).with_parents_made().unwrap();
    assert_eq!(folder, tmp.path().join(".local/share/pigeon-swarm"));
    (tmp, folder)
}

#[test]
fn a_good_base_gives_a_folder_that_data_dir_makes_and_accepts() {
    let (_home, folder) = home_with_parents();
    let judged = prepare(&folder).unwrap();
    assert_eq!(judged.path(), fs::canonicalize(&folder).unwrap());
    assert_eq!(mode_of(&folder), 0o700);
}

#[test]
fn a_link_in_the_place_of_the_folder_is_refused_by_data_dir() {
    let (_home, folder) = home_with_parents();
    let elsewhere = private_tempdir().unwrap();
    symlink(elsewhere.path(), &folder).unwrap();
    let refusal = prepare(&folder).unwrap_err();
    assert!(
        matches!(refusal, DataDirError::Symlink { .. }),
        "{refusal:?}"
    );
}

#[test]
fn a_folder_open_to_others_is_refused_by_data_dir() {
    let (_home, folder) = home_with_parents();
    prepare(&folder).unwrap();
    assert!(set_permission_bits(&folder, 0o755).unwrap());
    let refusal = prepare(&folder).unwrap_err();
    assert!(
        matches!(refusal, DataDirError::OpenToOthers { mode: 0o755, .. }),
        "{refusal:?}"
    );
}

#[test]
fn a_parent_that_the_group_can_write_is_refused_by_data_dir_and_not_repaired() {
    let (home, _folder) = home_with_parents();
    let local = home.path().join(".local");
    assert!(set_permission_bits(&local, 0o775).unwrap());
    let folder = linux_home_place(home.path()).with_parents_made().unwrap();
    let refusal = prepare(&folder).unwrap_err();
    let unsafe_ancestor = fs::canonicalize(&local).unwrap();
    assert!(
        matches!(&refusal, DataDirError::UnsafeAncestor { ancestor, mode: 0o775, .. }
            if *ancestor == unsafe_ancestor),
        "{refusal:?}"
    );
    assert_eq!(mode_of(&local), 0o775);
    assert!(!folder.exists());
}
