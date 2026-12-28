// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory rules of spec section 4.1 against a real file system:
//! every case runs on a temporary directory of the test host (`/tmp` on Linux,
//! root and sticky, so the sticky branch of the ancestor rule is walked there;
//! the per-user temporary folder on macOS, or `/private/tmp` there for the cases
//! that run as another user), and the owner halves of the rules
//! run as another user id through `prepare_as` (no `chown` is available to the
//! test user). The pure judges follow at the end.

// The check runs on unix (Linux and macOS); `#![cfg]` here, not on the
// declaration, because clippy's `allow-unwrap-in-tests` knows `#[cfg(test)]` only.
#![cfg(unix)]

use std::{
    fs,
    os::{fd::OwnedFd, unix::fs::MetadataExt as _},
    path::{Path, PathBuf},
};

use rustix::{fs::Mode, process::umask};

use pigeon_fsio::test_files;
use pigeon_test_support::files;

use super::{
    DataDir, DataDirError, check, keep_new_folder, name_complete_folder, prepare, private_tempdir,
    set_permission_bits, unix::EntryRefusal, unix::LeafRefusal, unix::judge_entry,
    unix::judge_leaf, unix::prepare_as, unix::require_entries_of_trusted_owners,
};
use crate::{AclRefusal, place_check::effective_user};

/// The permission, set-id and sticky bits of `path`.
fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

fn set_mode(path: &Path, mode: u32) {
    assert!(set_permission_bits(path, mode).unwrap());
}

/// The id of a user that is not the one running the test. The owner rules treat
/// root as trusted, so a test that relies on being a different user from every
/// owner needs a runner that is not root.
fn another_user() -> u32 {
    let user = effective_user();
    assert_ne!(
        user, 0,
        "this test needs a runner that is not root: root is a trusted owner"
    );
    user + 1
}

/// A temporary directory whose ancestors pass the ancestor rule for any user
/// id, so a test that runs the rules as another user meets the rule it aims at
/// first. The default temporary folder of macOS sits under `/var/folders/..`,
/// owned by the user running the test, which the ancestor rule refuses for
/// another user; `/private/tmp` there is root's and sticky, as `/tmp` is on
/// Linux.
fn tempdir_under_root_ancestors() -> tempfile::TempDir {
    let directory = if cfg!(target_os = "macos") {
        tempfile::tempdir_in("/private/tmp")
    } else {
        tempfile::tempdir()
    };
    directory.unwrap()
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap()
}

fn refusal(result: Result<DataDir, DataDirError>) -> DataDirError {
    result.expect_err("the data directory must be refused")
}

// ---- creating ----

#[test]
fn a_missing_data_dir_is_created_with_mode_0700() {
    let tmp = tempfile::tempdir().unwrap();
    let data = prepare(&tmp.path().join("new")).unwrap();
    assert_eq!(mode_of(data.path()), 0o700);
    assert_eq!(data.path(), canonical(tmp.path()).join("new"));
}

#[test]
fn a_created_data_dir_is_0700_under_umask_0277() {
    // The tempdir comes first: under the new umask it would be created 0500.
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("new");
    // The umask is process-wide. Safe here because nextest runs every test in
    // its own process; it is restored before any assert.
    let previous = umask(Mode::from_raw_mode(0o277));
    let result = prepare(&target);
    umask(previous);
    let data = result.unwrap();
    assert_eq!(mode_of(data.path()), 0o700);
}

#[test]
fn an_existing_0700_data_dir_is_accepted() {
    let tmp = private_tempdir().unwrap();
    let data = prepare(tmp.path()).unwrap();
    assert_eq!(data.path(), canonical(tmp.path()));
    assert_eq!(mode_of(tmp.path()), 0o700);
}

// ---- the mode of an existing directory ----

fn assert_open_to_others(mode: u32, shown: &str) {
    let tmp = tempfile::tempdir().unwrap();
    set_mode(tmp.path(), mode);
    let error = refusal(prepare(tmp.path()));
    assert!(
        matches!(error, DataDirError::OpenToOthers { mode: found, .. } if found == mode),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(
        message.contains(&tmp.path().display().to_string()),
        "{message}"
    );
    assert!(message.contains(shown), "{message}");
    assert_eq!(
        mode_of(tmp.path()),
        mode,
        "an existing directory is never chmoded"
    );
}

#[test]
fn a_group_writable_data_dir_is_refused() {
    assert_open_to_others(0o720, "0720");
}

#[test]
fn a_world_writable_data_dir_is_refused() {
    assert_open_to_others(0o702, "0702");
}

#[test]
fn a_group_readable_data_dir_is_refused() {
    assert_open_to_others(0o740, "0740");
}

#[test]
fn a_world_enterable_data_dir_is_refused() {
    assert_open_to_others(0o701, "0701");
}

// ---- owner, type, links ----

#[test]
fn a_data_dir_owned_by_another_user_is_refused() {
    let tmp = tempdir_under_root_ancestors();
    let error = refusal(prepare_as(tmp.path(), true, another_user()));
    assert!(matches!(error, DataDirError::NotOwned { .. }), "{error:?}");
}

#[test]
fn a_symlinked_data_dir_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    files::create_dir(&real).unwrap();
    set_mode(&real, 0o700);
    test_files::symlink(&real, tmp.path().join("link")).unwrap();
    let error = refusal(prepare(&tmp.path().join("link")));
    assert!(matches!(error, DataDirError::Symlink { .. }), "{error:?}");
    assert_eq!(
        fs::read_dir(&real).unwrap().count(),
        0,
        "nothing was created"
    );
}

#[test]
fn a_dangling_link_as_the_data_dir_is_refused_and_its_target_is_not_made() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("nowhere");
    test_files::symlink(&missing, tmp.path().join("link")).unwrap();
    let error = refusal(prepare(&tmp.path().join("link")));
    assert!(matches!(error, DataDirError::Symlink { .. }), "{error:?}");
    assert!(!missing.exists(), "nothing was created through the link");
}

#[test]
fn a_data_dir_that_is_a_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    files::write(&file, b"x").unwrap();
    let error = refusal(prepare(&file));
    assert!(
        matches!(error, DataDirError::NotADirectory { .. }),
        "{error:?}"
    );
}

#[test]
fn a_data_dir_that_is_an_unreadable_file_is_not_a_directory() {
    // Only `O_DIRECTORY` makes the kernel answer `ENOTDIR` before the permission
    // check: without it this open fails with `EACCES` and the error is `Open`.
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    files::write(&file, b"x").unwrap();
    set_mode(&file, 0o000);
    let error = refusal(prepare(&file));
    assert!(
        matches!(error, DataDirError::NotADirectory { .. }),
        "{error:?}"
    );
}

#[test]
fn a_missing_parent_is_refused_and_nothing_is_created() {
    let tmp = tempfile::tempdir().unwrap();
    let error = refusal(prepare(&tmp.path().join("a/b")));
    assert!(
        matches!(error, DataDirError::ParentMissing { .. }),
        "{error:?}"
    );
    assert!(!tmp.path().join("a").exists());
}

#[test]
fn a_data_dir_that_cannot_be_created_is_a_create_error() {
    // Root ignores the mode of the parent, so the creation would succeed.
    assert_ne!(
        effective_user(),
        0,
        "this test needs a runner that is not root: root can write to a 0500 parent"
    );
    let tmp = tempfile::tempdir().unwrap();
    set_mode(tmp.path(), 0o500);
    let target = tmp.path().join("data");
    let result = prepare(&target);
    // Restored before any assertion, so a failure cannot leave the tempdir stuck.
    set_mode(tmp.path(), 0o700);
    match refusal(result) {
        DataDirError::Create { source, .. } => {
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected a create error, got {other:?}"),
    }
    assert!(!target.exists());
}

// ---- the ancestors ----

/// A directory `parent` of mode `mode` inside a fresh tempdir, and the data
/// directory path below it.
fn below_parent_of_mode(mode: u32) -> (tempfile::TempDir, PathBuf) {
    let tmp = tempdir_under_root_ancestors();
    let parent = tmp.path().join("p");
    files::create_dir(&parent).unwrap();
    set_mode(&parent, mode);
    let target = parent.join("d");
    (tmp, target)
}

fn assert_unsafe_ancestor(mode: u32, shown: &str) {
    let (tmp, target) = below_parent_of_mode(mode);
    let error = refusal(prepare(&target));
    match &error {
        DataDirError::UnsafeAncestor {
            ancestor,
            mode: found,
            ..
        } => {
            assert_eq!(ancestor, &canonical(tmp.path()).join("p"));
            assert_eq!(*found, mode, "the error holds the mode of the ancestor");
        }
        other => panic!("expected an unsafe ancestor, got {other:?}"),
    }
    let message = error.to_string();
    assert!(
        message.contains(&format!("mode {shown}")),
        "the message shows the mode of the ancestor: {message}"
    );
    assert!(
        !target.exists(),
        "nothing is created inside an unsafe parent"
    );
}

#[test]
fn a_data_dir_under_a_group_writable_parent_is_refused() {
    assert_unsafe_ancestor(0o770, "0770");
}

#[test]
fn a_data_dir_under_a_world_writable_parent_is_refused() {
    assert_unsafe_ancestor(0o707, "0707");
}

#[test]
fn a_data_dir_under_a_sticky_world_writable_parent_is_accepted() {
    let (_tmp, target) = below_parent_of_mode(0o1777);
    let data = prepare(&target).unwrap();
    assert_eq!(mode_of(data.path()), 0o700);
}

#[test]
fn a_data_dir_under_a_readable_parent_is_accepted() {
    let (_tmp, target) = below_parent_of_mode(0o755);
    let data = prepare(&target).unwrap();
    assert_eq!(mode_of(data.path()), 0o700);
}

#[test]
fn an_ancestor_owned_by_another_user_is_refused() {
    let (_tmp, target) = below_parent_of_mode(0o700);
    let error = refusal(prepare_as(&target, true, another_user()));
    assert!(
        matches!(error, DataDirError::UnsafeAncestor { .. }),
        "{error:?}"
    );
    assert!(!target.exists());
}

#[test]
fn a_parent_reached_through_a_symlink_is_resolved() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    files::create_dir(&real).unwrap();
    set_mode(&real, 0o700);
    test_files::symlink(&real, tmp.path().join("l")).unwrap();
    let data = prepare(&tmp.path().join("l/d")).unwrap();
    assert_eq!(data.path(), canonical(tmp.path()).join("real/d"));
    assert_eq!(mode_of(data.path()), 0o700);
}

// ---- entries ----

#[test]
fn entries_owned_by_the_node_user_are_accepted() {
    let tmp = private_tempdir().unwrap();
    files::write(tmp.path().join("mailboxes.db"), b"x").unwrap();
    files::create_dir(tmp.path().join("sub")).unwrap();
    test_files::symlink("/nonexistent", tmp.path().join("dangling")).unwrap();
    prepare(tmp.path()).unwrap();
}

/// The directory opened the way the node opens it, for the entry checks.
fn open_directory(path: &Path) -> OwnedFd {
    test_files::rustix_open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY,
        Mode::empty(),
    )
    .unwrap()
}

#[test]
fn an_empty_data_dir_has_no_entry_to_judge() {
    // Every entry the read returns is "." or "..": a skip that wrongly judged
    // them would refuse the directory for the owner of "." and "..".
    let tmp = private_tempdir().unwrap();
    let leaf = open_directory(tmp.path());
    require_entries_of_trusted_owners(tmp.path(), tmp.path(), &leaf, another_user()).unwrap();
}

#[test]
fn a_file_with_a_second_name_is_refused() {
    let tmp = private_tempdir().unwrap();
    let file = tmp.path().join("mailboxes.db");
    files::write(&file, b"x").unwrap();
    files::hard_link(&file, tmp.path().join("kept-copy")).unwrap();
    let error = refusal(prepare(tmp.path()));
    match &error {
        DataDirError::HardLinked { entry, links, .. } => {
            assert!(entry == "mailboxes.db" || entry == "kept-copy", "{entry}");
            assert_eq!(*links, 2);
        }
        other => panic!("expected a hard-linked entry, got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains("2 hard links"), "{message}");
    assert!(
        message.contains("this program, a copy or backup program, or a person"),
        "{message}"
    );
    assert!(
        message.contains("find the other name before you remove one"),
        "{message}"
    );
    assert!(!message.contains("another user"), "{message}");
}

#[test]
fn a_file_with_a_second_name_outside_the_data_dir_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    files::create_dir(&data).unwrap();
    set_mode(&data, 0o700);
    files::write(data.join("directory.db-wal"), b"x").unwrap();
    files::hard_link(data.join("directory.db-wal"), tmp.path().join("outside")).unwrap();
    let error = refusal(prepare(&data));
    match &error {
        DataDirError::HardLinked { entry, .. } => assert_eq!(entry, "directory.db-wal"),
        other => panic!("expected a hard-linked entry, got {other:?}"),
    }
}

#[test]
fn an_entry_owned_by_another_user_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    files::write(tmp.path().join("directory.db-wal"), b"x").unwrap();
    let leaf = open_directory(tmp.path());
    let error = require_entries_of_trusted_owners(tmp.path(), tmp.path(), &leaf, another_user())
        .expect_err("a file of this user is foreign to another user");
    match &error {
        DataDirError::ForeignEntry { entry, .. } => assert_eq!(entry, "directory.db-wal"),
        other => panic!("expected a foreign entry, got {other:?}"),
    }
    assert!(error.to_string().contains("directory.db-wal"));
}

// ---- check and names ----

#[test]
fn check_does_not_create_a_missing_data_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("new");
    assert!(check(&target).is_err());
    assert!(!target.exists());
}

#[test]
fn check_on_a_missing_data_dir_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let error = refusal(check(&tmp.path().join("new")));
    assert!(matches!(error, DataDirError::Missing { .. }), "{error:?}");
}

#[test]
fn check_accepts_an_existing_0700_data_dir_and_refuses_a_loose_one() {
    let tmp = private_tempdir().unwrap();
    assert_eq!(check(tmp.path()).unwrap().path(), canonical(tmp.path()));
    set_mode(tmp.path(), 0o750);
    let error = refusal(check(tmp.path()));
    assert!(
        matches!(error, DataDirError::OpenToOthers { .. }),
        "{error:?}"
    );
}

#[test]
fn a_path_without_a_final_name_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    for path in [PathBuf::from("/"), tmp.path().join("..")] {
        let error = refusal(prepare(&path));
        assert!(
            matches!(error, DataDirError::NoName { .. }),
            "{path:?}: {error:?}"
        );
    }
}

// ---- the pure judges ----

const USER: u32 = 1000;
const OTHER: u32 = 1234;

#[test]
fn judge_entry_refuses_an_owner_that_is_neither_root_nor_the_user() {
    assert_eq!(
        judge_entry(OTHER, false, 1, USER),
        Err(EntryRefusal::ForeignOwner { owner: OTHER })
    );
    assert_eq!(
        judge_entry(OTHER, true, 1, USER),
        Err(EntryRefusal::ForeignOwner { owner: OTHER })
    );
}

#[test]
fn judge_entry_accepts_root_and_the_user_with_one_name() {
    assert_eq!(judge_entry(0, false, 1, USER), Ok(()));
    assert_eq!(judge_entry(USER, false, 1, USER), Ok(()));
}

#[test]
fn judge_entry_refuses_a_file_with_a_second_name_of_either_trusted_owner() {
    assert_eq!(
        judge_entry(USER, false, 2, USER),
        Err(EntryRefusal::HardLinked { links: 2 })
    );
    assert_eq!(
        judge_entry(0, false, 3, USER),
        Err(EntryRefusal::HardLinked { links: 3 })
    );
}

#[test]
fn judge_entry_accepts_a_directory_whatever_its_link_count() {
    // A directory has one name per subdirectory plus two.
    assert_eq!(judge_entry(USER, true, 5, USER), Ok(()));
}

#[test]
fn judge_leaf_refuses_another_owner_whatever_the_mode() {
    assert_eq!(
        judge_leaf(OTHER, 0o700, true, USER),
        Err(LeafRefusal::NotOwned { owner: OTHER })
    );
}

#[test]
fn judge_leaf_refuses_a_loose_mode_of_the_owner() {
    assert_eq!(
        judge_leaf(USER, 0o720, true, USER),
        Err(LeafRefusal::OpenToOthers { mode: 0o720 })
    );
}

#[test]
fn judge_leaf_refuses_what_is_not_a_directory_and_accepts_an_owner_only_directory() {
    assert_eq!(
        judge_leaf(USER, 0o700, false, USER),
        Err(LeafRefusal::NotADirectory)
    );
    assert_eq!(judge_leaf(USER, 0o700, true, USER), Ok(()));
}

// ---- the texts of a refused access list ----

/// The refusal texts for the access list of the directory itself, of a folder above it and of an
/// entry in it, each with the object it is about.
fn access_list_refusals(reason: AclRefusal) -> [(&'static str, String); 3] {
    ["/srv/pigeon/data", "/srv", "/srv/pigeon/data/node.addr"].map(|object| {
        let error = DataDirError::ExtendedAcl {
            path: PathBuf::from("/srv/pigeon/data"),
            object: PathBuf::from(object),
            reason,
        };
        (object, error.to_string())
    })
}

#[test]
fn an_access_list_that_grants_access_is_told_with_the_object_that_has_it() {
    for (object, shown) in access_list_refusals(AclRefusal::GrantsAccess) {
        assert_eq!(
            shown,
            format!(
                "data directory /srv/pigeon/data: {object} has an access list (extended ACL) that \
                 may give access to others, whatever its mode says; use a private folder of your \
                 own, or ask the administrator of this computer"
            )
        );
    }
}

#[test]
fn an_access_list_that_cannot_be_read_is_told_with_the_object_that_has_it() {
    for (object, shown) in access_list_refusals(AclRefusal::Unreadable) {
        assert_eq!(
            shown,
            format!(
                "data directory /srv/pigeon/data: the access list (extended ACL) of {object} \
                 could not be read, so nothing shows that others have no access; use a private \
                 folder of your own, or ask the administrator of this computer"
            )
        );
    }
}

#[test]
fn a_complete_new_folder_moves_whole_to_its_name_and_its_entry_is_kept() {
    let root = private_tempdir().unwrap();
    let (staging, folder) = (root.path().join(".new"), root.path().join("named"));
    prepare(&staging).unwrap();
    files::write(staging.join("file"), b"content").unwrap();

    name_complete_folder(&staging, &folder).unwrap();
    keep_new_folder(&folder).unwrap();

    assert!(!staging.exists());
    assert_eq!(fs::read(folder.join("file")).unwrap(), b"content");
}

#[test]
fn a_new_folder_that_is_not_there_is_an_error_and_never_a_success() {
    let root = private_tempdir().unwrap();
    let missing = root.path().join("missing");
    assert!(name_complete_folder(&missing, &root.path().join("named")).is_err());
    assert!(keep_new_folder(&missing.join("folder")).is_err());
}
