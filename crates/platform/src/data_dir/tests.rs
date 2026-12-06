// SPDX-License-Identifier: AGPL-3.0-only
//! The data directory rules of spec section 4.1 against a real file system:
//! every case runs on a temporary directory under `TMPDIR` (root, sticky, so
//! the sticky branch of the ancestor rule is the one every test walks through:
//! `/tmp-tests`, the tmpfs of `./dev` that `just test` sets; the `/tmp` of the
//! container is an overlay, which the volume rule refuses), and the owner halves
//! of the rules run as another user id through `prepare_as` (no `chown` is
//! available to the test user). The volume cases use `/proc` (refused) and
//! `/dev/shm` (a tmpfs in every container, accepted) whatever `TMPDIR` is. The
//! pure judges follow at the end.

// The check runs on Linux only (spec section 4.1); `#![cfg]` here, not on the
// declaration, because clippy's `allow-unwrap-in-tests` knows `#[cfg(test)]` only.
#![cfg(target_os = "linux")]

use std::{
    fs,
    os::{fd::OwnedFd, unix::fs::MetadataExt as _},
    path::{Path, PathBuf},
};

use rustix::{fs::Mode, process::umask};

use crate::test_files;

use super::{
    DataDir, DataDirError, check, linux::EntryKind, linux::EntryRefusal, linux::LeafRefusal,
    linux::effective_user, linux::judge_ancestor, linux::judge_entry, linux::judge_leaf,
    linux::prepare_as, linux::refuse_volume_before_create,
    linux::require_entries_of_trusted_owners, prepare, private_tempdir, set_permission_bits,
};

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
    let tmp = tempfile::tempdir().unwrap();
    let error = refusal(prepare_as(tmp.path(), true, another_user()));
    assert!(matches!(error, DataDirError::NotOwned { .. }), "{error:?}");
}

#[test]
fn a_symlinked_data_dir_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    test_files::create_dir(&real).unwrap();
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
fn a_data_dir_that_is_a_file_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("file");
    test_files::write(&file, b"x").unwrap();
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
    test_files::write(&file, b"x").unwrap();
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
    let tmp = tempfile::tempdir().unwrap();
    let parent = tmp.path().join("p");
    test_files::create_dir(&parent).unwrap();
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
    test_files::create_dir(&real).unwrap();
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
    test_files::write(tmp.path().join("mailboxes.db"), b"x").unwrap();
    test_files::create_dir(tmp.path().join("sub")).unwrap();
    prepare(tmp.path()).unwrap();
}

#[test]
fn a_link_entry_is_refused_without_being_followed() {
    // `SQLite` would follow `directory.db` wherever it points (a share), so a
    // link is refused whatever its target; a dangling one shows the entry is
    // judged with `lstat` and never followed (a followed one would be a read
    // error, not a refusal of the link).
    for target in ["/nonexistent", "/proc/self/environ"] {
        let tmp = private_tempdir().unwrap();
        test_files::symlink(target, tmp.path().join("directory.db")).unwrap();
        let error = refusal(prepare(tmp.path()));
        match &error {
            DataDirError::LinkedEntry { entry, .. } => assert_eq!(entry, "directory.db"),
            other => panic!("{target}: expected a link entry, got {other:?}"),
        }
        let message = error.to_string();
        assert!(
            message.contains("directory.db, a symbolic link"),
            "{message}"
        );
        assert!(message.contains("remove the link"), "{message}");
    }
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
    require_entries_of_trusted_owners(tmp.path(), &leaf, another_user()).unwrap();
}

#[test]
fn a_file_with_a_second_name_is_refused() {
    let tmp = private_tempdir().unwrap();
    let file = tmp.path().join("mailboxes.db");
    test_files::write(&file, b"x").unwrap();
    test_files::hard_link(&file, tmp.path().join("kept-copy")).unwrap();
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
    assert!(message.contains("recreate the data directory"), "{message}");
}

#[test]
fn a_file_with_a_second_name_outside_the_data_dir_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    test_files::create_dir(&data).unwrap();
    set_mode(&data, 0o700);
    test_files::write(data.join("directory.db-wal"), b"x").unwrap();
    test_files::hard_link(data.join("directory.db-wal"), tmp.path().join("outside")).unwrap();
    let error = refusal(prepare(&data));
    match &error {
        DataDirError::HardLinked { entry, .. } => assert_eq!(entry, "directory.db-wal"),
        other => panic!("expected a hard-linked entry, got {other:?}"),
    }
}

#[test]
fn an_entry_owned_by_another_user_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    test_files::write(tmp.path().join("directory.db-wal"), b"x").unwrap();
    let leaf = open_directory(tmp.path());
    let error = require_entries_of_trusted_owners(tmp.path(), &leaf, another_user())
        .expect_err("a file of this user is foreign to another user");
    match &error {
        DataDirError::ForeignEntry { entry, .. } => assert_eq!(entry, "directory.db-wal"),
        other => panic!("expected a foreign entry, got {other:?}"),
    }
    assert!(error.to_string().contains("directory.db-wal"));
}

// ---- the volume ----

/// The text of the refusal of a type that is not on the list, which `/proc` is.
fn assert_unknown_type(error: &DataDirError, path: &Path) {
    match error {
        DataDirError::Volume { source, .. } => {
            assert_eq!(source.kind(), std::io::ErrorKind::Unsupported, "{source}");
            assert_eq!(
                source.to_string(),
                crate::key_files::volume::linux::UNKNOWN_TYPE
            );
        }
        other => panic!("expected a refused volume, got {other:?}"),
    }
    let message = error.to_string();
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(message.contains("or a tmpfs"), "{message}");
}

#[test]
fn an_existing_data_dir_on_a_volume_of_another_type_is_refused() {
    // `/proc/self/fdinfo` passes every other rule: a directory of this user
    // with mode 0500, below `/proc/<pid>` (this user, 0555) and `/proc` (root,
    // 0555), whose entries are regular files of this user with one name. So
    // only the volume rule can refuse it, at the start and in `health`.
    let path = Path::new("/proc/self/fdinfo");
    assert_unknown_type(&refusal(check(path)), path);
    assert_unknown_type(&refusal(prepare(path)), path);
}

#[test]
fn nothing_is_created_on_a_volume_of_another_type() {
    // The parent is judged before the create: without it the create in
    // `/proc/<pid>` is attempted and fails as a create error.
    let path = Path::new("/proc/self/pigeon-data");
    assert_unknown_type(&refusal(prepare(path)), path);
    assert!(!path.exists());
}

#[test]
fn the_volume_of_the_parent_is_asked_only_for_a_missing_data_dir() {
    // The image keeps `/data` on its own volume below `/`, an overlay: the
    // parent of a directory that is there is not asked, or no container would
    // start.
    let tmp = tempfile::tempdir().unwrap();
    let refused = |_: &Path| -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "refused by the test",
        ))
    };
    let existing = tmp.path();
    refuse_volume_before_create(existing, existing, Path::new("/"), refused).unwrap();
    let missing = tmp.path().join("new");
    let error = refuse_volume_before_create(&missing, &missing, tmp.path(), refused)
        .expect_err("the parent of a missing directory is asked");
    assert!(
        matches!(&error, DataDirError::Volume { path, source } if path == &missing && source.to_string() == "refused by the test"),
        "{error:?}"
    );
    let mut asked = None;
    refuse_volume_before_create(&missing, &missing, tmp.path(), |parent| {
        asked = Some(parent.to_owned());
        Ok(())
    })
    .unwrap();
    assert_eq!(asked.as_deref(), Some(tmp.path()));
}

#[test]
fn a_data_dir_on_a_tmpfs_is_accepted() {
    // `/dev/shm` is a tmpfs of root with mode 1777 in every container, whatever
    // `TMPDIR` names.
    let tmp = tempfile::tempdir_in("/dev/shm").unwrap();
    let target = tmp.path().join("new");
    let data = prepare(&target).unwrap();
    assert_eq!(data.path(), canonical(tmp.path()).join("new"));
    test_files::write(target.join("mailboxes.db"), b"x").unwrap();
    assert_eq!(check(&target).unwrap().path(), data.path());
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
/// The device of the data directory in the pure entry cases.
const DEVICE: u64 = 0x0803;

#[test]
fn judge_entry_refuses_an_owner_that_is_neither_root_nor_the_user() {
    assert_eq!(
        judge_entry(OTHER, EntryKind::Other, 1, DEVICE, DEVICE, USER),
        Err(EntryRefusal::ForeignOwner { owner: OTHER })
    );
    assert_eq!(
        judge_entry(OTHER, EntryKind::Directory, 1, DEVICE, DEVICE, USER),
        Err(EntryRefusal::ForeignOwner { owner: OTHER })
    );
}

#[test]
fn judge_entry_accepts_root_and_the_user_with_one_name() {
    assert_eq!(
        judge_entry(0, EntryKind::Other, 1, DEVICE, DEVICE, USER),
        Ok(())
    );
    assert_eq!(
        judge_entry(USER, EntryKind::Other, 1, DEVICE, DEVICE, USER),
        Ok(())
    );
}

#[test]
fn judge_entry_refuses_a_file_with_a_second_name_of_either_trusted_owner() {
    assert_eq!(
        judge_entry(USER, EntryKind::Other, 2, DEVICE, DEVICE, USER),
        Err(EntryRefusal::HardLinked { links: 2 })
    );
    assert_eq!(
        judge_entry(0, EntryKind::Other, 3, DEVICE, DEVICE, USER),
        Err(EntryRefusal::HardLinked { links: 3 })
    );
}

#[test]
fn judge_entry_refuses_an_entry_on_another_device_whatever_its_owner_and_type() {
    // A mount point: a share mounted on `directory.db` or on a folder of the
    // data directory. Root owns the root of most mounts, so the owner rule
    // alone would pass it.
    for (owner, kind) in [
        (0, EntryKind::Directory),
        (USER, EntryKind::Other),
        (USER, EntryKind::Directory),
    ] {
        assert_eq!(
            judge_entry(owner, kind, 1, DEVICE + 1, DEVICE, USER),
            Err(EntryRefusal::OtherVolume),
            "owner {owner}, {kind:?}"
        );
    }
}

#[test]
fn judge_entry_refuses_a_link_of_either_trusted_owner() {
    for owner in [0, USER] {
        assert_eq!(
            judge_entry(owner, EntryKind::Link, 1, DEVICE, DEVICE, USER),
            Err(EntryRefusal::Link),
            "owner {owner}"
        );
    }
}

#[test]
fn judge_entry_accepts_a_directory_whatever_its_link_count() {
    // A directory has one name per subdirectory plus two.
    assert_eq!(
        judge_entry(USER, EntryKind::Directory, 5, DEVICE, DEVICE, USER),
        Ok(())
    );
}

#[test]
fn judge_ancestor_accepts_root_and_the_user_and_refuses_another_owner() {
    assert!(judge_ancestor(0, 0o755, USER));
    assert!(judge_ancestor(USER, 0o755, USER));
    assert!(!judge_ancestor(OTHER, 0o755, USER));
}

#[test]
fn judge_ancestor_refuses_a_write_bit_of_the_group_or_others_unless_sticky() {
    assert!(!judge_ancestor(0, 0o775, USER));
    assert!(!judge_ancestor(0, 0o757, USER));
    assert!(judge_ancestor(0, 0o1777, USER));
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
