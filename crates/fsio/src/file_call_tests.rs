// SPDX-License-Identifier: AGPL-3.0-only
//! What the purpose types promise beyond what the compiler shows (spec section
//! 3.15.7; ADR 0008 section 2.10): an exclusive create never touches a file
//! that is there, every created file and directory is owner-only, a commit
//! leaves no temporary, the lock sidecar is never truncated and locks once, and
//! no `Debug` form names a path (a path names the profile).
// Every call reads or sets unix permission bits.
#![cfg(unix)]

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::barrier::{link_new, move_onto, remove_durably, replace};
use crate::clock::system_time;
use crate::lock::{TryLockError, lock_path, open_lock_sidecar};
use crate::owner_only::{create_new, restrict_directory_to_owner, restrict_to_owner};
use pigeon_test_support::files;

/// The permission bits of `path`.
fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

/// The names in `directory`, sorted.
fn names_in(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("read_dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[test]
fn a_new_file_is_owner_only() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    let _file = create_new(&path).expect("create");
    assert_eq!(mode_of(&path), 0o600);
}

#[test]
fn a_new_file_refuses_a_name_that_exists_and_leaves_its_bytes() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db");
    files::write(&path, b"someone else's").expect("plant");
    let refused = create_new(&path).map(|_| ()).expect_err("an existing name");
    assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).expect("read"), b"someone else's");
}

#[test]
fn a_discarded_new_file_is_removed_and_a_kept_one_stays() {
    let directory = tempfile::tempdir().expect("tempdir");
    let discarded = directory.path().join("discarded.db");
    let kept = directory.path().join("kept.db");
    create_new(&discarded)
        .expect("create")
        .discard()
        .expect("discard");
    drop(create_new(&kept).expect("create").into_file());
    assert_eq!(names_in(directory.path()), ["kept.db"]);
}

#[test]
fn a_replace_puts_the_synced_bytes_at_the_target_owner_only_and_leaves_no_temporary() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_file = directory.path().join("profile.db.rootkey");
    files::write(&key_file, b"old wrap").expect("plant");
    let temporary = create_new(&directory.path().join("profile.db.rootkey.tmp"))
        .expect("create")
        .write_and_sync(b"new wrap")
        .expect("write");
    replace(temporary, &key_file).expect("replace");
    assert_eq!(fs::read(&key_file).expect("read"), b"new wrap");
    assert_eq!(mode_of(&key_file), 0o600);
    assert_eq!(names_in(directory.path()), ["profile.db.rootkey"]);
}

#[test]
fn a_link_new_creates_the_target_and_removes_the_temporary() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_file = directory.path().join("profile.db.rootkey");
    let temporary = create_new(&directory.path().join("profile.db.rootkey.tmp-0"))
        .expect("create")
        .write_and_sync(b"wrap")
        .expect("write");
    link_new(temporary, &key_file).expect("link");
    assert_eq!(fs::read(&key_file).expect("read"), b"wrap");
    assert_eq!(names_in(directory.path()), ["profile.db.rootkey"]);
}

#[test]
fn a_link_new_refuses_a_target_that_exists_and_leaves_its_bytes_and_no_temporary() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_file = directory.path().join("profile.db.rootkey");
    files::write(&key_file, b"first creator").expect("plant");
    let temporary = create_new(&directory.path().join("profile.db.rootkey.tmp-1"))
        .expect("create")
        .write_and_sync(b"second creator")
        .expect("write");
    let refused = link_new(temporary, &key_file).expect_err("an existing target");
    assert_eq!(refused.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&key_file).expect("read"), b"first creator");
    assert_eq!(names_in(directory.path()), ["profile.db.rootkey"]);
}

#[test]
fn a_removed_synced_temporary_is_gone() {
    let directory = tempfile::tempdir().expect("tempdir");
    create_new(&directory.path().join("notes.tmp-2"))
        .expect("create")
        .write_and_sync(b"notes")
        .expect("write")
        .remove()
        .expect("remove");
    assert_eq!(names_in(directory.path()), Vec::<String>::new());
}

#[test]
fn a_move_onto_replaces_the_target_and_a_durable_removal_removes_it() {
    let directory = tempfile::tempdir().expect("tempdir");
    let staging = directory.path().join("profile.db.creating");
    let database = directory.path().join("profile.db");
    files::write(&staging, b"staged").expect("plant");
    files::write(&database, b"old").expect("plant");
    move_onto(&staging, &database).expect("move");
    assert_eq!(fs::read(&database).expect("read"), b"staged");
    assert_eq!(names_in(directory.path()), ["profile.db"]);
    remove_durably(&database).expect("remove");
    assert_eq!(names_in(directory.path()), Vec::<String>::new());
}

#[test]
fn restricting_a_file_or_a_directory_leaves_only_the_owner_bits() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_file = directory.path().join("profile.db.rootkey");
    files::write(&key_file, b"wrap").expect("plant");
    files::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).expect("widen");
    files::set_permissions(directory.path(), fs::Permissions::from_mode(0o755)).expect("widen");
    restrict_to_owner(&key_file).expect("restrict the file");
    assert!(restrict_directory_to_owner(directory.path()).expect("restrict the directory"));
    assert_eq!(mode_of(&key_file), 0o600);
    assert_eq!(mode_of(directory.path()), 0o700);
}

#[test]
fn the_lock_sidecar_is_named_after_the_database_and_owner_only() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    let _sidecar = open_lock_sidecar(&database).expect("open");
    assert_eq!(
        lock_path(&database),
        directory.path().join("profile.db.lock")
    );
    assert_eq!(names_in(directory.path()), ["profile.db.lock"]);
    assert_eq!(mode_of(&lock_path(&database)), 0o600);
}

#[test]
fn the_lock_sidecar_is_never_truncated() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    files::write(lock_path(&database), b"left by an older open").expect("plant");
    let _held = open_lock_sidecar(&database)
        .expect("open")
        .try_lock()
        .map_err(|_| "lock")
        .expect("lock");
    assert_eq!(
        fs::read(lock_path(&database)).expect("read"),
        b"left by an older open"
    );
}

#[test]
fn a_second_lock_of_one_database_is_refused_until_the_first_is_dropped() {
    let directory = tempfile::tempdir().expect("tempdir");
    let database = directory.path().join("profile.db");
    let first = open_lock_sidecar(&database).expect("open").try_lock();
    assert!(first.is_ok());
    let second = open_lock_sidecar(&database).expect("open").try_lock();
    assert!(matches!(second, Err(TryLockError::AlreadyHeld)));
    drop(first);
    let third = open_lock_sidecar(&database).expect("open").try_lock();
    assert!(third.is_ok());
}

mod data_dir_lock {
    use super::*;
    use crate::lock::open_data_dir_lock;

    /// Makes `link` a symbolic link to `original` (the `ln` tool: this crate
    /// may not call the `symlink` function).
    fn symlink(original: &Path, link: &Path) {
        let status = files::command("ln")
            .arg("-s")
            .arg(original)
            .arg(link)
            .status()
            .expect("ln");
        assert!(status.success());
    }

    #[test]
    fn the_data_dir_lock_is_node_lock_inside_the_directory_and_owner_only() {
        let directory = tempfile::tempdir().expect("tempdir");
        let _sidecar = open_data_dir_lock(directory.path()).expect("open");
        assert_eq!(names_in(directory.path()), ["node.lock"]);
        assert_eq!(mode_of(&directory.path().join("node.lock")), 0o600);
    }

    #[test]
    fn the_data_dir_lock_is_never_truncated() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("node.lock");
        files::write(&path, b"left by an older open").expect("plant");
        let _held = open_data_dir_lock(directory.path())
            .expect("open")
            .try_lock()
            .map_err(|_| "lock")
            .expect("lock");
        assert_eq!(fs::read(&path).expect("read"), b"left by an older open");
    }

    #[test]
    fn a_link_named_node_lock_is_refused_and_its_target_is_untouched() {
        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("elsewhere");
        files::write(&target, b"not a lock").expect("plant");
        symlink(&target, &directory.path().join("node.lock"));
        let refused = open_data_dir_lock(directory.path()).map(|_| ());
        assert_eq!(
            refused.expect_err("a link").raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error())
        );
        assert_eq!(fs::read(&target).expect("read"), b"not a lock");
    }

    #[test]
    fn a_dangling_link_named_node_lock_is_refused_and_creates_nothing_through_it() {
        let directory = tempfile::tempdir().expect("tempdir");
        let target = directory.path().join("elsewhere");
        symlink(&target, &directory.path().join("node.lock"));
        let refused = open_data_dir_lock(directory.path()).map(|_| ());
        assert_eq!(
            refused.expect_err("a link").raw_os_error(),
            Some(rustix::io::Errno::LOOP.raw_os_error())
        );
        assert!(!target.exists());
    }

    #[test]
    fn a_second_lock_of_one_data_directory_is_refused_until_the_first_is_dropped() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first = open_data_dir_lock(directory.path())
            .expect("open")
            .try_lock();
        assert!(first.is_ok());
        let second = open_data_dir_lock(directory.path())
            .expect("open")
            .try_lock();
        assert!(matches!(second, Err(TryLockError::AlreadyHeld)));
        drop(first);
        let third = open_data_dir_lock(directory.path())
            .expect("open")
            .try_lock();
        assert!(third.is_ok());
    }

    #[test]
    fn the_data_dir_lock_is_not_the_lock_of_a_database_of_the_same_directory() {
        let directory = tempfile::tempdir().expect("tempdir");
        let database = directory.path().join("profile.db");
        let first = open_data_dir_lock(directory.path())
            .expect("open")
            .try_lock();
        let other = open_lock_sidecar(&database).expect("open").try_lock();
        assert!(first.is_ok() && other.is_ok());
    }

    #[test]
    fn a_missing_directory_is_an_error_and_nothing_is_created() {
        let directory = tempfile::tempdir().expect("tempdir");
        let missing = directory.path().join("missing");
        let refused = open_data_dir_lock(&missing).map(|_| ());
        assert_eq!(
            refused.expect_err("no directory").raw_os_error(),
            Some(rustix::io::Errno::NOENT.raw_os_error())
        );
        assert!(!missing.exists());
    }
}

#[cfg(target_os = "linux")]
mod keep_a_new_file {
    use super::*;

    #[test]
    fn a_kept_file_holds_the_bytes_with_mode_0600_and_leaves_nothing_else() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("operator.key");
        create_new(&path)
            .expect("create")
            .write_sync_and_keep(b"key bytes")
            .expect("keep");
        assert_eq!(fs::read(&path).expect("read"), b"key bytes");
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(names_in(directory.path()), ["operator.key"]);
    }

    #[test]
    fn a_kept_file_has_mode_0600_under_any_umask() {
        use rustix::fs::Mode;
        use rustix::process::umask;
        for mask in [0o000, 0o077, 0o277] {
            let directory = tempfile::tempdir().expect("tempdir");
            let path = directory.path().join("operator.key");
            // The umask is process-wide. Safe here because nextest runs every
            // test in its own process; it is restored before any assert.
            let previous = umask(Mode::from_raw_mode(mask));
            let created = create_new(&path);
            umask(previous);
            let kept = created.expect("create").write_sync_and_keep(b"key bytes");
            kept.expect("keep");
            assert_eq!(mode_of(&path), 0o600, "umask {mask:o}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_synced_into_its_directory_is_removed_again() {
        let directory = tempfile::tempdir().expect("tempdir");
        let inner = directory.path().join("inner");
        files::create_dir(&inner).expect("plant");
        let path = inner.join("operator.key");
        // Write and search, no read: the create works and the open of the
        // directory for its sync is refused.
        files::set_permissions(&inner, fs::Permissions::from_mode(0o300)).expect("chmod");
        let created = create_new(&path).expect("create");
        let kept = created.write_sync_and_keep(b"key bytes");
        files::set_permissions(&inner, fs::Permissions::from_mode(0o700)).expect("chmod back");
        let error = kept.expect_err("the directory cannot be opened for its sync");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(names_in(&inner), Vec::<String>::new());
    }
}

#[test]
fn the_debug_forms_name_no_path() {
    let directory = tempfile::tempdir().expect("tempdir");
    let shown = directory
        .path()
        .file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned();
    let new_file = create_new(&directory.path().join("profile.db")).expect("create");
    let new_file_form = format!("{new_file:?}");
    let temporary = new_file.write_and_sync(b"bytes").expect("write");
    let temporary_form = format!("{temporary:?}");
    let sidecar = open_lock_sidecar(&directory.path().join("profile.db")).expect("open");
    let sidecar_form = format!("{sidecar:?}");
    let held = sidecar.try_lock().map_err(|_| "lock").expect("lock");
    let held_form = format!("{held:?}");
    for form in [&new_file_form, &temporary_form, &sidecar_form, &held_form] {
        assert!(!form.contains(&shown), "{form}");
        assert!(!form.contains("profile.db"), "{form}");
    }
    assert_eq!(new_file_form, "NewFile { .. }");
    assert_eq!(temporary_form, "SyncedTemporary { .. }");
    assert_eq!(sidecar_form, "LockSidecar { .. }");
    assert_eq!(held_form, "HeldSidecar { .. }");
}

#[test]
fn the_system_time_is_the_wall_clock_of_this_century() {
    let since_epoch = system_time()
        .duration_since(UNIX_EPOCH)
        .expect("after the epoch");
    assert!(
        since_epoch > Duration::from_secs(1_700_000_000),
        "{since_epoch:?}"
    );
    assert!(system_time() < SystemTime::UNIX_EPOCH + Duration::from_hours(1_139_568));
}

mod data_dir {
    use super::{io, mode_of};
    use crate::data_dir::{create_private_dir, open_dir_nofollow, restrict_created_dir};
    use pigeon_test_support::files;
    use std::fs::{File, Permissions};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::Path;

    /// The inode of the directory at `path`.
    fn inode_of(path: &Path) -> u64 {
        std::fs::symlink_metadata(path).expect("metadata").ino()
    }

    #[test]
    fn a_created_data_directory_is_owner_only_after_its_restriction() {
        let parent = tempfile::tempdir().expect("tempdir");
        let resolved = parent.path().join("data");
        let created = create_private_dir(&resolved)
            .expect("create")
            .expect("a new directory");
        assert_eq!(format!("{created:?}"), "CreatedDir { .. }");
        // A mode other than the one of the create (as a `umask` of `0277` leaves
        // it), so the restriction is seen to set the bits.
        files::set_permissions(&resolved, Permissions::from_mode(0o500)).expect("narrow");
        let leaf = File::from(restrict_created_dir(created).expect("restrict"));
        assert_eq!(mode_of(&resolved), 0o700);
        assert_eq!(leaf.metadata().expect("fstat").ino(), inode_of(&resolved));
    }

    #[test]
    fn the_restriction_sets_the_mode_of_the_created_directory_and_not_of_its_path() {
        let parent = tempfile::tempdir().expect("tempdir");
        let resolved = parent.path().join("data");
        let moved = parent.path().join("moved");
        let created = create_private_dir(&resolved)
            .expect("create")
            .expect("a new directory");
        files::set_permissions(&resolved, Permissions::from_mode(0o500)).expect("narrow");
        // Another directory takes the path after the create.
        files::rename(&resolved, &moved).expect("move away");
        files::create_dir(&resolved).expect("plant");
        files::set_permissions(&resolved, Permissions::from_mode(0o500)).expect("narrow");
        restrict_created_dir(created).expect("restrict");
        assert_eq!(mode_of(&moved), 0o700);
        assert_eq!(mode_of(&resolved), 0o500);
    }

    #[test]
    fn a_create_under_a_missing_parent_is_an_error_and_mints_no_token() {
        let parent = tempfile::tempdir().expect("tempdir");
        let error = create_private_dir(&parent.path().join("missing/data")).expect_err("no parent");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_existing_directory_mints_no_created_token_and_keeps_its_mode() {
        let parent = tempfile::tempdir().expect("tempdir");
        let resolved = parent.path().join("data");
        files::create_dir(&resolved).expect("plant");
        let before = mode_of(&resolved);
        assert!(create_private_dir(&resolved).expect("look").is_none());
        assert_eq!(mode_of(&resolved), before);
    }

    #[test]
    fn the_directory_opener_refuses_a_regular_file_and_a_missing_path() {
        let parent = tempfile::tempdir().expect("tempdir");
        let file = parent.path().join("data");
        files::write(&file, b"not a directory").expect("plant");
        let not_a_directory = open_dir_nofollow(&file).expect_err("a file");
        assert_eq!(
            not_a_directory.raw_os_error(),
            Some(rustix::io::Errno::NOTDIR.raw_os_error()),
            "ENOTDIR: {not_a_directory}"
        );
        let missing = open_dir_nofollow(&parent.path().join("missing")).expect_err("missing");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }
}
