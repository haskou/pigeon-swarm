// SPDX-License-Identifier: AGPL-3.0-only
//! The lock of the data directory against a real file system: the order of the
//! steps, the handles in this process and in another, the sweep of the
//! temporaries of a crash, and the refusal of a link named `node.lock`.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead as _, BufReader};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use pigeon_test_support::{child_test, files};

use super::{DataDirError, DataDirLock, check_locked, locked_as, prepare_locked};
use crate::data_dir::{DataDir, private_tempdir, set_permission_bits};
use pigeon_fsio::test_files;

/// Names the data directory that the child tests lock; set only in a child.
const CHILD_DIRECTORY: &str = "PIGEON_LOCK_TEST_DIRECTORY";
/// The line the child prints once it holds the lock.
const HELD_LINE: &str = "lock held by the child";
/// A sealed key file name and the temporary a crash leaves beside it.
const KEY_FILE: &str = "identity.public.v1";
const KEY_TEMPORARY: &str = "identity.public.v1.tmp-5";

/// A private temporary directory, and the path of a data directory below it
/// that does not exist yet.
fn fresh() -> (tempfile::TempDir, PathBuf) {
    let root = private_tempdir().unwrap();
    let data = root.path().join("data");
    (root, data)
}

/// A data directory that exists, with its lock released again.
fn existing() -> (tempfile::TempDir, PathBuf) {
    let (root, data) = fresh();
    drop(prepare_locked(&data).unwrap());
    (root, data)
}

fn held(result: Result<(DataDir, DataDirLock), DataDirError>) -> (DataDir, DataDirLock) {
    result.expect("the lock is taken")
}

fn refused(result: Result<(DataDir, DataDirLock), DataDirError>) -> DataDirError {
    result.map(|_| ()).expect_err("the start is refused")
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn plant_sealed_file(directory: &Path, name: &str) -> PathBuf {
    let path = directory.join(name);
    files::write(&path, b"sealed bytes").unwrap();
    assert!(set_permission_bits(&path, 0o600).unwrap());
    path
}

// ---- what the call returns ----

#[test]
fn prepare_locked_creates_the_directory_and_the_lock_file_inside_it() {
    let (root, data) = fresh();

    let (directory, _lock) = held(prepare_locked(&data));

    let resolved = fs::canonicalize(root.path()).unwrap().join("data");
    assert_eq!(directory.path(), resolved);
    assert_eq!(fs::metadata(&resolved).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(names(&resolved), ["node.lock"]);
    let sidecar = fs::metadata(resolved.join("node.lock")).unwrap();
    assert_eq!(sidecar.mode() & 0o7777, 0o600);
    assert_eq!(sidecar.len(), 0);
}

#[test]
fn check_locked_creates_no_directory_and_no_lock_file() {
    let (_root, data) = fresh();

    let error = refused(check_locked(&data));

    assert!(matches!(error, DataDirError::Missing { .. }), "{error:?}");
    assert!(!data.exists());
}

#[test]
fn check_locked_locks_a_directory_that_exists() {
    let (_root, data) = existing();

    let (directory, _lock) = held(check_locked(&data));

    assert!(directory.path().join("node.lock").exists());
    let error = refused(prepare_locked(&data));
    assert!(matches!(error, DataDirError::Locked { .. }), "{error:?}");
}

#[test]
fn a_held_lock_shows_nothing_and_has_no_path_in_its_debug_form() {
    let (_root, data) = fresh();
    let (_directory, lock) = held(prepare_locked(&data));

    assert_eq!(format!("{lock:?}"), "DataDirLock { .. }");
}

// ---- the handles ----

#[test]
fn a_second_acquirer_in_this_process_gets_locked_naming_the_path() {
    let (_root, data) = fresh();
    let (_directory, _lock) = held(prepare_locked(&data));

    for second in [prepare_locked(&data), check_locked(&data)] {
        let error = refused(second);
        assert!(
            matches!(&error, DataDirError::Locked { path } if path == &data),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(message.contains(&data.display().to_string()), "{message}");
        assert!(message.contains("stop it"), "{message}");
    }
}

#[test]
fn the_lock_is_released_when_the_lock_is_dropped() {
    let (_root, data) = fresh();
    let first = held(prepare_locked(&data));
    drop(first);

    let (_directory, _lock) = held(prepare_locked(&data));
}

#[test]
fn the_child_side_of_the_lock_held_by_the_parent() {
    let Some(directory) = std::env::var_os(CHILD_DIRECTORY) else {
        return;
    };
    let error = refused(prepare_locked(Path::new(&directory)));
    assert!(matches!(error, DataDirError::Locked { .. }), "{error:?}");
}

#[test]
fn a_second_acquirer_in_another_process_gets_locked() {
    let (_root, data) = fresh();
    let (_directory, _lock) = held(prepare_locked(&data));

    child_test::run_child_test(
        "data_dir::locked::tests::the_child_side_of_the_lock_held_by_the_parent",
        &[(CHILD_DIRECTORY, data.as_os_str())],
        &[],
    );
}

#[test]
fn the_child_side_that_holds_the_lock_until_its_input_ends() {
    let Some(directory) = std::env::var_os(CHILD_DIRECTORY) else {
        return;
    };
    let (_directory, _lock) = held(prepare_locked(Path::new(&directory)));
    println!("{HELD_LINE}");
    let mut input = String::new();
    // Ends when the parent closes the pipe or dies.
    let _ = std::io::stdin().read_line(&mut input);
}

#[test]
fn an_acquirer_in_this_process_gets_locked_while_another_process_holds_it() {
    let (_root, data) = existing();
    let mut child = child_test::child_test_command(
        "data_dir::locked::tests::the_child_side_that_holds_the_lock_until_its_input_ends",
    )
    .env(CHILD_DIRECTORY, &data)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    let mut report = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok);
    // The harness prints the name of the test before the first output.
    let held_by_the_child = report.any(|line| line.ends_with(HELD_LINE));

    let result = prepare_locked(&data);
    drop(child.stdin.take());
    // The rest of the report is read to its end, so the child never meets a
    // closed pipe.
    report.for_each(drop);
    let status = child.wait().unwrap();

    assert!(held_by_the_child, "the child never reported its lock");
    assert!(status.success());
    let error = refused(result);
    assert!(matches!(error, DataDirError::Locked { .. }), "{error:?}");
}

#[test]
fn a_child_process_started_while_the_lock_is_held_never_inherits_it() {
    let (_root, data) = fresh();
    let (_directory, lock) = held(prepare_locked(&data));
    let mut child = files::command("sleep")
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();

    drop(lock);
    let third = prepare_locked(&data);
    child.kill().unwrap();
    child.wait().unwrap();

    assert!(
        third.is_ok(),
        "a live child kept the lock: {:?}",
        third.err()
    );
}

// ---- the lock file ----

#[test]
fn the_lock_file_is_never_truncated_or_removed() {
    let (_root, data) = fresh();
    files::create_dir(&data).unwrap();
    assert!(set_permission_bits(&data, 0o700).unwrap());
    let sidecar = data.join("node.lock");
    files::write(&sidecar, b"left by an older start").unwrap();
    assert!(set_permission_bits(&sidecar, 0o600).unwrap());

    drop(held(prepare_locked(&data)));

    assert_eq!(fs::read(&sidecar).unwrap(), b"left by an older start");
}

#[test]
fn a_link_named_node_lock_is_refused_and_its_target_is_untouched() {
    let (_root, data) = existing();
    let outside = data.parent().unwrap().join("outside");
    files::write(&outside, b"not a lock").unwrap();
    files::remove_file(data.join("node.lock")).unwrap();
    test_files::symlink(&outside, data.join("node.lock")).unwrap();

    let error = refused(prepare_locked(&data));

    assert!(matches!(error, DataDirError::Lock { .. }), "{error:?}");
    assert_eq!(fs::read(&outside).unwrap(), b"not a lock");
}

// ---- the order of the steps ----

#[test]
fn the_ancestors_are_checked_before_the_lock_file_is_made() {
    let (_root, data) = existing();
    files::remove_file(data.join("node.lock")).unwrap();
    let other_user = crate::data_dir::linux::effective_user() + 1;

    let error = refused(locked_as(&data, false, other_user));

    assert!(
        matches!(error, DataDirError::UnsafeAncestor { .. }),
        "{error:?}"
    );
    assert_eq!(names(&data), Vec::<String>::new());
}

#[test]
fn the_directory_is_judged_before_the_lock_file_is_made() {
    let (_root, data) = existing();
    files::remove_file(data.join("node.lock")).unwrap();
    assert!(set_permission_bits(&data, 0o750).unwrap());

    let error = refused(prepare_locked(&data));

    assert!(
        matches!(error, DataDirError::OpenToOthers { .. }),
        "{error:?}"
    );
    assert_eq!(names(&data), Vec::<String>::new());
}

#[test]
fn a_held_lock_refuses_the_start_before_any_sweep_or_entries_check_touches_the_directory() {
    let (_root, data) = existing();
    let (_directory, _lock) = held(check_locked(&data));
    let key = plant_sealed_file(&data, KEY_FILE);
    files::hard_link(&key, data.join(KEY_TEMPORARY)).unwrap();

    let error = refused(prepare_locked(&data));

    assert!(matches!(error, DataDirError::Locked { .. }), "{error:?}");
    assert_eq!(names(&data), [KEY_FILE, KEY_TEMPORARY, "node.lock"]);
}

// ---- the sweep of the temporaries of a crash ----

#[test]
fn a_crash_between_the_link_and_the_unlink_starts_and_leaves_one_name() {
    for check in [false, true] {
        let (_root, data) = existing();
        let key = plant_sealed_file(&data, KEY_FILE);
        files::hard_link(&key, data.join(KEY_TEMPORARY)).unwrap();
        assert_eq!(fs::metadata(&key).unwrap().nlink(), 2);

        let (_directory, _lock) = held(if check {
            check_locked(&data)
        } else {
            prepare_locked(&data)
        });

        assert_eq!(names(&data), [KEY_FILE, "node.lock"]);
        assert_eq!(fs::metadata(&key).unwrap().nlink(), 1);
        assert_eq!(fs::read(&key).unwrap(), b"sealed bytes");
    }
}

#[test]
fn the_temporaries_of_every_node_key_file_and_of_the_proof_are_removed() {
    let (_root, data) = existing();
    let hex = "ab".repeat(32);
    let temporaries = [
        "node-secret.public.v1.tmp-0".to_owned(),
        format!("identity.{hex}.v1.tmp-123"),
        "pnet.public.v1.tmp-0007".to_owned(),
        "node-proof.public.v1.tmp".to_owned(),
    ];
    for name in &temporaries {
        plant_sealed_file(&data, name);
    }
    plant_sealed_file(&data, "node-proof.public.v1");

    drop(held(prepare_locked(&data)));

    assert_eq!(names(&data), ["node-proof.public.v1", "node.lock"]);
}

/// The directory sweep leaves an entry outside the closed grammar alone; the
/// grammar itself is judged name by name in `key_files/node_key/sweep.rs`.
#[test]
fn names_outside_the_closed_grammar_are_not_swept() {
    let (_root, data) = existing();
    let kept = ["identity.public.v1.TMP-3"];
    for name in kept {
        plant_sealed_file(&data, name);
    }

    drop(held(prepare_locked(&data)));

    let mut expected: Vec<&str> = kept.to_vec();
    expected.push("node.lock");
    expected.sort_unstable();
    assert_eq!(names(&data), expected);
}

#[test]
fn a_second_name_outside_the_grammar_still_refuses_the_start() {
    let (_root, data) = existing();
    let key = plant_sealed_file(&data, KEY_FILE);
    files::hard_link(&key, data.join("identity.public.v1.backup")).unwrap();

    let error = refused(prepare_locked(&data));

    assert!(
        matches!(&error, DataDirError::HardLinked { links: 2, .. }),
        "{error:?}"
    );
    assert_eq!(fs::metadata(&key).unwrap().nlink(), 2);
}

#[test]
fn a_temporary_that_is_a_link_is_removed_and_its_target_is_kept() {
    let (root, data) = existing();
    let outside = root.path().join("outside");
    files::write(&outside, b"not ours").unwrap();
    test_files::symlink(&outside, data.join(KEY_TEMPORARY)).unwrap();

    drop(held(prepare_locked(&data)));

    assert_eq!(names(&data), ["node.lock"]);
    assert_eq!(fs::read(&outside).unwrap(), b"not ours");
}

#[test]
fn a_temporary_that_cannot_be_removed_stops_the_start_naming_it() {
    let (_root, data) = existing();
    files::create_dir(data.join("identity.public.v1.tmp-9")).unwrap();

    let error = refused(prepare_locked(&data));

    assert!(
        matches!(&error, DataDirError::Sweep { entry, .. } if entry == "identity.public.v1.tmp-9"),
        "{error:?}"
    );
    assert!(error.to_string().contains("identity.public.v1.tmp-9"));
}

#[test]
fn every_removal_of_the_sweep_is_tried_before_its_first_failure_is_reported() {
    let (_root, data) = existing();
    files::create_dir(data.join("identity.public.v1.tmp-9")).unwrap();
    plant_sealed_file(&data, "node-secret.public.v1.tmp-1");

    let error = refused(prepare_locked(&data));

    assert!(matches!(error, DataDirError::Sweep { .. }), "{error:?}");
    assert_eq!(names(&data), ["identity.public.v1.tmp-9", "node.lock"]);
}
