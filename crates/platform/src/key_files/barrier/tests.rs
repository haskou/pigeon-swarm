// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the unix barrier (card PS-1319 criteria 2 and 4, holder note
//! SL-HOLD-M15-UNIX): replace, exclusive create and removal, each step seen
//! through the seam `BarrierSteps` and failed one at a time, then the product
//! steps `SystemBarrier` on the real file system, so a step whose body is
//! dropped is told apart.
//!
//! The pattern is the private `Steps` seam of `promotion.rs`: the spy touches
//! no file and returns a failure kind no real step of these tests returns.

use std::cell::RefCell;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use super::{BarrierSteps, SystemBarrier, link_through, remove_through, replace_through};
use crate::key_files::{create_new_private, read_bounded};

/// A step of the barrier, as the spy records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    SyncFile,
    Rename,
    HardLink,
    RemoveFile,
    SyncDirectory,
}

/// The kind the failing step of the spy returns.
const FAILURE: io::ErrorKind = io::ErrorKind::StorageFull;

/// Records every step with its paths; the step it is told to fails with the
/// kind it is told to.
struct Spy {
    failing: Option<(Step, io::ErrorKind)>,
    seen: RefCell<Vec<(Step, Vec<PathBuf>)>>,
}

impl Spy {
    fn passing() -> Self {
        Self::failing_with(None)
    }

    fn failing_at(step: Step) -> Self {
        Self::failing_with(Some((step, FAILURE)))
    }

    fn failing_with(failing: Option<(Step, io::ErrorKind)>) -> Self {
        Self {
            failing,
            seen: RefCell::new(Vec::new()),
        }
    }

    fn record(&self, step: Step, paths: &[&Path]) -> io::Result<()> {
        let paths = paths.iter().map(|path| path.to_path_buf()).collect();
        self.seen.borrow_mut().push((step, paths));
        match self.failing {
            Some((failing, kind)) if failing == step => Err(io::Error::from(kind)),
            _ => Ok(()),
        }
    }

    fn steps(&self) -> Vec<Step> {
        self.seen.borrow().iter().map(|(step, _)| *step).collect()
    }
}

impl BarrierSteps for Spy {
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        self.record(Step::SyncFile, &[path])
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.record(Step::Rename, &[from, to])
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.record(Step::HardLink, &[from, to])
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.record(Step::RemoveFile, &[path])
    }

    fn sync_directory(&self, path: &Path) -> io::Result<()> {
        self.record(Step::SyncDirectory, &[path])
    }
}

fn temporary() -> PathBuf {
    PathBuf::from("/profile/profile.db.rootkey.tmp-3")
}

fn key_file() -> PathBuf {
    PathBuf::from("/profile/profile.db.rootkey")
}

// ---- replace ----

#[test]
fn a_replace_syncs_the_temporary_then_renames_then_syncs_the_directory() {
    let spy = Spy::passing();

    replace_through(&spy, &temporary(), &key_file()).expect("replaced");

    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![temporary()]),
            (Step::Rename, vec![temporary(), key_file()]),
            (Step::SyncDirectory, vec![key_file()]),
        ]
    );
}

/// Each step that fails stops the replace there and its error is the result:
/// no success is reported for a move that is not durable.
#[test]
fn a_replace_whose_barrier_fails_returns_the_error_and_reports_no_success() {
    let order = [Step::SyncFile, Step::Rename, Step::SyncDirectory];
    for (index, failing) in order.into_iter().enumerate() {
        let spy = Spy::failing_at(failing);

        let error = replace_through(&spy, &temporary(), &key_file()).expect_err("the step failed");

        assert_eq!(error.kind(), FAILURE, "{failing:?}");
        assert_eq!(spy.steps(), order[..=index], "{failing:?}");
    }
}

// ---- exclusive create ----

/// The temporary is synced, linked to the key file (one winner), removed
/// (best effort), and the directory synced last, so the link and the removal
/// are both durable.
#[test]
fn an_exclusive_create_links_then_syncs_the_directory() {
    let spy = Spy::passing();

    link_through(&spy, &temporary(), &key_file()).expect("created");

    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![temporary()]),
            (Step::HardLink, vec![temporary(), key_file()]),
            (Step::RemoveFile, vec![temporary()]),
            (Step::SyncDirectory, vec![key_file()]),
        ]
    );
}

/// A temporary that is not durable is never linked.
#[test]
fn an_exclusive_create_whose_temporary_sync_fails_links_nothing() {
    let spy = Spy::failing_at(Step::SyncFile);

    let error = link_through(&spy, &temporary(), &key_file()).expect_err("the sync failed");

    assert_eq!(error.kind(), FAILURE);
    let steps = spy.steps();
    assert!(!steps.contains(&Step::HardLink), "{steps:?}");
    assert!(!steps.contains(&Step::SyncDirectory), "{steps:?}");
}

/// A link that fails (another caller won, `AlreadyExists`) removes the own
/// temporary and returns the link error, never the removal's.
#[test]
fn an_exclusive_create_whose_link_fails_removes_its_temporary_and_returns_the_link_error() {
    let spy = Spy::failing_with(Some((Step::HardLink, io::ErrorKind::AlreadyExists)));

    let error = link_through(&spy, &temporary(), &key_file()).expect_err("the link failed");

    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        spy.steps(),
        [Step::SyncFile, Step::HardLink, Step::RemoveFile]
    );
}

/// Once the link succeeded the key file is committed: a temporary that cannot
/// be removed is left for the next sweep, and the directory is still synced.
#[test]
fn an_exclusive_create_whose_temporary_cannot_be_removed_still_syncs_and_succeeds() {
    let spy = Spy::failing_at(Step::RemoveFile);

    link_through(&spy, &temporary(), &key_file()).expect("committed by the link");

    assert_eq!(
        spy.steps(),
        [
            Step::SyncFile,
            Step::HardLink,
            Step::RemoveFile,
            Step::SyncDirectory
        ]
    );
}

#[test]
fn an_exclusive_create_whose_directory_sync_fails_is_an_error() {
    let spy = Spy::failing_at(Step::SyncDirectory);

    let error = link_through(&spy, &temporary(), &key_file()).expect_err("the sync failed");

    assert_eq!(error.kind(), FAILURE);
}

// ---- removal ----

#[test]
fn a_removal_removes_then_syncs_the_directory() {
    let spy = Spy::passing();

    remove_through(&spy, &key_file()).expect("removed");

    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::RemoveFile, vec![key_file()]),
            (Step::SyncDirectory, vec![key_file()]),
        ]
    );
}

/// A missing file is a removal that already happened (ADR 0008 section 2.10:
/// it may be repeated after a crash); nothing changed, so nothing is synced.
#[test]
fn a_removal_of_a_missing_file_succeeds_and_syncs_nothing() {
    let spy = Spy::failing_with(Some((Step::RemoveFile, io::ErrorKind::NotFound)));

    remove_through(&spy, &key_file()).expect("already gone");

    assert_eq!(spy.steps(), [Step::RemoveFile]);
}

#[test]
fn a_removal_whose_barrier_fails_returns_the_error() {
    for failing in [Step::RemoveFile, Step::SyncDirectory] {
        let spy = Spy::failing_at(failing);

        let error = remove_through(&spy, &key_file()).expect_err("the step failed");

        assert_eq!(error.kind(), FAILURE, "{failing:?}");
    }
}

// ---- the product steps on the real file system ----

/// A file of `bytes` at `path`, made by the product exclusive create.
fn plant(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_new_private(path)?.write_all(bytes)
}

/// The product file sync opens the file it syncs: a sync that does nothing
/// would answer `Ok` for a file that is not there.
#[test]
fn the_system_file_sync_of_a_missing_file_fails() {
    let directory = tempfile::tempdir().expect("tempdir");

    let error = SystemBarrier
        .sync_file(&directory.path().join("missing"))
        .expect_err("nothing to sync");

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

/// The product directory sync opens the directory of the path: a sync that
/// does nothing would answer `Ok` for a directory that is not there.
#[test]
fn the_system_directory_sync_of_a_missing_directory_fails() {
    let directory = tempfile::tempdir().expect("tempdir");

    let error = SystemBarrier
        .sync_directory(&directory.path().join("missing").join("profile.db.rootkey"))
        .expect_err("no directory to sync");

    assert_eq!(error.kind(), io::ErrorKind::NotFound);
}

#[test]
fn the_system_steps_rename_link_remove_and_sync_on_the_real_file_system() {
    let directory = tempfile::tempdir().expect("tempdir");
    let first = directory.path().join("first");
    let second = directory.path().join("second");
    let third = directory.path().join("third");
    plant(&first, b"the bytes").expect("planted");

    SystemBarrier.sync_file(&first).expect("file sync");
    SystemBarrier.rename(&first, &second).expect("rename");
    assert!(std::fs::symlink_metadata(&first).is_err(), "moved away");
    assert_eq!(read_bounded(&second, 64).expect("moved"), b"the bytes");

    SystemBarrier.hard_link(&second, &third).expect("link");
    assert_eq!(read_bounded(&third, 64).expect("linked"), b"the bytes");

    SystemBarrier.remove_file(&third).expect("remove");
    assert!(std::fs::symlink_metadata(&third).is_err(), "removed");
    assert_eq!(read_bounded(&second, 64).expect("kept"), b"the bytes");

    SystemBarrier
        .sync_directory(&second)
        .expect("directory sync");
}

#[test]
fn a_replace_through_the_product_steps_leaves_the_new_bytes_and_no_temporary() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db.rootkey");
    let temporary = directory.path().join("profile.db.rootkey.tmp");
    plant(&path, b"old").expect("planted");
    plant(&temporary, b"new").expect("planted");

    replace_through(&SystemBarrier, &temporary, &path).expect("replaced");

    assert_eq!(read_bounded(&path, 64).expect("read"), b"new");
    assert!(std::fs::symlink_metadata(&temporary).is_err());
}

/// The exclusive create through the product steps: one file of the first
/// bytes, a second create refused with `AlreadyExists` and its temporary
/// removed, the first bytes kept.
#[test]
fn an_exclusive_create_through_the_product_steps_never_replaces() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("profile.db.rootkey");
    let first = directory.path().join("profile.db.rootkey.tmp-1");
    let second = directory.path().join("profile.db.rootkey.tmp-2");
    plant(&first, b"first").expect("planted");
    plant(&second, b"second").expect("planted");

    link_through(&SystemBarrier, &first, &path).expect("created");
    let error = link_through(&SystemBarrier, &second, &path).expect_err("exists");

    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(read_bounded(&path, 64).expect("read"), b"first");
    assert!(std::fs::symlink_metadata(&first).is_err());
    assert!(std::fs::symlink_metadata(&second).is_err());
}
