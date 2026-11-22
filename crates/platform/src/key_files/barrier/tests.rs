// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the unix barrier (card PS-1319 criteria 2 and 4, holder note
//! SL-HOLD-M15-UNIX): replace, exclusive create and removal, each step seen
//! through the seam `BarrierSteps` and failed one at a time, then the product
//! steps `SystemBarrier` on the real file system, so a step whose body is
//! dropped is told apart. A replace removes its own temporary when the file
//! sync or the rename fails, and never once the rename moved it (card PS-1489,
//! holder note HOLDER PS-1489): after the rename the temporary's name is free
//! and may already be another creator's.
//!
//! An exclusive create syncs the directory once more before its link (card
//! PS-1490, holder note SL-HOLD-PS1490 R5): the staging database of a creation
//! is on disk before the key-file name can exist, so a power loss never keeps a
//! key file whose staging entry was lost.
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

/// Records every step with its paths; each step it is told to fails with the
/// kind it is told to, once the first `passes` calls of that step passed.
struct Spy {
    failing: Vec<(Step, io::ErrorKind)>,
    passes: usize,
    seen: RefCell<Vec<(Step, Vec<PathBuf>)>>,
}

impl Spy {
    fn passing() -> Self {
        Self::failing_with(&[])
    }

    fn failing_at(step: Step) -> Self {
        Self::failing_with(&[(step, FAILURE)])
    }

    /// Fails `step` from its second call on: the first call passes.
    fn failing_after_the_first(step: Step) -> Self {
        Self {
            passes: 1,
            ..Self::failing_at(step)
        }
    }

    fn failing_with(failing: &[(Step, io::ErrorKind)]) -> Self {
        Self {
            failing: failing.to_vec(),
            passes: 0,
            seen: RefCell::new(Vec::new()),
        }
    }

    fn record(&self, step: Step, paths: &[&Path]) -> io::Result<()> {
        let paths = paths.iter().map(|path| path.to_path_buf()).collect();
        let earlier = self
            .seen
            .borrow()
            .iter()
            .filter(|(seen, _)| *seen == step)
            .count();
        self.seen.borrow_mut().push((step, paths));
        match self.failing.iter().find(|(failing, _)| *failing == step) {
            Some(&(_, kind)) if earlier >= self.passes => Err(io::Error::from(kind)),
            Some(_) | None => Ok(()),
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

/// A temporary that is not durable is never renamed: the replace stops, its
/// error is the result, and the temporary, still its own, is removed.
#[test]
fn a_replace_whose_file_sync_fails_renames_nothing_and_removes_its_temporary() {
    let spy = Spy::failing_at(Step::SyncFile);

    let error = replace_through(&spy, &temporary(), &key_file()).expect_err("the sync failed");

    assert_eq!(error.kind(), FAILURE);
    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![temporary()]),
            (Step::RemoveFile, vec![temporary()]),
        ]
    );
}

/// A rename that fails leaves the file unchanged and the temporary at its
/// own name: the temporary is removed, no directory is synced, and the
/// rename's error is the result.
#[test]
fn a_replace_whose_rename_fails_removes_its_temporary_and_syncs_no_directory() {
    let spy = Spy::failing_at(Step::Rename);

    let error = replace_through(&spy, &temporary(), &key_file()).expect_err("the rename failed");

    assert_eq!(error.kind(), FAILURE);
    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![temporary()]),
            (Step::Rename, vec![temporary(), key_file()]),
            (Step::RemoveFile, vec![temporary()]),
        ]
    );
}

/// Once the rename succeeded the temporary's name is no longer the replace's
/// own (another creator may hold it already): a directory sync that fails is
/// the result, and nothing is removed.
#[test]
fn a_replace_whose_directory_sync_fails_after_the_rename_removes_nothing() {
    let spy = Spy::failing_at(Step::SyncDirectory);

    let error = replace_through(&spy, &temporary(), &key_file()).expect_err("the sync failed");

    assert_eq!(error.kind(), FAILURE);
    assert_eq!(
        spy.steps(),
        [Step::SyncFile, Step::Rename, Step::SyncDirectory]
    );
}

/// The removal of the temporary is best effort: a removal that fails too
/// never replaces the error of the step that failed.
#[test]
fn a_replace_whose_temporary_cannot_be_removed_returns_the_error_of_the_failed_step() {
    for failing in [Step::SyncFile, Step::Rename] {
        let spy = Spy::failing_with(&[
            (failing, FAILURE),
            (Step::RemoveFile, io::ErrorKind::PermissionDenied),
        ]);

        let error = replace_through(&spy, &temporary(), &key_file()).expect_err("the step failed");

        assert_eq!(error.kind(), FAILURE, "{failing:?}");
        let steps = spy.steps();
        assert_eq!(steps.last(), Some(&Step::RemoveFile), "{failing:?}");
        assert!(!steps.contains(&Step::SyncDirectory), "{failing:?}");
    }
}

// ---- exclusive create ----

/// The temporary is synced, the directory synced (every entry made before it,
/// the staging database of a creation among them, is on disk before the key
/// file can exist; holder SL-HOLD-PS1490 R5), the temporary linked to the key
/// file (one winner), removed (best effort), and the directory synced last, so
/// the link and the removal are both durable.
#[test]
fn a_create_new_syncs_the_directory_before_its_link() {
    let spy = Spy::passing();

    link_through(&spy, &temporary(), &key_file()).expect("created");

    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![temporary()]),
            (Step::SyncDirectory, vec![key_file()]),
            (Step::HardLink, vec![temporary(), key_file()]),
            (Step::RemoveFile, vec![temporary()]),
            (Step::SyncDirectory, vec![key_file()]),
        ]
    );
}

/// A directory that could not be synced before the link links nothing: the
/// key-file name never exists beside a staging entry that may be lost. The
/// temporary, still its own, is removed, and the sync error is the result
/// (holder SL-HOLD-PS1490 R5).
#[test]
fn a_create_new_whose_first_directory_sync_fails_links_nothing() {
    let spy = Spy::failing_at(Step::SyncDirectory);

    let result = link_through(&spy, &temporary(), &key_file());

    assert_eq!(result.map_err(|error| error.kind()), Err(FAILURE));
    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![temporary()]),
            (Step::SyncDirectory, vec![key_file()]),
            (Step::RemoveFile, vec![temporary()]),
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
    let spy = Spy::failing_with(&[(Step::HardLink, io::ErrorKind::AlreadyExists)]);

    let error = link_through(&spy, &temporary(), &key_file()).expect_err("the link failed");

    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(
        spy.steps(),
        [
            Step::SyncFile,
            Step::SyncDirectory,
            Step::HardLink,
            Step::RemoveFile
        ]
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
            Step::SyncDirectory,
            Step::HardLink,
            Step::RemoveFile,
            Step::SyncDirectory
        ]
    );
}

/// The directory sync after the link fails: the key file is created, the
/// create is not proven durable, and the failure is the result.
#[test]
fn an_exclusive_create_whose_directory_sync_fails_is_an_error() {
    let spy = Spy::failing_after_the_first(Step::SyncDirectory);

    let result = link_through(&spy, &temporary(), &key_file());

    assert_eq!(result.map_err(|error| error.kind()), Err(FAILURE));
    assert_eq!(
        spy.steps(),
        [
            Step::SyncFile,
            Step::SyncDirectory,
            Step::HardLink,
            Step::RemoveFile,
            Step::SyncDirectory
        ]
    );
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
    let spy = Spy::failing_with(&[(Step::RemoveFile, io::ErrorKind::NotFound)]);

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

/// A rename onto a directory fails (`EISDIR`) on the real file system: the
/// directory stays and the temporary, still at its own name, is removed.
#[test]
fn a_replace_through_the_product_steps_whose_rename_fails_removes_its_temporary() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("card.bin");
    let temporary = directory.path().join("card.bin.tmp-1");
    crate::test_files::create_dir(&path).expect("a directory at the name");
    plant(&temporary, b"new").expect("planted");

    let error = replace_through(&SystemBarrier, &temporary, &path).expect_err("onto a directory");

    assert_eq!(error.kind(), io::ErrorKind::IsADirectory);
    assert!(std::fs::symlink_metadata(&path).expect("kept").is_dir());
    assert!(std::fs::symlink_metadata(&temporary).is_err(), "removed");
}

/// The product steps, except that a second creator takes the temporary's name
/// the moment the rename freed it, and the directory sync then fails.
struct SecondCreatorAfterRename;

/// The bytes of the second creator's temporary.
const SECOND_CREATOR: &[u8] = b"the temporary of a second creator";

impl BarrierSteps for SecondCreatorAfterRename {
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        SystemBarrier.sync_file(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        SystemBarrier.rename(from, to)?;
        // The exclusive create of `write_unique_temporary`: the name is free.
        plant(from, SECOND_CREATOR)
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        SystemBarrier.hard_link(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        SystemBarrier.remove_file(path)
    }

    fn sync_directory(&self, _path: &Path) -> io::Result<()> {
        Err(io::Error::from(FAILURE))
    }
}

/// Finding F1 of the PS-1319 review (card PS-1489): a replace whose directory
/// sync fails after the rename returns that failure, the file holds the new
/// bytes, and a temporary that a second creator made at the freed name is
/// neither removed nor changed.
#[test]
fn a_replace_whose_directory_sync_fails_keeps_a_second_creators_temporary_of_the_same_name() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("card.bin");
    let temporary = directory.path().join("card.bin.tmp-1");
    plant(&path, b"old").expect("planted");
    plant(&temporary, b"new").expect("planted");

    let error = replace_through(&SecondCreatorAfterRename, &temporary, &path)
        .expect_err("the directory sync failed");

    assert_eq!(error.kind(), FAILURE);
    assert_eq!(read_bounded(&path, 64).expect("read"), b"new");
    assert_eq!(
        read_bounded(&temporary, 64).expect("the second creator's temporary"),
        SECOND_CREATOR
    );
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
