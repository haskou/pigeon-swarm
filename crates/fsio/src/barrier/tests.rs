// SPDX-License-Identifier: AGPL-3.0-only
//! The order of the unix barrier: replace, move, exclusive create, removal and the
//! naming of a new folder, each step seen
//! through the seam `BarrierSteps` and failed one at a time, then the product
//! steps `SystemBarrier` on the real file system, so a step whose body is
//! dropped is told apart. A replace removes its own temporary when the file
//! sync or the rename fails, and never once the rename moved it: after the
//! rename the temporary's name is free
//! and may already be another creator's.
//!
//! An exclusive create syncs the directory once more before its link: the
//! staging database of a creation
//! is on disk before the key-file name can exist, so a power loss never keeps a
//! key file whose staging entry was lost.
//!
//! The spy touches no file and returns a failure kind no real step of these
//! tests returns.
#![cfg(unix)]

use std::cell::RefCell;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use super::{
    BarrierSteps, SystemBarrier, keep_folder, link_through, move_through, name_folder,
    name_folder_through, remove_through, replace_through,
};
use crate::owner_only::create_new;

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

fn staging() -> PathBuf {
    PathBuf::from("/profile/profile.db.creating")
}

fn database() -> PathBuf {
    PathBuf::from("/profile/profile.db")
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
/// file can exist), the temporary linked to the key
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
/// (the directory sync before the link).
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

// ---- move ----

#[test]
fn a_move_syncs_the_file_then_renames_then_syncs_the_directory() {
    let spy = Spy::passing();

    move_through(&spy, &staging(), &database()).expect("moved");

    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![staging()]),
            (Step::Rename, vec![staging(), database()]),
            (Step::SyncDirectory, vec![database()]),
        ]
    );
}

/// A move removes nothing on any failure: the moved file is no temporary of
/// the commit. The first failure stops it and is its result.
#[test]
fn a_move_whose_step_fails_stops_there_and_removes_nothing() {
    for (failing, steps) in [
        (Step::SyncFile, vec![Step::SyncFile]),
        (Step::Rename, vec![Step::SyncFile, Step::Rename]),
        (
            Step::SyncDirectory,
            vec![Step::SyncFile, Step::Rename, Step::SyncDirectory],
        ),
    ] {
        let spy = Spy::failing_at(failing);

        let error = move_through(&spy, &staging(), &database()).expect_err("the step failed");

        assert_eq!(error.kind(), FAILURE, "{failing:?}");
        assert_eq!(spy.steps(), steps, "{failing:?}");
    }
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

// ---- a new folder ----

fn new_folder() -> PathBuf {
    PathBuf::from("/data/networks/.new-one")
}

fn folder() -> PathBuf {
    PathBuf::from("/data/networks/one")
}

fn files_of_the_new_folder() -> [PathBuf; 2] {
    ["directory.db", "directory.db-wal"].map(|file| new_folder().join(file))
}

#[test]
fn a_new_folder_gets_its_name_after_its_files_and_itself_are_synced() {
    let spy = Spy::passing();
    let [first, second] = files_of_the_new_folder();

    name_folder_through(&spy, &files_of_the_new_folder(), &new_folder(), &folder()).expect("named");

    assert_eq!(
        *spy.seen.borrow(),
        vec![
            (Step::SyncFile, vec![first]),
            (Step::SyncFile, vec![second]),
            (Step::SyncFile, vec![new_folder()]),
            (Step::Rename, vec![new_folder(), folder()]),
            (Step::SyncDirectory, vec![folder()]),
        ]
    );
}

/// The naming of a folder with a failure at each of its five steps: the first
/// failure stops it, is its result and removes nothing.
#[test]
fn a_new_folder_whose_step_fails_stops_there_and_removes_nothing() {
    use Step::{Rename, SyncDirectory, SyncFile};
    let all = [SyncFile, SyncFile, SyncFile, Rename, SyncDirectory];
    for (failing, passes, seen) in [
        (SyncFile, 0, 1),
        (SyncFile, 1, 2),
        (SyncFile, 2, 3),
        (Rename, 0, 4),
        (SyncDirectory, 0, 5),
    ] {
        let spy = Spy {
            passes,
            ..Spy::failing_at(failing)
        };

        let error = name_folder_through(&spy, &files_of_the_new_folder(), &new_folder(), &folder())
            .expect_err("the step failed");

        assert_eq!(error.kind(), FAILURE, "{failing:?} {passes}");
        assert_eq!(spy.steps(), all[..seen], "{failing:?} {passes}");
    }
}

// ---- the product steps on the real file system ----

#[test]
fn a_new_folder_is_moved_whole_to_its_name_on_the_real_file_system() {
    let directory = tempfile::tempdir().expect("tempdir");
    let staging = directory.path().join(".new-one");
    let named = directory.path().join("one");
    pigeon_test_support::files::create_dir(&staging).expect("a folder");
    plant(&staging.join("directory.db"), b"rows").expect("planted");

    name_folder(&staging, &named).expect("named");

    assert!(std::fs::symlink_metadata(&staging).is_err(), "moved away");
    assert_eq!(
        std::fs::read(named.join("directory.db")).expect("moved"),
        b"rows"
    );
    keep_folder(&named).expect("its entry is on the disk");
}

/// `/proc` takes no `fsync` on Linux (`EINVAL`), so an entry that is not synced is
/// told apart from one that is.
#[cfg(target_os = "linux")]
#[test]
fn the_entry_of_a_folder_is_synced_in_the_directory_that_holds_it() {
    let error = keep_folder(Path::new("/proc/one")).expect_err("no fsync on /proc");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

/// A file of `bytes` at `path`, made by the product exclusive create.
fn plant(path: &Path, bytes: &[u8]) -> io::Result<()> {
    create_new(path)?.into_file().write_all(bytes)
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

/// `/dev/null` takes no `fsync` on Linux (`EINVAL`): a step that drops the
/// sync would return `Ok` here.
#[cfg(target_os = "linux")]
#[test]
fn a_file_sync_reports_the_failure_of_the_system_call() {
    let directory = tempfile::tempdir().expect("tempdir");
    let regular = directory.path().join("regular");
    pigeon_test_support::files::write(&regular, b"x").expect("file");

    let error = SystemBarrier
        .sync_file(Path::new("/dev/null"))
        .expect_err("no fsync on /dev/null");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    SystemBarrier
        .sync_file(&regular)
        .expect("a regular file syncs");
}

/// `/proc` takes no `fsync` on Linux (`EINVAL`): the directory of `/proc/x`
/// is `/proc`.
#[cfg(target_os = "linux")]
#[test]
fn a_directory_sync_reports_the_failure_of_the_system_call() {
    let directory = tempfile::tempdir().expect("tempdir");

    let error = SystemBarrier
        .sync_directory(Path::new("/proc/x"))
        .expect_err("no fsync on /proc");

    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    SystemBarrier
        .sync_directory(&directory.path().join("x"))
        .expect("a temporary directory syncs");
}

/// The directory of a bare file name is the current one: its sync opens `.`.
#[test]
fn the_directory_of_a_bare_name_is_the_current_directory() {
    assert_eq!(super::directory_of(Path::new("profile.db")), Path::new("."));
    assert_eq!(
        super::directory_of(Path::new("/profile/profile.db")),
        Path::new("/profile")
    );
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
    assert_eq!(std::fs::read(&second).expect("moved"), b"the bytes");

    SystemBarrier.hard_link(&second, &third).expect("link");
    assert_eq!(std::fs::read(&third).expect("linked"), b"the bytes");

    SystemBarrier.remove_file(&third).expect("remove");
    assert!(std::fs::symlink_metadata(&third).is_err(), "removed");
    assert_eq!(std::fs::read(&second).expect("kept"), b"the bytes");

    SystemBarrier
        .sync_directory(&second)
        .expect("directory sync");
}

/// A rename onto a directory fails (`EISDIR`) on the real file system: the
/// directory stays and the temporary, still at its own name, is removed.
#[test]
fn a_replace_through_the_product_steps_whose_rename_fails_removes_its_temporary() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("card.bin");
    let temporary = directory.path().join("card.bin.tmp-1");
    pigeon_test_support::files::create_dir(&path).expect("a directory at the name");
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
        // The exclusive create of another caller: the name is free.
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

/// A replace whose directory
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
    assert_eq!(std::fs::read(&path).expect("read"), b"new");
    assert_eq!(
        std::fs::read(&temporary).expect("the second creator's temporary"),
        SECOND_CREATOR
    );
}
