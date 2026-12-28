// SPDX-License-Identifier: AGPL-3.0-only
//! The one durability barrier of every profile-file write on unix (spec section
//! 3.15.7, ADR 0008 section 2.10): a move that a later step or a success report
//! relies on is on disk before it is reported. Four commits of a file, each a
//! fixed order of the steps of `BarrierSteps`: [`replace`] (`replace_through`),
//! [`move_onto`] (`move_through`), [`link_new`] (`link_through`: the first
//! directory sync makes the staging database durable before its key file can
//! exist) and [`remove_durably`] (`remove_through`); and two of a new folder:
//! [`name_folder`] (`name_folder_through`) and [`keep_folder`]. The first
//! failure stops a commit and is its result; no commit reports success before
//! its directory sync returned. `SystemBarrier` is the one real implementation; the
//! trait lets the unit tests see the order and fail each step. Every step and every
//! `*_through` is crate-private: no caller reaches a bare rename, link or
//! removal. Off unix every commit answers `io::ErrorKind::Unsupported` and
//! moves, links and removes nothing. Steps: ADR 0008 section 2.10.2.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(not(unix))]
use crate::off_unix;

/// A temporary file that one exclusive create made, owner-only, and that is
/// written and synced: the only thing [`replace`] and [`link_new`] commit.
///
/// Only [`crate::owner_only::NewFile::write_and_sync`] makes one; no `Clone`,
/// `Default` or struct literal. A commit or [`SyncedTemporary::remove`] spends
/// it; dropping it leaves the file for the sweep of the temporaries.
#[must_use]
pub struct SyncedTemporary {
    /// Where the temporary is; never printed (a path names the profile).
    path: PathBuf,
}

/// Shows no path: the path names the profile.
impl fmt::Debug for SyncedTemporary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SyncedTemporary")
            .finish_non_exhaustive()
    }
}

impl SyncedTemporary {
    /// The temporary at `path`, which the caller created exclusively, wrote and
    /// synced. Crate-private: only `NewFile::write_and_sync` calls it.
    pub(crate) fn minted(path: PathBuf) -> Self {
        Self { path }
    }

    /// Removes the temporary without committing it: the removal step alone,
    /// with no directory sync, because nothing is committed by it (the next
    /// commit's directory sync, or the sweep of the temporaries, covers it).
    ///
    /// # Errors
    ///
    /// The removal failed; [`io::ErrorKind::Unsupported`] off unix.
    pub fn remove(self) -> io::Result<()> {
        remove_uncommitted(&self.path)
    }
}

/// Replaces `path` by the complete `temporary` durably: file sync, rename,
/// directory sync.
///
/// A file sync or a rename that fails removes the temporary, best effort: it is
/// still at its name and holds nothing committed. Once the rename returned, the
/// name is free and may already be the temporary of another creator, so a
/// failed directory sync removes nothing.
///
/// # Errors
///
/// The failure of the first step that fails, never the removal's. Before the
/// rename `path` is unchanged; after it `path` holds the new bytes, but the move
/// is not proven durable. [`io::ErrorKind::Unsupported`] off unix.
pub fn replace(temporary: SyncedTemporary, path: &Path) -> io::Result<()> {
    let SyncedTemporary { path: temporary } = temporary;
    #[cfg(unix)]
    {
        replace_through(&SystemBarrier, &temporary, path)
    }
    #[cfg(not(unix))]
    {
        off_unix::replace(&temporary, path)
    }
}

/// Creates `path` from the complete `temporary` durably and never over a file
/// that is there: file sync, directory sync, hard link, removal of the
/// temporary, directory sync.
///
/// The directory sync before the link makes every entry of the directory made
/// before this create durable before `path` can exist (the staging database of
/// a creation before its key file, spec section 3.15.7). The link is the
/// commit; once it succeeded, a temporary that cannot be removed is left for the
/// next sweep and is not an error.
///
/// # Errors
///
/// The failure of the file sync or of the first directory sync (nothing
/// linked, the temporary removed), of the link ([`io::ErrorKind::AlreadyExists`]
/// when `path` exists; the temporary removed) or of the last directory sync
/// (`path` created, the create not proven durable). Needs hard links: FAT and
/// exFAT volumes fail cleanly here. [`io::ErrorKind::Unsupported`] off unix.
pub fn link_new(temporary: SyncedTemporary, path: &Path) -> io::Result<()> {
    let SyncedTemporary { path: temporary } = temporary;
    #[cfg(unix)]
    {
        link_through(&SystemBarrier, &temporary, path)
    }
    #[cfg(not(unix))]
    {
        off_unix::link(&temporary, path)
    }
}

/// Moves the complete file `from` onto `to` durably: file sync, rename,
/// directory sync, and nothing removed on a failure (`from` is no temporary of
/// this commit).
///
/// # Errors
///
/// The failure of the first step that fails. Before the rename both names are
/// unchanged; after it `to` holds the file, but the move is not proven durable.
/// [`io::ErrorKind::Unsupported`] off unix.
pub fn move_onto(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        move_through(&SystemBarrier, from, to)
    }
    #[cfg(not(unix))]
    {
        off_unix::move_onto(from, to)
    }
}

/// Gives the complete new folder `staging` its final name `folder` durably: the
/// sync of every file in it, of the folder, the rename, the sync of the
/// directory that holds it. `staging` holds files and no folder.
///
/// # Errors
///
/// The failure of the first step that fails; nothing is removed. Before the
/// rename `folder` is not there; after it `folder` is whole, but its name is not
/// proven durable. [`io::ErrorKind::Unsupported`] off unix.
pub fn name_folder(staging: &Path, folder: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let files = std::fs::read_dir(staging)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<io::Result<Vec<_>>>()?;
        name_folder_through(&SystemBarrier, &files, staging, folder)
    }
    #[cfg(not(unix))]
    {
        off_unix::move_onto(staging, folder)
    }
}

/// Makes the entry of the new folder `folder` durable: the sync of the directory
/// that holds it, so what is made in the folder later cannot outlive its name.
///
/// # Errors
///
/// The failure of the sync: the entry is not proven durable.
/// [`io::ErrorKind::Unsupported`] off unix.
pub fn keep_folder(folder: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        sync_directory_of(folder)
    }
    #[cfg(not(unix))]
    {
        off_unix::sync_directory(folder)
    }
}

/// Removes `path` durably: removal, directory sync. A file that is not there is
/// a removal that already happened (it may be repeated after a crash), so it
/// succeeds and syncs nothing.
///
/// # Errors
///
/// Any other failure of the removal (nothing removed) or the failure of the
/// directory sync (removed, the removal not proven durable).
/// [`io::ErrorKind::Unsupported`] off unix.
pub fn remove_durably(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        remove_through(&SystemBarrier, path)
    }
    #[cfg(not(unix))]
    {
        off_unix::remove_durably(path)
    }
}

/// Removes a file that no commit used (a write that failed, a new file given
/// up): the removal step alone, with no directory sync, because nothing is
/// committed by it.
pub(crate) fn remove_uncommitted(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        SystemBarrier.remove_file(path)
    }
    #[cfg(not(unix))]
    {
        off_unix::remove_uncommitted(path)
    }
}

/// The steps a commit is made of, each one system call (or one open and its
/// sync). Every step returns its own failure; the order lives in the commits.
#[cfg(unix)]
pub(crate) trait BarrierSteps {
    /// Syncs the content of the file, or the entries of the folder, at `path`.
    fn sync_file(&self, path: &Path) -> io::Result<()>;
    /// Renames `from` onto `to`, replacing a file at `to`.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Creates `to` as a second name of `from`; fails when `to` exists.
    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Removes the file at `path`.
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    /// Syncs the directory that holds `path` (the parent of the target, never the
    /// target itself).
    fn sync_directory(&self, path: &Path) -> io::Result<()>;
}

/// The steps on the real file system.
#[cfg(unix)]
pub(crate) struct SystemBarrier;

#[cfg(unix)]
impl BarrierSteps for SystemBarrier {
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        std::fs::File::open(path)?.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::hard_link(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn sync_directory(&self, path: &Path) -> io::Result<()> {
        std::fs::File::open(directory_of(path))?.sync_all()
    }
}

/// Syncs the directory that holds `path`, so the name of a file or a folder
/// created there is durable: the last step of keeping a new file at its own name
/// ([`crate::owner_only::NewFile::write_sync_and_keep`]), and [`keep_folder`].
#[cfg(unix)]
pub(crate) fn sync_directory_of(path: &Path) -> io::Result<()> {
    SystemBarrier.sync_directory(path)
}

/// The directory `path` is in, the one a commit of the barrier syncs; a bare
/// file name is in the current one. The sweep of the temporaries lists the same
/// directory, so it finds every temporary a commit of that path leaves.
#[must_use]
pub fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// [`replace`] through `steps`.
#[cfg(unix)]
pub(crate) fn replace_through(
    steps: &impl BarrierSteps,
    temporary: &Path,
    path: &Path,
) -> io::Result<()> {
    if let Err(error) = steps
        .sync_file(temporary)
        .and_then(|()| steps.rename(temporary, path))
    {
        let _ = steps.remove_file(temporary);
        return Err(error);
    }
    steps.sync_directory(path)
}

/// [`move_onto`] through `steps`.
#[cfg(unix)]
pub(crate) fn move_through(steps: &impl BarrierSteps, from: &Path, to: &Path) -> io::Result<()> {
    steps.sync_file(from)?;
    steps.rename(from, to)?;
    steps.sync_directory(to)
}

/// [`name_folder`] through `steps`, with `files` the files of `staging`.
#[cfg(unix)]
pub(crate) fn name_folder_through(
    steps: &impl BarrierSteps,
    files: &[PathBuf],
    staging: &Path,
    folder: &Path,
) -> io::Result<()> {
    for file in files {
        steps.sync_file(file)?;
    }
    steps.sync_file(staging)?;
    steps.rename(staging, folder)?;
    steps.sync_directory(folder)
}

/// [`link_new`] through `steps`.
#[cfg(unix)]
pub(crate) fn link_through(
    steps: &impl BarrierSteps,
    temporary: &Path,
    path: &Path,
) -> io::Result<()> {
    steps.sync_file(temporary)?;
    if let Err(error) = steps.sync_directory(path) {
        // Best effort: the temporary is ours and holds nothing committed.
        let _ = steps.remove_file(temporary);
        return Err(error);
    }
    let linked = steps.hard_link(temporary, path);
    // Best effort either way: after a link the committed name is `path`, and
    // after a failed one the temporary is ours and holds nothing committed.
    let _ = steps.remove_file(temporary);
    linked?;
    steps.sync_directory(path)
}

/// [`remove_durably`] through `steps`.
#[cfg(unix)]
pub(crate) fn remove_through(steps: &impl BarrierSteps, path: &Path) -> io::Result<()> {
    match steps.remove_file(path) {
        Ok(()) => steps.sync_directory(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
