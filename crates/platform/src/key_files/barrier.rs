// SPDX-License-Identifier: AGPL-3.0-only
//! The one durability barrier of every profile-file write on unix (spec section
//! 3.15.7, ADR 0008 section 2.10): a move that a later step or a success report
//! relies on is on disk before it is reported.
//!
//! Four commits, each a fixed order of the steps of [`BarrierSteps`]:
//!
//! - [`replace_through`]: sync the complete temporary file, rename it over the
//!   file, sync the directory; a file sync or a rename that fails removes the
//!   temporary (best effort: the name is still the commit's own), and once the
//!   rename returned nothing is removed, since the name may by then be another
//!   creator's;
//! - [`move_through`]: the same three steps with no removal, for a file that is
//!   no temporary of the commit (the staging database, which a failure before
//!   the rename leaves where it was);
//! - [`link_through`]: sync the temporary file, sync the directory, hard-link
//!   the temporary to the file (an exclusive create: a file that is there is
//!   never replaced), remove the temporary (best effort, the link is the commit),
//!   sync the directory. The first directory sync makes every entry made before
//!   the create durable before the new name can exist: the staging database of a
//!   creation is on disk before its key file (spec section 3.15.7, "Order"), so a
//!   power loss never keeps a key file whose staging database was lost;
//! - [`remove_through`]: remove the file, sync the directory; a file that is
//!   already gone is a removal that already happened and syncs nothing.
//!
//! The first failure stops a commit and is its result: no failure is dropped, and
//! no commit reports success before its directory sync returned. The directory
//! sync is what makes a rename, a link or a removal survive a power loss; the file
//! sync before it makes the bytes the new name points at durable.
//!
//! [`SystemBarrier`] is the one implementation of the steps on the real file
//! system; the trait is the seam through which the unit tests see the order and
//! fail each step. The raw rename, hard link and removal of `std::fs` are banned
//! in this crate by its lint configuration; their one allowed call each is here, with a
//! reviewed `expect` listed in `tools/guards/keylint/suppression-sites.txt`. The
//! product forms [`replace`], [`link`], [`remove_durably`] and
//! [`remove_temporary`] are what the rest of the crate calls; off unix the module
//! `off_unix` answers under the same names.

use std::fs::{self, File};
use std::io;
use std::path::Path;

use super::temporaries::directory_of;

/// The steps a commit is made of, each one system call (or one open and its
/// sync). Every step returns its own failure; the order lives in the commits.
pub(super) trait BarrierSteps {
    /// Syncs the content of the file at `path`.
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
pub(super) struct SystemBarrier;

impl BarrierSteps for SystemBarrier {
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one rename of the crate: only the commits of this barrier call this step"
        )]
        let renamed = fs::rename(from, to);
        renamed
    }

    fn hard_link(&self, from: &Path, to: &Path) -> io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one hard link of the crate: only the exclusive create of this barrier calls this step"
        )]
        let linked = fs::hard_link(from, to);
        linked
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one product removal of a file of the crate: only the commits of this barrier and the removal of a temporary call this step"
        )]
        let removed = fs::remove_file(path);
        removed
    }

    fn sync_directory(&self, path: &Path) -> io::Result<()> {
        File::open(directory_of(path))?.sync_all()
    }
}

/// Replaces `path` by the complete `temporary` durably: file sync, rename,
/// directory sync.
///
/// A file sync or a rename that fails removes `temporary`, best effort: it is
/// still at its name and holds nothing committed. Once the rename returned, the
/// name is free and may already be the temporary of another creator, so a failed
/// directory sync removes nothing.
///
/// # Errors
///
/// The failure of the first step that fails, never the removal's. Before the
/// rename `path` is unchanged; after it `path` holds the new bytes, but the move
/// is not proven durable.
pub(super) fn replace_through(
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

/// Moves the complete file `from` onto `to` durably: file sync, rename,
/// directory sync, and nothing removed on a failure (`from` is no temporary of
/// this commit).
///
/// # Errors
///
/// The failure of the first step that fails. Before the rename both names are
/// unchanged; after it `to` holds the file, but the move is not proven durable.
pub(super) fn move_through(steps: &impl BarrierSteps, from: &Path, to: &Path) -> io::Result<()> {
    steps.sync_file(from)?;
    steps.rename(from, to)?;
    steps.sync_directory(to)
}

/// Creates `path` from the complete `temporary` durably and never over a file
/// that is there: file sync, directory sync, hard link, removal of the
/// temporary, directory sync.
///
/// The directory sync before the link makes every entry of the directory made
/// before this create durable before `path` can exist (the staging database of
/// a creation before its key file, spec section 3.15.7). A sync that fails there
/// links nothing and removes the temporary.
///
/// The link is the commit. A link that fails removes the temporary (it holds
/// nothing committed) and returns the link error, never the removal's; once the
/// link succeeded, a temporary that cannot be removed is left for the next sweep
/// (module `temporaries`) and is not an error.
///
/// # Errors
///
/// The failure of the file sync or of the first directory sync (nothing
/// linked), of the link ([`io::ErrorKind::AlreadyExists`] when `path` exists) or
/// of the last directory sync (`path` created, the create not proven durable).
pub(super) fn link_through(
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

/// Removes `path` durably: removal, directory sync. A file that is not there is
/// a removal that already happened (it may be repeated after a crash), so it
/// succeeds and syncs nothing.
///
/// # Errors
///
/// Any other failure of the removal (nothing removed) or the failure of the
/// directory sync (removed, the removal not proven durable).
pub(super) fn remove_through(steps: &impl BarrierSteps, path: &Path) -> io::Result<()> {
    match steps.remove_file(path) {
        Ok(()) => steps.sync_directory(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// [`replace_through`] the [`SystemBarrier`].
pub(super) fn replace(temporary: &Path, path: &Path) -> io::Result<()> {
    replace_through(&SystemBarrier, temporary, path)
}

/// [`link_through`] the [`SystemBarrier`].
pub(super) fn link(temporary: &Path, path: &Path) -> io::Result<()> {
    link_through(&SystemBarrier, temporary, path)
}

/// [`remove_through`] the [`SystemBarrier`].
pub(super) fn remove_durably(path: &Path) -> io::Result<()> {
    remove_through(&SystemBarrier, path)
}

/// Removes a temporary file that no commit used (a write that failed, a stale
/// fixed temporary before an exclusive create): the removal step alone, with no
/// directory sync, because nothing is committed by it; the next commit's directory
/// sync, or the sweep of the temporaries, covers it.
pub(super) fn remove_temporary(temporary: &Path) -> io::Result<()> {
    SystemBarrier.remove_file(temporary)
}

#[cfg(test)]
mod tests;
