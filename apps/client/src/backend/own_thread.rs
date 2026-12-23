// SPDX-License-Identifier: AGPL-3.0-only
//! A thread of its own for a platform call that can block without a bound:
//! nothing joins it, so neither the window nor the end of the app waits for it.
//! When the thread does not start, the work is dropped and the caller decides
//! what that means.

/// The work of one thread.
pub(super) type Work = Box<dyn FnOnce() + Send>;

/// Starts a thread of the given name for the work, or drops the work and says
/// why none started. [`own_thread`], or the one a test puts in its place.
pub(super) type Spawn = fn(&'static str, Work) -> std::io::Result<()>;

/// Runs `work` on a thread of the system called `name` that nothing joins.
pub(super) fn own_thread(name: &'static str, work: Work) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(work)
        .map(drop)
}

/// A system that starts no thread.
#[cfg(test)]
pub(super) fn no_thread(_name: &'static str, work: Work) -> std::io::Result<()> {
    drop(work);
    Err(std::io::Error::other("no thread for this test"))
}
