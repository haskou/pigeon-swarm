// SPDX-License-Identifier: AGPL-3.0-only
//! The seam of the starvation tests: a hook that runs at the point where a store is
//! about to check signatures. A test installs one and proves from it that no store
//! lock and no database write lock is held there, by doing other accounts' work on
//! another thread and seeing it finish.
//!
//! A second point, after the decision and before the write lock ([`decided`]), is
//! where the admission race tests make the window real. A third point exists only in
//! test builds (`writer_held`): the moment a thread holds the mutex of a write
//! connection before it asks SQLite for the write lock, so a test knows the write is
//! in the state it wants without a sleep.
//!
//! Two more are at the end of a write: the answer of its commit ([`commit`]), which a
//! test replaces by an error, and the moment after it, before the account is read again
//! ([`after_commit`]).
//!
//! The hooks are per thread, because a store runs on the thread of its caller.

/// Called by a store right before it checks the signatures of a record. In a
/// build that is not a test it does nothing.
#[cfg(not(test))]
#[inline]
pub(in crate::records) const fn reached() {}

/// Called by the write path when a change is decided and the write lock is not
/// yet taken. In a build that is not a test it does nothing.
#[cfg(not(test))]
#[inline]
pub(in crate::records) const fn decided() {}

/// Commits `transaction`.
#[cfg(not(test))]
#[inline]
pub(in crate::records) fn commit(transaction: rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    transaction.commit()
}

/// Called after a commit, before the members in memory read the account again. In a
/// build that is not a test it does nothing.
#[cfg(not(test))]
#[inline]
pub(in crate::records) const fn after_commit() {}

#[cfg(test)]
pub(in crate::records) use hooked::{
    FailedCommit, Installed, after_commit, commit, decided, fail_the_next_commit, install,
    install_after_commit, install_after_decision, install_when_writer_held, reached, writer_held,
};

#[cfg(test)]
mod hooked {
    use std::cell::{Cell, RefCell};

    use rusqlite::{Transaction, ffi};

    type Hook = Box<dyn Fn()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static AFTER_DECISION: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static WRITER_HELD: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static AFTER_COMMIT: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static FAILED_COMMIT: Cell<Option<FailedCommit>> = const { Cell::new(None) };
    }

    /// Runs the hook in `slot`, if any. The hook is taken out while it runs, so a
    /// store call made by the hook on this same thread cannot re-enter it.
    fn run(slot: &'static std::thread::LocalKey<RefCell<Option<Hook>>>) {
        let hook = slot.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
            slot.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    /// Called by a store right before it checks the signatures of a record.
    pub(in crate::records) fn reached() {
        run(&HOOK);
    }

    /// Called by the write path when a change is decided, before the write lock.
    pub(in crate::records) fn decided() {
        run(&AFTER_DECISION);
    }

    /// Called by `RecordDatabase::writer` once the caller holds the mutex of the
    /// write connection. Exists in test builds only: the product `writer` has no
    /// call to it.
    pub(in crate::records) fn writer_held() {
        run(&WRITER_HELD);
    }

    /// Called after a commit, before the members in memory read the account again.
    pub(in crate::records) fn after_commit() {
        run(&AFTER_COMMIT);
    }

    /// What the file holds after a commit that answers an error.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(in crate::records) enum FailedCommit {
        /// The change.
        Landed,
        /// The state before it.
        RolledBack,
    }

    /// Makes the next commit of this thread answer an error.
    pub(in crate::records) fn fail_the_next_commit(outcome: FailedCommit) {
        FAILED_COMMIT.set(Some(outcome));
    }

    /// Commits `transaction`, unless a test asked for a failure.
    pub(in crate::records) fn commit(transaction: Transaction<'_>) -> rusqlite::Result<()> {
        let Some(outcome) = FAILED_COMMIT.take() else {
            return transaction.commit();
        };
        match outcome {
            FailedCommit::Landed => transaction.commit()?,
            FailedCommit::RolledBack => transaction.rollback()?,
        }
        Err(rusqlite::Error::SqliteFailure(
            ffi::Error::new(ffi::SQLITE_IOERR),
            None,
        ))
    }

    /// The installed hook of the current thread; dropping it removes the hook.
    #[must_use = "the hook is removed when this is dropped"]
    pub(in crate::records) struct Installed(&'static std::thread::LocalKey<RefCell<Option<Hook>>>);

    impl Drop for Installed {
        fn drop(&mut self) {
            self.0.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Makes `hook` run every time a store on this thread reaches a signature check.
    pub(in crate::records) fn install(hook: impl Fn() + 'static) -> Installed {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed(&HOOK)
    }

    /// Makes `hook` run every time a write on this thread has decided to store
    /// and has not yet taken the write lock.
    pub(in crate::records) fn install_after_decision(hook: impl Fn() + 'static) -> Installed {
        AFTER_DECISION.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed(&AFTER_DECISION)
    }

    /// Makes `hook` run every time a write on this thread was committed.
    pub(in crate::records) fn install_after_commit(hook: impl Fn() + 'static) -> Installed {
        AFTER_COMMIT.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed(&AFTER_COMMIT)
    }

    /// Makes `hook` run every time a thread-local caller of
    /// `RecordDatabase::writer` has taken the mutex of the write connection.
    pub(in crate::records) fn install_when_writer_held(hook: impl Fn() + 'static) -> Installed {
        WRITER_HELD.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed(&WRITER_HELD)
    }
}
