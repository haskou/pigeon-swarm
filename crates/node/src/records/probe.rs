// SPDX-License-Identifier: AGPL-3.0-only
//! The seam of the starvation tests (PS-370): a hook that runs at the point
//! where a store is about to check signatures. A test installs one, and from it
//! proves that no store lock and no database write lock is held there, by doing
//! other accounts' work on another thread and seeing it finish.
//!
//! A second point, after the decision and before the write lock
//! ([`decided`], PS-371), is where the admission race tests make the window real:
//! the first documents of two accounts both found a free place, and neither has
//! the write lock yet.
//!
//! A third point exists only in test builds, with no counterpart in a product
//! build (`writer_held`, PS-679): the moment a thread holds the mutex of a
//! database's write connection, before it asks SQLite for the write lock. A
//! write that waits for the database lock sits there for up to the busy
//! timeout, so a test that holds the lock on another handle and waits for this
//! signal knows the write is in the state it wants to read around, without a
//! sleep that a loaded machine could outrun.
//!
//! The hooks are per thread, because a store runs on the thread of its caller:
//! the work a hook starts on another thread does not trigger it again.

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

#[cfg(test)]
pub(in crate::records) use hooked::{
    Installed, decided, install, install_after_decision, install_when_writer_held, reached,
    writer_held,
};

#[cfg(test)]
mod hooked {
    use std::cell::RefCell;

    type Hook = Box<dyn Fn()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static AFTER_DECISION: RefCell<Option<Hook>> = const { RefCell::new(None) };
        static WRITER_HELD: RefCell<Option<Hook>> = const { RefCell::new(None) };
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

    /// Makes `hook` run every time a thread-local caller of
    /// `RecordDatabase::writer` has taken the mutex of the write connection.
    pub(in crate::records) fn install_when_writer_held(hook: impl Fn() + 'static) -> Installed {
        WRITER_HELD.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed(&WRITER_HELD)
    }
}
