// SPDX-License-Identifier: AGPL-3.0-only
//! The seam of the starvation tests (PS-370): a hook that runs at the point
//! where a store is about to check signatures. A test installs one, and from it
//! proves that no store lock and no database write lock is held there, by doing
//! other accounts' work on another thread and seeing it finish.
//!
//! The hook is per thread, because a store runs on the thread of its caller:
//! the work a hook starts on another thread does not trigger it again.

/// Called by a store right before it checks the signatures of a record. In a
/// build that is not a test it does nothing.
#[cfg(not(test))]
#[inline]
pub(in crate::records) const fn reached() {}

#[cfg(test)]
pub(in crate::records) use hooked::{Installed, install, reached};

#[cfg(test)]
mod hooked {
    use std::cell::RefCell;

    type Hook = Box<dyn Fn()>;

    thread_local! {
        static HOOK: RefCell<Option<Hook>> = const { RefCell::new(None) };
    }

    /// Called by a store right before it checks the signatures of a record.
    pub(in crate::records) fn reached() {
        // The hook is taken out while it runs, so a store call made by the hook on
        // this same thread cannot re-enter it.
        let hook = HOOK.with(|slot| slot.borrow_mut().take());
        if let Some(hook) = hook {
            hook();
            HOOK.with(|slot| *slot.borrow_mut() = Some(hook));
        }
    }

    /// The installed hook of the current thread; dropping it removes the hook.
    #[must_use = "the hook is removed when this is dropped"]
    pub(in crate::records) struct Installed;

    impl Drop for Installed {
        fn drop(&mut self) {
            HOOK.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Makes `hook` run every time a store on this thread reaches a signature check.
    pub(in crate::records) fn install(hook: impl Fn() + 'static) -> Installed {
        HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
        Installed
    }
}
