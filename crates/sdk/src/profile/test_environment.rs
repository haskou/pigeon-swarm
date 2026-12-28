// SPDX-License-Identifier: AGPL-3.0-only
//! The memory reading of the unit tests that open a profile with
//! [`super::Profile::open_or_create`], and the T1 store every environment of
//! the unit tests holds: [`UnitKeyStore`], absent and refusing every call,
//! unless a test runs under [`with_key_store`] with a [`CountingKeyStore`],
//! which keeps its items in memory, logs every call and can be scripted to fail
//! or to crash (both in `pigeon_key_protection::test_support`). An environment
//! of `test_cost()` or `without_key_store()` is absent there too.
//!
//! The store of a test goes through the environments the product code makes
//! itself (an open, an activation, a confirmation), not through a parameter, so
//! the product entries keep the signatures that take no store.

use std::cell::RefCell;

use pigeon_key_protection::t1_store::T1Store;

// The doubles themselves live in `pigeon-key-protection`, where its own tests use
// them too.
pub(crate) use pigeon_key_protection::test_support::{
    CountingKeyStore, Crash, NAME_LEN, NAME_PREFIX, Script, StoreCall, UnitKeyStore, a_locked_store,
};

/// The memory reading of the unit tests: unknown, so no advisory check and
/// never a raise (ADR 0002 section 2.4 step 2 and section 2.5 step 3).
pub(super) use pigeon_crypto::mothers::doubles::UnknownMemory;

thread_local! {
    /// The store [`with_key_store`] installed on this thread, if any.
    static KEY_STORE: RefCell<Option<CountingKeyStore>> = const { RefCell::new(None) };
}

/// Runs `run` with `store` as the T1 store of every environment made on this
/// thread, and puts the earlier one back after, also when `run` panics.
pub(crate) fn with_key_store<T>(store: &CountingKeyStore, run: impl FnOnce() -> T) -> T {
    /// Puts the earlier store back when dropped.
    struct Restore(Option<CountingKeyStore>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let earlier = self.0.take();
            KEY_STORE.with(|cell| *cell.borrow_mut() = earlier);
        }
    }
    let earlier = KEY_STORE.with(|cell| cell.borrow_mut().replace(store.clone()));
    let _restore = Restore(earlier);
    run()
}

/// The T1 store of an environment made on this thread: the installed one, or
/// [`UnitKeyStore`].
pub(super) fn key_store_of_this_thread() -> T1Store {
    match KEY_STORE.with(|cell| cell.borrow().clone()) {
        Some(store) => T1Store::for_a_test(Box::new(store)),
        None => T1Store::for_a_test(Box::new(UnitKeyStore)),
    }
}
