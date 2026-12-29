// SPDX-License-Identifier: AGPL-3.0-only
//! The memory reading of the unit tests that open a profile with
//! [`super::Profile::open_or_create`], and the T1 store every environment of
//! the unit tests holds: [`UnitKeyStore`], absent and refusing every call,
//! unless a test runs under [`with_key_store`] with a [`CountingKeyStore`],
//! which keeps its items in memory, logs every call and can be scripted to fail
//! or to crash (both in `pigeon_key_protection::test_support`). The security chip is
//! [`NoChip`] unless a test runs under [`with_security_chip`]. An environment
//! of `test_cost()` or `without_key_store()` is absent there too.
//!
//! The store of a test goes through the environments the product code makes
//! itself (an open, an activation, a confirmation), not through a parameter, so
//! the product entries keep the signatures that take no store.

use std::{cell::RefCell, thread::LocalKey};

use pigeon_key_protection::{
    security_chip::SecurityChip,
    t1_store::T1Store,
    test_support::chip::{NoChip, SoftwareChip},
};

use super::environment::KeyStores;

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
    /// The chip [`with_security_chip`] installed on this thread, if any.
    static SECURITY_CHIP: RefCell<Option<SoftwareChip>> = const { RefCell::new(None) };
}

/// Runs `run` with `store` as the T1 store of every environment made on this
/// thread, and puts the earlier one back after, also when `run` panics.
pub(crate) fn with_key_store<T>(store: &CountingKeyStore, run: impl FnOnce() -> T) -> T {
    with_installed(&KEY_STORE, store.clone(), run)
}

/// As [`with_key_store`] for `chip` as the security chip.
pub(crate) fn with_security_chip<T>(chip: &SoftwareChip, run: impl FnOnce() -> T) -> T {
    with_installed(&SECURITY_CHIP, chip.clone(), run)
}

/// Runs `run` with `double` in `cell`, and puts the earlier one back after, also
/// when `run` panics.
fn with_installed<D: 'static, T>(
    cell: &'static LocalKey<RefCell<Option<D>>>,
    double: D,
    run: impl FnOnce() -> T,
) -> T {
    /// Puts the earlier double back when dropped.
    struct Restore<D: 'static>(&'static LocalKey<RefCell<Option<D>>>, Option<D>);
    impl<D> Drop for Restore<D> {
        fn drop(&mut self) {
            let earlier = self.1.take();
            self.0.with(|cell| *cell.borrow_mut() = earlier);
        }
    }
    let earlier = cell.with(|cell| cell.borrow_mut().replace(double));
    let _restore = Restore(cell, earlier);
    run()
}

/// The T1 store and the security chip of an environment made on this thread: the
/// installed ones, or [`UnitKeyStore`] and [`NoChip`].
pub(super) fn key_stores_of_this_thread() -> KeyStores {
    KeyStores {
        os_keychain: match KEY_STORE.with(|cell| cell.borrow().clone()) {
            Some(store) => T1Store::for_a_test(Box::new(store)),
            None => T1Store::for_a_test(Box::new(UnitKeyStore)),
        },
        security_chip: match SECURITY_CHIP.with(|cell| cell.borrow().clone()) {
            Some(chip) => SecurityChip::for_a_test(Box::new(chip)),
            None => SecurityChip::for_a_test(Box::new(NoChip)),
        },
    }
}
