// SPDX-License-Identifier: AGPL-3.0-only
//! The `os-keychain` source a kind change is given: it stands in for the credential store, not for cryptography.

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal,
};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The `os-keychain` source a kind change is given (card PS-843). It stands in for
/// the credential store, not for cryptography: it answers `Deleted` to every
/// removal and counts the calls; `never_asked` panics at any call, for a kind
/// change between other kinds, which asks the source nothing.
pub(crate) struct Keychain {
    pub(crate) asked_to_remove: AtomicUsize,
    pub(crate) may_be_asked: bool,
}

impl Keychain {
    pub(crate) const fn deleting() -> Self {
        Self {
            asked_to_remove: AtomicUsize::new(0),
            may_be_asked: true,
        }
    }

    pub(crate) const fn never_asked() -> Self {
        Self {
            asked_to_remove: AtomicUsize::new(0),
            may_be_asked: false,
        }
    }

    pub(crate) fn asked(&self) {
        assert!(
            self.may_be_asked,
            "a kind change between other kinds asks the source nothing"
        );
    }

    pub(crate) fn removals(&self) -> usize {
        self.asked_to_remove.load(Ordering::SeqCst)
    }
}

impl OpenedForTests for Keychain {}

impl FactorSource for Keychain {
    fn kind(&self) -> FactorKind {
        self.asked();
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.asked();
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        self.asked();
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("a kind change never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("a kind change never creates an item");
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.asked();
        self.asked_to_remove.fetch_add(1, Ordering::SeqCst);
        Ok(Removal::Deleted)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("a kind change never reads a value");
    }
}
