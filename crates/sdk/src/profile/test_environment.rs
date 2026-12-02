// SPDX-License-Identifier: AGPL-3.0-only
//! The memory reading of the unit tests that open a profile with
//! [`super::Profile::open_or_create`], and the T1 store every environment of
//! the unit tests holds: [`UnitKeyStore`], absent and refusing every call,
//! unless a test runs under [`with_key_store`] with a [`CountingKeyStore`],
//! which keeps its items in memory, logs every call and can be scripted to fail
//! or to crash.
//!
//! The store of a test goes through the environments the product code makes
//! itself (an open, an activation, a confirmation), not through a parameter, so
//! the product entries keep the signatures that take no store.

use std::{
    cell::RefCell,
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use pigeon_platform::{
    capability::Presence,
    keystore::{
        Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput,
        KeyLocator, KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, T1Value,
        TemporaryReason, test_opening::OpenedForTests,
    },
    memory::{MemInfo, MemoryProbe},
};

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
pub(super) fn key_store_of_this_thread() -> Box<dyn FactorSource> {
    match KEY_STORE.with(|cell| cell.borrow().clone()) {
        Some(store) => Box::new(store),
        None => Box::new(UnitKeyStore),
    }
}

/// The prefix of a T1 item name (ADR 0008 section 2.10, the 160-byte layout).
pub(crate) const NAME_PREFIX: &[u8] = b"pigeon-swarm-t1:";

/// The length of a T1 item name of the layout (ADR 0008 section 2.10).
pub(crate) const NAME_LEN: usize = 160;

/// One call a [`CountingKeyStore`] answered, with the name it was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StoreCall {
    /// `available`.
    Available,
    /// `prepare_locator`.
    Prepare,
    /// `create`, under this name.
    Create(Vec<u8>),
    /// `remove` of this name.
    Remove(Vec<u8>),
    /// `raw_output` of this name.
    RawOutput(Vec<u8>),
}

/// Where a scripted crash of a [`CountingKeyStore`] happens: a panic, which a
/// test catches with `catch_unwind`, so no step after it and no undo runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Crash {
    /// In `create`, before the item is stored (crash point c1).
    BeforeTheItem,
    /// In `create`, after the item is stored and before the reply (c2).
    BeforeTheReply,
    /// At the first read-back of the stored value, before the wrap (c3).
    AtTheReadBack,
}

/// What a [`CountingKeyStore`] answers.
#[derive(Debug, Clone)]
pub(crate) struct Script {
    /// The answer of `available`.
    pub(crate) available: Availability,
    /// The error of `prepare_locator`, if any.
    pub(crate) prepare: Option<FactorSourceError>,
    /// The error of `create`, if any; with `lands`, the item is stored anyway (an
    /// answer that came past the bound).
    pub(crate) create: Option<FactorSourceError>,
    /// Whether a failed `create` stores the item anyway.
    pub(crate) lands: bool,
    /// The error of every `raw_output`, if any.
    pub(crate) read_back: Option<FactorSourceError>,
    /// The answers of `remove`, in order; once they are used up, `Deleted`.
    pub(crate) removals: Vec<Result<Removal, FactorSourceError>>,
    /// A crash, if any.
    pub(crate) crash: Option<Crash>,
}

impl Script {
    /// A store that answers and serves every call.
    pub(crate) const fn present() -> Self {
        Self {
            available: Availability::Present,
            prepare: None,
            create: None,
            lands: false,
            read_back: None,
            removals: Vec::new(),
            crash: None,
        }
    }

    /// A store that answers `available` with `availability` and serves the rest.
    pub(crate) const fn answering(availability: Availability) -> Self {
        let mut script = Self::present();
        script.available = availability;
        script
    }
}

/// The memory of a [`CountingKeyStore`].
#[derive(Debug)]
struct StoreState {
    script: Script,
    items: BTreeMap<Vec<u8>, [u8; T1Value::LEN]>,
    calls: Vec<StoreCall>,
    names_made: u64,
}

/// A T1 store of kind `os-keychain` that keeps its items in memory: a test
/// double through the seal opening of `pigeon-platform` (`test-support`), never
/// a product store. Clones share one memory, so the environments the product
/// code makes see the same items.
#[derive(Clone)]
pub(crate) struct CountingKeyStore(Arc<Mutex<StoreState>>);

impl CountingKeyStore {
    /// A store that answers by `script`, with no item.
    pub(crate) fn new(script: Script) -> Self {
        Self(Arc::new(Mutex::new(StoreState {
            script,
            items: BTreeMap::new(),
            calls: Vec::new(),
            names_made: 0,
        })))
    }

    fn state(&self) -> MutexGuard<'_, StoreState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces what the store answers from now on; the items stay.
    pub(crate) fn set_script(&self, script: Script) {
        self.state().script = script;
    }

    /// Every call so far, in order.
    pub(crate) fn calls(&self) -> Vec<StoreCall> {
        self.state().calls.clone()
    }

    /// How many calls so far match `call`.
    pub(crate) fn count(&self, call: impl Fn(&StoreCall) -> bool) -> usize {
        self.state().calls.iter().filter(|made| call(made)).count()
    }

    /// The names of the items the store holds now.
    pub(crate) fn item_names(&self) -> Vec<Vec<u8>> {
        self.state().items.keys().cloned().collect()
    }

    /// Stores an item under `name` with `value`, as an earlier set-up would
    /// have left it.
    pub(crate) fn plant_item(&self, name: &[u8], value: [u8; T1Value::LEN]) {
        self.state().items.insert(name.to_vec(), value);
    }

    /// Replaces the value of the item `name` (an item another program
    /// overwrote).
    pub(crate) fn overwrite_item(&self, name: &[u8], value: [u8; T1Value::LEN]) {
        self.state().items.insert(name.to_vec(), value);
    }

    /// The `n`-th name of the 160-byte layout: the prefix and hex digits.
    pub(crate) fn name(n: u64) -> Vec<u8> {
        let mut name = NAME_PREFIX.to_vec();
        let digits = format!("{n:0width$x}", width = NAME_LEN - NAME_PREFIX.len());
        name.extend_from_slice(digits.as_bytes());
        name
    }

    /// Logs `call` and returns the script, releasing the memory before any
    /// crash so a caught panic leaves it usable.
    fn log(&self, call: StoreCall) -> Script {
        let mut state = self.state();
        state.calls.push(call);
        state.script.clone()
    }
}

impl OpenedForTests for CountingKeyStore {}

impl FactorSource for CountingKeyStore {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        self.log(StoreCall::Available).available
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        let script = self.log(StoreCall::Prepare);
        if let Some(error) = script.prepare {
            return Err(error);
        }
        let mut state = self.state();
        state.names_made += 1;
        let name = Self::name(state.names_made);
        Ok(PreparedLocator::for_tests(KeyLocator::new(name)))
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        let NewKey::Stored { attempt, value } = key else {
            return Err(FactorSourceError::Temporary(TemporaryReason::AdapterFault));
        };
        let name = attempt.locator().bytes().to_vec();
        let script = self.log(StoreCall::Create(name.clone()));
        assert!(
            script.crash != Some(Crash::BeforeTheItem),
            "crash point c1: before the item is stored"
        );
        if script.create.is_none() || script.lands {
            self.state().items.insert(name, *value.bytes());
        }
        assert!(
            script.crash != Some(Crash::BeforeTheReply),
            "crash point c2: the item is stored, no reply"
        );
        match script.create {
            Some(error) => Err(error),
            None => Ok(Created::Stored(attempt)),
        }
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.log(StoreCall::Remove(locator.bytes().to_vec()));
        let mut state = self.state();
        let answer = if state.script.removals.is_empty() {
            Ok(Removal::Deleted)
        } else {
            state.script.removals.remove(0)
        };
        if answer == Ok(Removal::Deleted) {
            state.items.remove(locator.bytes());
        }
        answer
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        _input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        let script = self.log(StoreCall::RawOutput(locator.bytes().to_vec()));
        assert!(
            script.crash != Some(Crash::AtTheReadBack),
            "crash point c3: the item is stored, the wrap is not"
        );
        if let Some(error) = script.read_back {
            return Err(error);
        }
        let value = self
            .state()
            .items
            .get(locator.bytes())
            .copied()
            .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyMissing))?;
        let buffer = out.buffer_mut();
        let written = buffer.len().min(value.len());
        buffer[..written].copy_from_slice(&value[..written]);
        Ok(written)
    }
}

/// Reports unknown memory: no advisory check and never a raise (ADR 0002
/// section 2.4 step 2 and section 2.5 step 3).
pub(super) struct UnknownMemory;

impl MemoryProbe for UnknownMemory {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// The T1 store of the unit tests: of kind `os-keychain`, so a clean-up of the
/// attempt list asks it (a store of another kind is refused with
/// `KindMismatch` before anything is read), reported `Absent`, so a first run
/// selects T2, and every call refused as temporary. No call reaches a bus.
pub(super) struct UnitKeyStore;

/// The answer of every call of [`UnitKeyStore`].
const NO_STORE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);

impl OpenedForTests for UnitKeyStore {}

impl FactorSource for UnitKeyStore {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }

    fn available(&self) -> Availability {
        Availability::Absent
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(NO_STORE)
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        Err(NO_STORE)
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        Err(NO_STORE)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        Err(NO_STORE)
    }
}

/// A key store that is locked now, so a first run cannot set up T1.
pub(crate) fn a_locked_store() -> CountingKeyStore {
    CountingKeyStore::new(Script::answering(Availability::Temporary(
        TemporaryReason::StoreLocked,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_of_the_unit_tests_is_unknown() {
        assert!(UnknownMemory.read().is_none());
    }

    #[test]
    fn the_t1_store_of_the_unit_tests_is_of_kind_os_keychain() {
        // Its answers are asked only through `key_protection` (the bans of
        // `clippy.toml`); the tests of that module read them.
        assert_eq!(UnitKeyStore.kind(), FactorKind::OsKeychain);
    }
}
