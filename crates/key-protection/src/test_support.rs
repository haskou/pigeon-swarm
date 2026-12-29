// SPDX-License-Identifier: AGPL-3.0-only
//! The doubles of the tests of this crate and of its dependent: the T1 stores
//! [`UnitKeyStore`], absent and refusing every call, and [`CountingKeyStore`],
//! which keeps its items in memory, logs every call and can be scripted to fail
//! or to crash; and the security chips of [`chip`]. They stand in for the
//! credential store and the hardware, never for cryptography; a test double is
//! built through the seal opening of `pigeon-platform` (`test-support`), so no
//! product build holds one.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

pub mod chip;
pub mod file_system;
pub mod shared_lock;

use self::chip::NoChip;
use crate::{ports::Ports, security_chip::SecurityChip, t1_store::T1Store, tier::FirstRunChoice};
use pigeon_crypto::{
    kdf::{
        UnlockBudget,
        cost::{KdfCost, test_cost},
    },
    local_protection::UpgradeGate,
    mothers::doubles::UnknownMemory,
};
use pigeon_platform::{
    capability::Presence,
    clock::SystemClock,
    keystore::{
        Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput,
        KeyLocator, KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, T1Value,
        TemporaryReason, test_opening::OpenedForTests,
    },
    memory::MemoryProbe,
    monotonic::ManualMonotonicClock,
};

/// The prefix of a T1 item name (ADR 0008 section 2.10, the 160-byte layout).
pub const NAME_PREFIX: &[u8] = b"pigeon-swarm-t1:";

/// The length of a T1 item name of the layout (ADR 0008 section 2.10).
pub const NAME_LEN: usize = 160;

/// One call a [`CountingKeyStore`] answered, with the name it was about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreCall {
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
pub enum Crash {
    /// In `create`, before the item is stored (crash point c1).
    BeforeTheItem,
    /// In `create`, after the item is stored and before the reply (c2).
    BeforeTheReply,
    /// At the first read-back of the stored value, before the wrap (c3).
    AtTheReadBack,
}

/// What a [`CountingKeyStore`] answers.
#[derive(Debug, Clone)]
pub struct Script {
    /// The answer of `available`.
    pub available: Availability,
    /// The error of `prepare_locator`, if any.
    pub prepare: Option<FactorSourceError>,
    /// The error of `create`, if any; with `lands`, the item is stored anyway (an
    /// answer that came past the bound).
    pub create: Option<FactorSourceError>,
    /// Whether a failed `create` stores the item anyway.
    pub lands: bool,
    /// The error of every `raw_output`, if any.
    pub read_back: Option<FactorSourceError>,
    /// The answers of `remove`, in order; once they are used up, `Deleted`.
    pub removals: Vec<Result<Removal, FactorSourceError>>,
    /// A crash, if any.
    pub crash: Option<Crash>,
}

impl Script {
    /// A store that answers and serves every call.
    #[must_use]
    pub const fn present() -> Self {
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
    #[must_use]
    pub const fn answering(availability: Availability) -> Self {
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
pub struct CountingKeyStore(Arc<Mutex<StoreState>>);

impl CountingKeyStore {
    /// A store that answers by `script`, with no item.
    #[must_use]
    pub fn new(script: Script) -> Self {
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
    pub fn set_script(&self, script: Script) {
        self.state().script = script;
    }

    /// Every call so far, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<StoreCall> {
        self.state().calls.clone()
    }

    /// How many calls so far match `call`.
    #[must_use]
    pub fn count(&self, call: impl Fn(&StoreCall) -> bool) -> usize {
        self.state().calls.iter().filter(|made| call(made)).count()
    }

    /// The names of the items the store holds now.
    #[must_use]
    pub fn item_names(&self) -> Vec<Vec<u8>> {
        self.state().items.keys().cloned().collect()
    }

    /// Stores an item under `name` with `value`, as an earlier set-up would
    /// have left it.
    pub fn plant_item(&self, name: &[u8], value: [u8; T1Value::LEN]) {
        self.state().items.insert(name.to_vec(), value);
    }

    /// Replaces the value of the item `name` (an item another program
    /// overwrote).
    pub fn overwrite_item(&self, name: &[u8], value: [u8; T1Value::LEN]) {
        self.state().items.insert(name.to_vec(), value);
    }

    /// The `n`-th name of the 160-byte layout: the prefix and hex digits.
    #[must_use]
    pub fn name(n: u64) -> Vec<u8> {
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

/// The T1 store of the unit tests: of kind `os-keychain`, so a clean-up of the
/// attempt list asks it (a store of another kind is refused with
/// `KindMismatch` before anything is read), reported `Absent`, so a first run
/// selects T2, and every call refused as temporary. No call reaches a bus.
pub struct UnitKeyStore;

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
#[must_use]
pub fn a_locked_store() -> CountingKeyStore {
    CountingKeyStore::new(Script::answering(Availability::Temporary(
        TemporaryReason::StoreLocked,
    )))
}

/// The owner of everything a [`Ports`] borrows, for a test: unknown memory (so
/// no advisory check and never a raise), a stopped monotonic clock, a gate of
/// its own, the Argon2id test cost, a T1 store of the test's choice and no security
/// chip unless the test gives one. A test
/// takes the borrow with [`TestPorts::ports`].
pub struct TestPorts {
    memory: Box<dyn MemoryProbe>,
    clock: ManualMonotonicClock,
    gate: UpgradeGate,
    wall_clock: SystemClock,
    store: T1Store,
    security_chip: SecurityChip,
    kdf_cost: KdfCost,
    first_run_choice: FirstRunChoice,
    raise_starts: Box<dyn Fn() + Send + Sync>,
}

impl TestPorts {
    /// Ports over `store`.
    #[must_use]
    pub fn with_store(store: Box<dyn FactorSource>) -> Self {
        Self {
            store: T1Store::for_a_test(store),
            ..Self::default()
        }
    }

    /// These ports with `chip` as the security chip of the device.
    #[must_use]
    pub fn with_security_chip(mut self, chip: Box<dyn FactorSource>) -> Self {
        self.security_chip = SecurityChip::for_a_test(chip);
        self
    }

    /// These ports with another memory reading: the unlock raises the Argon2id
    /// memory cost of a wrap when this reading leaves room for a step.
    #[must_use]
    pub fn with_memory(mut self, memory: Box<dyn MemoryProbe>) -> Self {
        self.memory = memory;
        self
    }

    /// These ports with another first-run choice.
    #[must_use]
    pub const fn with_first_run_choice(mut self, choice: FirstRunChoice) -> Self {
        self.first_run_choice = choice;
        self
    }

    /// These ports with another Argon2id cost policy.
    #[must_use]
    pub const fn with_kdf_cost(mut self, cost: KdfCost) -> Self {
        self.kdf_cost = cost;
        self
    }

    /// These ports with `raise_starts` as what an unlock calls right before
    /// the derivation of a raise ([`Ports::raise_starts`]).
    #[must_use]
    pub fn with_raise_starts(mut self, raise_starts: Box<dyn Fn() + Send + Sync>) -> Self {
        self.raise_starts = raise_starts;
        self
    }

    /// The borrow a key protection call takes.
    #[must_use]
    pub fn ports(&self) -> Ports<'_> {
        Ports {
            memory: self.memory.as_ref(),
            clock: &self.clock,
            budget: UnlockBudget::DEFAULT,
            upgrade_gate: &self.gate,
            kdf_cost: self.kdf_cost,
            os_keychain: &self.store,
            security_chip: &self.security_chip,
            first_run_choice: self.first_run_choice,
            wall_clock: &self.wall_clock,
            raise_starts: &*self.raise_starts,
        }
    }
}

/// Ports over [`UnitKeyStore`]: absent, every call refused.
impl Default for TestPorts {
    fn default() -> Self {
        Self {
            memory: Box::new(UnknownMemory),
            clock: ManualMonotonicClock::stopped(),
            gate: UpgradeGate::new(),
            wall_clock: SystemClock,
            store: T1Store::for_a_test(Box::new(UnitKeyStore)),
            security_chip: SecurityChip::for_a_test(Box::new(NoChip)),
            kdf_cost: test_cost::policy(),
            first_run_choice: FirstRunChoice::FollowSelection,
            raise_starts: Box::new(|| {}),
        }
    }
}
