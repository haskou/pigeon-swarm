// SPDX-License-Identifier: AGPL-3.0-only
//! The scripted `os-keychain` double: it records every name it is asked to remove and answers a scripted outcome.

use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::test_opening::OpenedForTests;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
};
use std::collections::VecDeque;
use std::sync::Mutex;

/// A scripted `os-keychain` store (or one of `kind`) for the clean-up.
pub(crate) struct ScriptedSource {
    pub(crate) kind: FactorKind,
    pub(crate) answers: Mutex<VecDeque<Result<Removal, FactorSourceError>>>,
    pub(crate) asked: Mutex<Vec<Vec<u8>>>,
    pub(crate) kind_asked: Mutex<usize>,
}

impl ScriptedSource {
    pub(crate) fn answering(answers: &[Result<Removal, FactorSourceError>]) -> Self {
        Self {
            kind: FactorKind::OsKeychain,
            answers: Mutex::new(answers.iter().copied().collect()),
            asked: Mutex::new(Vec::new()),
            kind_asked: Mutex::new(0),
        }
    }

    /// How often the source was asked its kind (card PS-843, case K7: a kind
    /// change between other kinds asks the source nothing, not even that).
    pub(crate) fn kind_asked(&self) -> usize {
        *self.kind_asked.lock().unwrap()
    }

    pub(crate) fn of_kind(kind: FactorKind) -> Self {
        Self {
            kind,
            ..Self::answering(&[])
        }
    }

    pub(crate) fn asked(&self) -> Vec<Vec<u8>> {
        self.asked.lock().unwrap().clone()
    }
}

impl OpenedForTests for ScriptedSource {}

impl FactorSource for ScriptedSource {
    fn kind(&self) -> FactorKind {
        *self.kind_asked.lock().unwrap() += 1;
        self.kind
    }

    fn available(&self) -> Availability {
        Availability::Present
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        panic!("the clean-up never prepares a name");
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        panic!("the clean-up never creates an item");
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        self.asked.lock().unwrap().push(locator.bytes().to_vec());
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .expect("a scripted answer")
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        panic!("the clean-up never reads a value");
    }
}

pub(crate) const DELETED: Result<Removal, FactorSourceError> = Ok(Removal::Deleted);
pub(crate) const PENDING: Result<Removal, FactorSourceError> = Ok(Removal::AbsentPending);
pub(crate) const STALLED: Result<Removal, FactorSourceError> = Err(FactorSourceError::Temporary(
    TemporaryReason::ServiceUnavailable,
));
