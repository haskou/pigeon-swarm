// SPDX-License-Identifier: AGPL-3.0-only
//! A crate outside `pigeon-platform` cannot implement the factor port (holder P22).
use pigeon_platform::capability::Presence;
use pigeon_platform::keystore::{
    Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput, KeyLocator,
    NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
};

struct InMemoryStore;

impl FactorSource for InMemoryStore {
    fn kind(&self) -> FactorKind {
        FactorKind::OsKeychain
    }
    fn available(&self) -> Availability {
        Availability::Present
    }
    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }
    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(FactorSourceError::Temporary(TemporaryReason::WrongAdapter))
    }
    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        Ok(Created::Hardware)
    }
    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        Ok(Removal::Deleted)
    }
    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        Ok(0)
    }
}

fn main() {}
