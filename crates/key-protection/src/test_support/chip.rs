// SPDX-License-Identifier: AGPL-3.0-only
//! The security chips of the tests: [`NoChip`], a device without one, and
//! [`SoftwareChip`], which makes and uses real software keys, logs every call and
//! can be scripted to fail or to crash.

use std::sync::{Arc, Mutex, PoisonError};

use pigeon_crypto::mothers::software_chip::{new_key, write_halves};
use pigeon_platform::{
    capability::Presence,
    keystore::{
        Availability, Created, FactorKind, FactorSource, FactorSourceError, HardwareInput,
        KeyLocator, KeyLossReason, NewKey, PreparedLocator, RawOutput, Removal, TemporaryReason,
        hybrid::{HalvesWritten, HybridKey, HybridLocator},
        test_opening::OpenedForTests,
    },
};

/// The answer of a call that this kind does not serve, or that no chip serves.
const WRONG_ADAPTER: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::WrongAdapter);

/// The security chip of a device that has none: absent, and every other call
/// refused as the adapter of such a target refuses it.
pub struct NoChip;

impl OpenedForTests for NoChip {}

impl FactorSource for NoChip {
    fn kind(&self) -> FactorKind {
        FactorKind::MacosSeHybrid
    }

    fn available(&self) -> Availability {
        Availability::Absent
    }

    fn presence(&self, _locator: &KeyLocator) -> Presence {
        Presence::NotEnforced
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }

    fn create<'lock>(&self, _key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }

    fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        Ok(Removal::AbsentFinal)
    }

    fn raw_output(
        &self,
        _locator: &KeyLocator,
        _input: HardwareInput<'_>,
        _out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        Err(WRONG_ADAPTER)
    }
}

/// One call a [`SoftwareChip`] answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipCall {
    /// `available`.
    Available,
    /// `create_hybrid`: a new key.
    NewKey,
    /// `hybrid_raw_output`: the two results of a key.
    Results,
}

/// What a [`SoftwareChip`] answers.
#[derive(Debug, Clone, Copy)]
pub struct ChipScript {
    /// The answer of `available`.
    pub available: Availability,
    /// The error of a new key, if any.
    pub new_key: Option<FactorSourceError>,
    /// The error of every pair of results, if any.
    pub results: Option<FactorSourceError>,
    /// Whether the program ends while the results are asked: a panic, which a test
    /// catches with `catch_unwind`, so no step after it runs.
    pub ends_at_the_results: bool,
}

impl ChipScript {
    /// A chip that answers and serves every call.
    #[must_use]
    pub const fn present() -> Self {
        Self {
            available: Availability::Present,
            new_key: None,
            results: None,
            ends_at_the_results: false,
        }
    }
}

/// A security chip whose keys are software keys: the results are the real
/// cryptography of `pigeon_crypto::mothers::software_chip`. A double through the
/// seal opening of `pigeon-platform`, never a product chip. Clones share one
/// script and one log.
#[derive(Clone)]
pub struct SoftwareChip(Arc<Mutex<(ChipScript, Vec<ChipCall>)>>);

impl SoftwareChip {
    /// A chip that answers by `script`.
    #[must_use]
    pub fn new(script: ChipScript) -> Self {
        Self(Arc::new(Mutex::new((script, Vec::new()))))
    }

    /// Answers by `script` from now on.
    pub fn set_script(&self, script: ChipScript) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).0 = script;
    }

    /// Every call so far, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<ChipCall> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone()
    }

    /// Logs `call` and gives the script to answer it by; the lock is free after.
    fn answer(&self, call: ChipCall) -> ChipScript {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.1.push(call);
        state.0
    }
}

impl OpenedForTests for SoftwareChip {}

impl FactorSource for SoftwareChip {
    fn kind(&self) -> FactorKind {
        FactorKind::MacosSeHybrid
    }

    fn available(&self) -> Availability {
        self.answer(ChipCall::Available).available
    }

    fn presence(&self, locator: &KeyLocator) -> Presence {
        NoChip.presence(locator)
    }

    fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
        NoChip.prepare_locator()
    }

    fn create<'lock>(&self, key: NewKey<'_, 'lock>) -> Result<Created<'lock>, FactorSourceError> {
        NoChip.create(key)
    }

    fn remove(&self, locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
        NoChip.remove(locator)
    }

    fn raw_output(
        &self,
        locator: &KeyLocator,
        input: HardwareInput<'_>,
        out: &mut RawOutput,
    ) -> Result<usize, FactorSourceError> {
        NoChip.raw_output(locator, input, out)
    }

    fn create_hybrid(&self) -> Result<HybridKey, FactorSourceError> {
        match self.answer(ChipCall::NewKey).new_key {
            Some(error) => Err(error),
            None => Ok(new_key()),
        }
    }

    fn hybrid_raw_output(
        &self,
        locator: &HybridLocator<'_>,
        peer: &[u8; 65],
        out: &mut RawOutput,
    ) -> Result<HalvesWritten, FactorSourceError> {
        let script = self.answer(ChipCall::Results);
        assert!(
            !script.ends_at_the_results,
            "the program ends in the question to the chip, as the script says"
        );
        match script.results {
            Some(error) => Err(error),
            None => write_halves(locator, peer, out)
                .ok_or(FactorSourceError::KeyLost(KeyLossReason::KeyRejected)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chip has two results and no single one: a caller that asks for one gets
    /// the refusal of a wrong adapter, never a length.
    #[test]
    fn no_chip_gives_a_single_result() {
        let chips: [&dyn FactorSource; 2] = [&NoChip, &SoftwareChip::new(ChipScript::present())];
        for chip in chips {
            let mut out = RawOutput::with_length(32).unwrap();
            let answer = chip.raw_output(
                &KeyLocator::new(b"a name".to_vec()),
                HardwareInput::Stored,
                &mut out,
            );
            assert_eq!(answer, Err(WRONG_ADAPTER));
        }
    }
}
