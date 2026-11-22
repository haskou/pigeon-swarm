// SPDX-License-Identifier: AGPL-3.0-only
//! The `os-keychain` answer of a target with no T1 adapter (ADR 0008 section 2.3
//! rules 3 and 5 (a), SL-ASK-M1SCOPE Q1): the store is [`Availability::Absent`],
//! so first-run selection goes on to T2 with its mandatory password, and every
//! other call is refused as a wrong build. Never a mock, never a stored value.
//!
//! Compiled on every target but Linux until its binding card lands (PS-840), and
//! natively under `cfg(test)`, so the answer is tested where the tests run.

use super::{
    Availability, FactorSourceError, HardwareInput, KeyLocator, NameBoot, PreparedLocator,
    RawOutput, RecordedAttempt, Removal, T1Value, TemporaryReason,
};

/// A call to a store that does not exist here (ADR 0008 section 2.7 rule 4).
const WRONG_ADAPTER: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::WrongAdapter);

/// No store on this target.
pub(super) const fn available() -> Availability {
    Availability::Absent
}

/// Names nothing.
pub(super) const fn prepare_locator() -> Result<PreparedLocator, FactorSourceError> {
    Err(WRONG_ADAPTER)
}

/// Stores nothing; the attempt is dropped (its record is durable).
pub(super) fn create<'lock>(
    _attempt: RecordedAttempt<'lock>,
    _value: &T1Value,
) -> Result<RecordedAttempt<'lock>, FactorSourceError> {
    Err(WRONG_ADAPTER)
}

/// Removes nothing: no item can exist here.
pub(super) const fn remove(_locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
    Err(WRONG_ADAPTER)
}

/// Knows the boot of no name: a target without a T1 adapter has no name layout,
/// and an unknown boot is never another boot.
pub(super) const fn boot_of_t1_name(_locator: &KeyLocator) -> NameBoot {
    NameBoot::Unknown
}

/// Writes nothing into `out`.
pub(super) const fn raw_output(
    _locator: &KeyLocator,
    _input: HardwareInput<'_>,
    _out: &mut RawOutput,
) -> Result<usize, FactorSourceError> {
    Err(WRONG_ADAPTER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_absent_os_keychain_reports_absent_and_refuses_every_call() {
        let wrong_adapter = FactorSourceError::Temporary(TemporaryReason::WrongAdapter);
        assert_eq!(available(), Availability::Absent);

        assert_eq!(prepare_locator().err(), Some(wrong_adapter));

        let directory = tempfile::tempdir().expect("tempdir");
        let mut lock = crate::profile_lock::ProfileLock::acquire(&directory.path().join("p.db"))
            .expect("lock");
        let attempt = RecordedAttempt::for_tests(&mut lock, KeyLocator::new(vec![1]));
        assert_eq!(
            create(attempt, &T1Value::zeroed()).err(),
            Some(wrong_adapter)
        );

        assert_eq!(remove(&KeyLocator::new(vec![1])), Err(wrong_adapter));

        let mut out = RawOutput::with_length(32).expect("a valid length");
        assert_eq!(
            raw_output(&KeyLocator::new(vec![1]), HardwareInput::Stored, &mut out),
            Err(wrong_adapter)
        );
        assert_eq!(out.bytes(), &[0_u8; 32], "out stays untouched");
    }

    /// B2: no name, of any form, has a known boot here; in particular a canonical
    /// Linux T1 name is not read as one of another boot.
    #[test]
    fn the_absent_adapter_knows_the_boot_of_no_name() {
        let linux_name = [b"pigeon-swarm-t1:".as_slice(), &[b'0'; 32], &[b'f'; 112]].concat();
        let locators = [
            KeyLocator::default(),
            KeyLocator::new(vec![1]),
            KeyLocator::new(linux_name),
            KeyLocator::new(vec![b'a'; 4096]),
        ];
        for (row, locator) in locators.iter().enumerate() {
            assert_eq!(boot_of_t1_name(locator), NameBoot::Unknown, "row {row}");
        }
    }
}
