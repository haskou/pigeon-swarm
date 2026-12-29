// SPDX-License-Identifier: AGPL-3.0-only
//! The tier selection at first run (ADR 0008 section 2.3 rule 3): T0 if the
//! platform adapter reports it, else T1 if the OS store answers, else T2 with a
//! mandatory password. Only [`Availability::Absent`] moves down a tier: a
//! temporary answer shows the retryable message and offers a lower tier only as
//! an explicit user choice, which is not this function's to make.

use super::{Availability, FactorKind, FactorSource, TemporaryReason};

/// What the T0 adapter `chip` reports at first run (ADR 0008 section 2.3 rule
/// 3): the answer of the security chip of a Mac, which is
/// [`Availability::Present`] only after a probe made and used both keys. A source
/// of any other kind is [`Availability::Absent`] and is not asked, so the
/// selection asks the OS store next: no other kind has a T0 adapter.
#[must_use]
pub fn hardware_availability(chip: &dyn FactorSource) -> Availability {
    if chip.kind() == FactorKind::MacosSeHybrid {
        chip.available()
    } else {
        Availability::Absent
    }
}

/// What first run does next (ADR 0008 section 2.3 rule 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstRunTier {
    /// T0: the hardware key of the platform adapter.
    Hardware,
    /// T1: a random value in the OS credential store, with its notice.
    OsKeychain,
    /// T2: no factor; the password is mandatory, and the persistent banner
    /// shows (section 2.3 table, rule 6).
    PasswordOnly,
    /// A store may be there but cannot answer: show the retryable message of
    /// section 2.3 rule 1. Never selects a lower tier by itself.
    Retry(TemporaryReason),
}

/// The tier for `hardware` (the `available()` answer of the T0 adapter). The OS
/// store is asked through `os_keychain` only when the hardware answer is
/// [`Availability::Absent`], so a machine with a chip never touches the bus.
#[must_use]
pub fn select_first_run_tier(
    hardware: Availability,
    os_keychain: impl FnOnce() -> Availability,
) -> FirstRunTier {
    match hardware {
        Availability::Present => FirstRunTier::Hardware,
        Availability::Temporary(reason) => FirstRunTier::Retry(reason),
        Availability::Absent => match os_keychain() {
            Availability::Present => FirstRunTier::OsKeychain,
            Availability::Absent => FirstRunTier::PasswordOnly,
            Availability::Temporary(reason) => FirstRunTier::Retry(reason),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::capability::Presence;
    use crate::keystore::seal::Sealed;
    use crate::keystore::{
        Created, FactorSourceError, HardwareInput, KeyLocator, NewKey, PreparedLocator, RawOutput,
        Removal,
    };

    const REFUSED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::WrongAdapter);
    const LOCKED: TemporaryReason = TemporaryReason::StoreLocked;

    /// A source of `kind` that answers `available` and refuses every other call.
    struct Answers {
        kind: FactorKind,
        available: Availability,
        asked: AtomicUsize,
    }

    impl Sealed for Answers {}

    impl FactorSource for Answers {
        fn kind(&self) -> FactorKind {
            self.kind
        }

        fn available(&self) -> Availability {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.available
        }

        fn presence(&self, _locator: &KeyLocator) -> Presence {
            Presence::NotEnforced
        }

        fn prepare_locator(&self) -> Result<PreparedLocator, FactorSourceError> {
            Err(REFUSED)
        }

        fn create<'lock>(
            &self,
            _key: NewKey<'_, 'lock>,
        ) -> Result<Created<'lock>, FactorSourceError> {
            Err(REFUSED)
        }

        fn remove(&self, _locator: &KeyLocator) -> Result<Removal, FactorSourceError> {
            Err(REFUSED)
        }

        fn raw_output(
            &self,
            _locator: &KeyLocator,
            _input: HardwareInput<'_>,
            _out: &mut RawOutput,
        ) -> Result<usize, FactorSourceError> {
            Err(REFUSED)
        }
    }

    /// The answer of [`hardware_availability`] and how often the source was asked.
    fn answer_of(kind: FactorKind, available: Availability) -> (Availability, usize) {
        let source = Answers {
            kind,
            available,
            asked: AtomicUsize::new(0),
        };
        (
            hardware_availability(&source),
            source.asked.load(Ordering::SeqCst),
        )
    }

    /// The tier that the selection gives on a machine whose OS store is present.
    fn tier_of(kind: FactorKind, available: Availability) -> FirstRunTier {
        select_first_run_tier(answer_of(kind, available).0, || Availability::Present)
    }

    #[test]
    fn the_answer_of_the_security_chip_is_the_hardware_answer() {
        let interrupted = TemporaryReason::ServiceInterrupted;
        for (available, tier) in [
            (Availability::Present, FirstRunTier::Hardware),
            (Availability::Absent, FirstRunTier::OsKeychain),
            (
                Availability::Temporary(interrupted),
                FirstRunTier::Retry(interrupted),
            ),
        ] {
            assert_eq!(
                answer_of(FactorKind::MacosSeHybrid, available),
                (available, 1)
            );
            assert_eq!(tier_of(FactorKind::MacosSeHybrid, available), tier);
        }
    }

    #[test]
    fn a_source_of_any_other_kind_is_absent_and_not_asked() {
        for kind in [
            FactorKind::WindowsTpm,
            FactorKind::WindowsTpmRsa,
            FactorKind::LinuxTpm,
            FactorKind::OsKeychain,
            FactorKind::None,
        ] {
            for available in [Availability::Present, Availability::Temporary(LOCKED)] {
                assert_eq!(answer_of(kind, available), (Availability::Absent, 0));
                assert_eq!(tier_of(kind, available), FirstRunTier::OsKeychain);
            }
        }
    }

    #[test]
    fn first_run_selection_table() {
        assert_eq!(
            select_first_run_tier(Availability::Present, || panic!("T1 not asked")),
            FirstRunTier::Hardware
        );
        assert_eq!(
            select_first_run_tier(Availability::Absent, || Availability::Present),
            FirstRunTier::OsKeychain
        );
        assert_eq!(
            select_first_run_tier(Availability::Absent, || Availability::Absent),
            FirstRunTier::PasswordOnly
        );
    }

    #[test]
    fn a_temporary_answer_never_selects_a_lower_tier() {
        assert_eq!(
            select_first_run_tier(Availability::Temporary(LOCKED), || panic!("T1 not asked")),
            FirstRunTier::Retry(LOCKED)
        );
        assert_eq!(
            select_first_run_tier(Availability::Absent, || Availability::Temporary(LOCKED)),
            FirstRunTier::Retry(LOCKED)
        );
    }
}
