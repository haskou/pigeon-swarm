// SPDX-License-Identifier: AGPL-3.0-only
//! The tier selection at first run (ADR 0008 section 2.3 rule 3): T0 if the
//! platform adapter reports it, else T1 if the OS store answers, else T2 with a
//! mandatory password. Only [`Availability::Absent`] moves down a tier: a
//! temporary answer shows the retryable message and offers a lower tier only as
//! an explicit user choice, which is not this function's to make.

use super::{Availability, TemporaryReason};

/// What the T0 adapter of this target reports at first run (ADR 0008 section
/// 2.3 rule 3, holder SL-HOLD-PS959 H3): [`Availability::Absent`] on every
/// target until the hardware adapters of cards PS-094, PS-095 and PS-096 land
/// and replace this answer, so the selection asks the OS store next. Takes no
/// argument and does no I/O, so a caller holds no target `cfg` and no literal of
/// its own.
#[must_use]
pub const fn hardware_availability() -> Availability {
    Availability::Absent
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
    use super::*;

    const LOCKED: TemporaryReason = TemporaryReason::StoreLocked;

    #[test]
    fn hardware_availability_is_absent_on_this_target() {
        assert_eq!(hardware_availability(), Availability::Absent);
        assert_eq!(
            select_first_run_tier(hardware_availability(), || Availability::Absent),
            FirstRunTier::PasswordOnly
        );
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
