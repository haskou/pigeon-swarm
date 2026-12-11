// SPDX-License-Identifier: AGPL-3.0-only
//! The error table of the Secret Service adapter (ADR 0008 section 2.7; names
//! measured on `gnome-keyring` 42.1 and `dbus-daemon`
//! 1.14.10). Pure: it reads an error name, never a value, and carries nothing
//! from the reply but the name ([`BusError`] keeps nothing else). Anything it
//! does not know is [`TemporaryReason::Unclassified`], never key loss (ADR 0008
//! section 2.3 rule 1).
//! A peer that was reached but did not finish is [`TemporaryReason::ServiceInterrupted`],
//! apart from no service at all, so that no caller reads a stall as a missing store
//! (spec section 3.15.5, Bounds).

use pigeon_secret_bus::{BusError, UNKNOWN_METHOD, is_a_missing_service};

use crate::keystore::{Availability, FactorSourceError, TemporaryReason};

/// The collection or item is locked.
const IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";
/// The session of the call does not exist: the adapter asked wrongly.
const NO_SESSION: &str = "org.freedesktop.Secret.Error.NoSession";

const SERVICE_UNAVAILABLE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);
const SERVICE_INTERRUPTED: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceInterrupted);
const STORE_LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);
const ADAPTER_FAULT: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);

/// Why an operation of the adapter stopped: a [`BusError`], or an answer the
/// adapter has itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BusFailure {
    /// No usable bus here: a refused address, no socket, a refused connection, or
    /// a socket of another uid.
    NoBus,
    /// The peer did not answer in time, or the backlog is full.
    Stalled,
    /// The service answered with this D-Bus error name.
    Named(String),
    /// The adapter has the answer itself (a locked item, an ambiguous match).
    Answered(FactorSourceError),
    /// The owner the operation was pinned to left the bus mid-operation: a call
    /// to its unique name answered `ServiceUnknown` or `NameHasNoOwner`.
    /// Temporary in every operation, `available`
    /// included: the Secret Service was there a call ago, so a first-run `Absent`
    /// would set up T2 for good (ADR 0008 section 2.3 rule 3).
    OwnerLeft,
    /// The peer cannot be told from another user: this client runs as the kernel
    /// overflow uid, or the overflow uid file cannot be read (ADR 0008 section 2.7).
    /// Temporary, never `Absent`: a bus exists, so a first-run
    /// `Absent` would set up T2 for good on a transient read failure or a client
    /// that is `nobody` (ADR 0008 section 2.3 rules 1 and 3).
    PeerUncheckable,
    /// Anything else: an I/O error, a malformed reply, a new `zbus` error.
    Unclassified,
}

/// The answer a `SearchItems` race error left after its repeats becomes: the
/// answer of `Named(UnknownMethod)` in every table below, in a form that
/// [`delete_outcome_of`] can never read as deleted.
const EXHAUSTED_SEARCH: FactorSourceError = UNCLASSIFIED;

impl From<BusError> for BusFailure {
    fn from(error: BusError) -> Self {
        match error {
            BusError::NoBus => Self::NoBus,
            BusError::Stalled => Self::Stalled,
            BusError::Named(name) => Self::Named(name),
            BusError::OwnerLeft => Self::OwnerLeft,
            BusError::PeerUncheckable => Self::PeerUncheckable,
            BusError::Unclassified => Self::Unclassified,
            BusError::SearchRaceExhausted => Self::Answered(EXHAUSTED_SEARCH),
        }
    }
}

/// The answer of `available` to `failure` (ADR 0008 section 2.3 rule 3): only no
/// bus and no service are [`Availability::Absent`].
pub(super) fn availability_of(failure: &BusFailure) -> Availability {
    match failure {
        BusFailure::NoBus => Availability::Absent,
        BusFailure::Named(name) if is_a_missing_service(name) => Availability::Absent,
        other => match store_error_of(other) {
            FactorSourceError::Temporary(reason) => Availability::Temporary(reason),
            FactorSourceError::KeyLost(_) => Availability::Temporary(TemporaryReason::Unclassified),
        },
    }
}

/// The error of `create`, `raw_output` and `remove` for `failure`: the same
/// failures that are `Absent` at first run are temporary here, never key loss,
/// because the profile already depends on the item (ADR 0008 section 2.3 rule 1).
/// A stall or an owner that left is `ServiceInterrupted`: a store was there.
pub(super) fn store_error_of(failure: &BusFailure) -> FactorSourceError {
    match failure {
        BusFailure::NoBus => SERVICE_UNAVAILABLE,
        BusFailure::Stalled | BusFailure::OwnerLeft => SERVICE_INTERRUPTED,
        BusFailure::Named(name) if is_a_missing_service(name) => SERVICE_UNAVAILABLE,
        BusFailure::Named(name) if name == IS_LOCKED => STORE_LOCKED,
        BusFailure::Named(name) if name == NO_SESSION => ADAPTER_FAULT,
        BusFailure::Answered(error) => *error,
        BusFailure::Named(_) | BusFailure::Unclassified | BusFailure::PeerUncheckable => {
            UNCLASSIFIED
        }
    }
}

/// The outcome of `Item.Delete` failing with `failure`: an item that is already
/// gone is the success the port asks for.
pub(super) fn delete_outcome_of(failure: &BusFailure) -> Result<(), BusFailure> {
    match failure {
        BusFailure::Named(name) if name == UNKNOWN_METHOD => Ok(()),
        other => Err(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bus has no such service (activation found nothing).
    const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
    /// The name has no owner.
    const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

    fn named(name: &str) -> BusFailure {
        BusFailure::Named(name.to_owned())
    }

    #[test]
    fn every_bus_error_keeps_its_row_and_an_exhausted_search_is_answered() {
        let rows = [
            (BusError::NoBus, BusFailure::NoBus),
            (BusError::Stalled, BusFailure::Stalled),
            (BusError::Named(IS_LOCKED.to_owned()), named(IS_LOCKED)),
            (BusError::OwnerLeft, BusFailure::OwnerLeft),
            (BusError::PeerUncheckable, BusFailure::PeerUncheckable),
            (BusError::Unclassified, BusFailure::Unclassified),
            (
                BusError::SearchRaceExhausted,
                BusFailure::Answered(FactorSourceError::Temporary(TemporaryReason::Unclassified)),
            ),
        ];
        for (error, failure) in rows {
            assert_eq!(BusFailure::from(error.clone()), failure, "{error:?}");
        }
    }

    #[test]
    fn an_exhausted_search_is_never_deleted_and_answers_as_its_race_error() {
        let exhausted = BusFailure::from(BusError::SearchRaceExhausted);
        let unknown_method = named(UNKNOWN_METHOD);

        assert_eq!(delete_outcome_of(&exhausted), Err(exhausted.clone()));
        assert_eq!(store_error_of(&exhausted), UNCLASSIFIED);
        assert_eq!(store_error_of(&exhausted), store_error_of(&unknown_method));
        assert_eq!(
            availability_of(&exhausted),
            Availability::Temporary(TemporaryReason::Unclassified)
        );
        assert_eq!(
            availability_of(&exhausted),
            availability_of(&unknown_method)
        );
    }

    #[test]
    fn a_locked_store_is_temporary_store_locked() {
        assert_eq!(store_error_of(&named(IS_LOCKED)), STORE_LOCKED);
        assert_eq!(
            availability_of(&named(IS_LOCKED)),
            Availability::Temporary(TemporaryReason::StoreLocked)
        );
    }

    #[test]
    fn a_missing_service_is_absent_at_first_run_and_temporary_at_unlock() {
        for failure in [
            BusFailure::NoBus,
            named(SERVICE_UNKNOWN),
            named(NAME_HAS_NO_OWNER),
        ] {
            assert_eq!(availability_of(&failure), Availability::Absent);
            assert_eq!(store_error_of(&failure), SERVICE_UNAVAILABLE);
        }
    }

    #[test]
    fn an_owner_that_left_is_temporary_in_available_never_absent() {
        assert_eq!(
            availability_of(&BusFailure::OwnerLeft),
            Availability::Temporary(TemporaryReason::ServiceInterrupted)
        );
    }

    #[test]
    fn an_owner_that_left_is_service_interrupted_on_every_store_call() {
        assert_eq!(store_error_of(&BusFailure::OwnerLeft), SERVICE_INTERRUPTED);
    }

    /// Spec section 3.15.5, Bounds: only no bus and no service at the first call
    /// say that no store is there; a peer that was reached and did not finish is
    /// interrupted, in `available` and in every store call.
    #[test]
    fn only_no_bus_or_no_service_is_unavailable_and_a_peer_that_did_not_finish_is_interrupted() {
        let rows = [
            (BusFailure::NoBus, SERVICE_UNAVAILABLE, Availability::Absent),
            (
                named(SERVICE_UNKNOWN),
                SERVICE_UNAVAILABLE,
                Availability::Absent,
            ),
            (
                named(NAME_HAS_NO_OWNER),
                SERVICE_UNAVAILABLE,
                Availability::Absent,
            ),
            (
                BusFailure::Stalled,
                SERVICE_INTERRUPTED,
                Availability::Temporary(TemporaryReason::ServiceInterrupted),
            ),
            (
                BusFailure::OwnerLeft,
                SERVICE_INTERRUPTED,
                Availability::Temporary(TemporaryReason::ServiceInterrupted),
            ),
        ];
        for (failure, store_error, availability) in rows {
            assert_eq!(store_error_of(&failure), store_error, "{failure:?}");
            assert_eq!(availability_of(&failure), availability, "{failure:?}");
        }
    }

    #[test]
    fn a_delete_whose_owner_left_stays_a_failure() {
        assert_eq!(
            delete_outcome_of(&BusFailure::OwnerLeft),
            Err(BusFailure::OwnerLeft)
        );
    }

    #[test]
    fn an_uncheckable_peer_is_temporary_unclassified_never_absent_or_key_loss() {
        assert_eq!(
            availability_of(&BusFailure::PeerUncheckable),
            Availability::Temporary(TemporaryReason::Unclassified)
        );
        assert_eq!(store_error_of(&BusFailure::PeerUncheckable), UNCLASSIFIED);
        assert_eq!(
            delete_outcome_of(&BusFailure::PeerUncheckable),
            Err(BusFailure::PeerUncheckable)
        );
    }

    #[test]
    fn every_unclassified_error_is_temporary_never_key_loss() {
        for failure in [
            named("org.example.Unknown"),
            named(""),
            named(UNKNOWN_METHOD),
            BusFailure::Unclassified,
        ] {
            assert_eq!(store_error_of(&failure), UNCLASSIFIED);
            assert_eq!(
                availability_of(&failure),
                Availability::Temporary(TemporaryReason::Unclassified)
            );
        }
    }

    #[test]
    fn an_object_gone_error_on_remove_is_ok_and_on_read_is_temporary() {
        let failure = named(UNKNOWN_METHOD);
        assert_eq!(delete_outcome_of(&failure), Ok(()));
        assert_eq!(store_error_of(&failure), UNCLASSIFIED);
    }

    #[test]
    fn a_failed_delete_of_another_kind_stays_a_failure() {
        assert_eq!(delete_outcome_of(&named(IS_LOCKED)), Err(named(IS_LOCKED)));
        assert_eq!(
            delete_outcome_of(&BusFailure::Stalled),
            Err(BusFailure::Stalled)
        );
    }

    #[test]
    fn a_stalled_call_is_service_interrupted() {
        assert_eq!(store_error_of(&BusFailure::Stalled), SERVICE_INTERRUPTED);
        assert_eq!(
            availability_of(&BusFailure::Stalled),
            Availability::Temporary(TemporaryReason::ServiceInterrupted)
        );
    }
}
