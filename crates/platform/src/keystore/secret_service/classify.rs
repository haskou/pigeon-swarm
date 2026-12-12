// SPDX-License-Identifier: AGPL-3.0-only
//! The error table of the Secret Service adapter.
//!
//! ADR 0008 section 2.7 holds the table and the names, measured on
//! `gnome-keyring` 42.1 and `dbus-daemon` 1.14.10. Pure: it reads an error
//! name, never a value. Anything it does not know is temporary, never key
//! loss; both tables match every [`BusError`] class with no wildcard arm.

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
/// The adapter went wrong itself (output that cannot be a factor, a call it
/// made wrongly): temporary, never key loss.
pub(super) const ADAPTER_FAULT: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);

/// Why an operation of the adapter stopped: a [`BusError`], or an answer the
/// adapter has itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum BusFailure {
    /// The bus stopped the operation, for the reason of [`BusError`].
    Bus(BusError),
    /// The adapter has the answer itself (a locked item, an ambiguous match).
    Answered(FactorSourceError),
}

impl BusFailure {
    /// A reply the adapter cannot read: as a malformed reply of the bus.
    pub(super) const UNREADABLE_REPLY: Self = Self::Bus(BusError::Unclassified);
    /// The store is locked: the answer of the adapter.
    pub(super) const STORE_LOCKED: Self = Self::Answered(STORE_LOCKED);
    /// The adapter cannot classify the state: the answer of the adapter.
    pub(super) const UNCLASSIFIED: Self = Self::Answered(UNCLASSIFIED);
}

impl From<BusError> for BusFailure {
    fn from(error: BusError) -> Self {
        Self::Bus(error)
    }
}

/// The answer a `SearchItems` race error left after its repeats becomes: the
/// answer of `Named(UnknownMethod)` in every table below, in a form that
/// [`delete_outcome_of`] can never read as deleted.
const EXHAUSTED_SEARCH: FactorSourceError = UNCLASSIFIED;

/// The answer of `available` to `failure` (ADR 0008 section 2.3 rule 3): only
/// no bus and no service are [`Availability::Absent`]. An owner that left, or
/// a peer that cannot be checked (a transient read failure, a client that is
/// `nobody`), is temporary: a bus was there, so a first-run `Absent` would set
/// up T2 for good on it (ADR 0008 section 2.3 rules 1 and 3).
#[deny(clippy::wildcard_enum_match_arm)]
pub(super) fn availability_of(failure: &BusFailure) -> Availability {
    match failure {
        BusFailure::Bus(BusError::NoBus) => Availability::Absent,
        BusFailure::Bus(BusError::Named(name)) if is_a_missing_service(name) => {
            Availability::Absent
        }
        BusFailure::Bus(
            BusError::Stalled
            | BusError::Named(_)
            | BusError::OwnerLeft
            | BusError::PeerUncheckable
            | BusError::Unclassified
            | BusError::SearchRaceExhausted,
        )
        | BusFailure::Answered(_) => match store_error_of(failure) {
            FactorSourceError::Temporary(reason) => Availability::Temporary(reason),
            FactorSourceError::KeyLost(_) => Availability::Temporary(TemporaryReason::Unclassified),
        },
    }
}

/// The error of `create`, `raw_output` and `remove` for `failure`: the same
/// failures that are `Absent` at first run are temporary here, never key loss,
/// because the profile already depends on the item (ADR 0008 section 2.3 rule 1).
/// A stall or an owner that left is `ServiceInterrupted`: a store was there.
#[deny(clippy::wildcard_enum_match_arm)]
pub(super) fn store_error_of(failure: &BusFailure) -> FactorSourceError {
    match failure {
        BusFailure::Bus(BusError::NoBus) => SERVICE_UNAVAILABLE,
        BusFailure::Bus(BusError::Stalled | BusError::OwnerLeft) => SERVICE_INTERRUPTED,
        BusFailure::Bus(BusError::Named(name)) if is_a_missing_service(name) => SERVICE_UNAVAILABLE,
        BusFailure::Bus(BusError::Named(name)) if name == IS_LOCKED => STORE_LOCKED,
        BusFailure::Bus(BusError::Named(name)) if name == NO_SESSION => ADAPTER_FAULT,
        BusFailure::Bus(BusError::SearchRaceExhausted) => EXHAUSTED_SEARCH,
        BusFailure::Bus(
            BusError::Named(_) | BusError::Unclassified | BusError::PeerUncheckable,
        ) => UNCLASSIFIED,
        BusFailure::Answered(error) => *error,
    }
}

/// The outcome of `Item.Delete` failing with `failure`: an item that is already
/// gone is the success the port asks for.
pub(super) fn delete_outcome_of(failure: &BusFailure) -> Result<(), BusFailure> {
    match failure {
        BusFailure::Bus(BusError::Named(name)) if name == UNKNOWN_METHOD => Ok(()),
        other => Err(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::KeyLossReason;

    /// The two names that say no one owns the service, as `dbus-daemon` sends
    /// them; `pigeon-secret-bus` keeps its own copy private.
    const SERVICE_UNKNOWN: &str = "org.freedesktop.DBus.Error.ServiceUnknown";
    const NAME_HAS_NO_OWNER: &str = "org.freedesktop.DBus.Error.NameHasNoOwner";

    fn named(name: &str) -> BusFailure {
        BusFailure::Bus(BusError::Named(name.to_owned()))
    }

    /// `failure` gives `availability` in `available` and `store_error` in every
    /// store call.
    fn assert_row(
        failure: &BusFailure,
        availability: Availability,
        store_error: FactorSourceError,
    ) {
        assert_eq!(availability_of(failure), availability, "{failure:?}");
        assert_eq!(store_error_of(failure), store_error, "{failure:?}");
    }

    #[test]
    fn a_bus_error_is_carried_as_it_is() {
        for error in [BusError::NoBus, BusError::SearchRaceExhausted] {
            assert_eq!(BusFailure::from(error.clone()), BusFailure::Bus(error));
        }
    }

    /// Spec section 3.15.5, Bounds: no bus at the first call says that no store
    /// is there; at unlock the profile depends on the item, so it is temporary.
    #[test]
    fn no_bus_is_absent_at_first_run_and_unavailable_in_a_store_call() {
        assert_row(
            &BusFailure::Bus(BusError::NoBus),
            Availability::Absent,
            SERVICE_UNAVAILABLE,
        );
    }

    /// A peer that was reached and did not finish is interrupted, in
    /// `available` and in every store call.
    #[test]
    fn a_stalled_call_is_service_interrupted() {
        assert_row(
            &BusFailure::Bus(BusError::Stalled),
            Availability::Temporary(TemporaryReason::ServiceInterrupted),
            SERVICE_INTERRUPTED,
        );
    }

    /// The names of a missing service are absent at first run; a locked store,
    /// a missing session and every other name are temporary, never key loss.
    #[test]
    fn a_named_error_answers_by_its_name() {
        let temporary = Availability::Temporary;
        let rows = [
            (SERVICE_UNKNOWN, Availability::Absent, SERVICE_UNAVAILABLE),
            (NAME_HAS_NO_OWNER, Availability::Absent, SERVICE_UNAVAILABLE),
            (
                IS_LOCKED,
                temporary(TemporaryReason::StoreLocked),
                STORE_LOCKED,
            ),
            (
                NO_SESSION,
                temporary(TemporaryReason::AdapterFault),
                ADAPTER_FAULT,
            ),
            (
                UNKNOWN_METHOD,
                temporary(TemporaryReason::Unclassified),
                UNCLASSIFIED,
            ),
            (
                "org.example.Unknown",
                temporary(TemporaryReason::Unclassified),
                UNCLASSIFIED,
            ),
            ("", temporary(TemporaryReason::Unclassified), UNCLASSIFIED),
        ];
        for (name, availability, store_error) in rows {
            assert_row(&named(name), availability, store_error);
        }
    }

    /// The Secret Service was there a call ago: never `Absent`.
    #[test]
    fn an_owner_that_left_is_service_interrupted_never_absent() {
        assert_row(
            &BusFailure::Bus(BusError::OwnerLeft),
            Availability::Temporary(TemporaryReason::ServiceInterrupted),
            SERVICE_INTERRUPTED,
        );
    }

    #[test]
    fn an_uncheckable_peer_is_temporary_unclassified_never_absent_or_key_loss() {
        assert_row(
            &BusFailure::Bus(BusError::PeerUncheckable),
            Availability::Temporary(TemporaryReason::Unclassified),
            UNCLASSIFIED,
        );
    }

    #[test]
    fn an_unclassified_bus_error_is_temporary_never_key_loss() {
        assert_row(
            &BusFailure::Bus(BusError::Unclassified),
            Availability::Temporary(TemporaryReason::Unclassified),
            UNCLASSIFIED,
        );
        assert_eq!(
            BusFailure::UNREADABLE_REPLY,
            BusFailure::Bus(BusError::Unclassified)
        );
    }

    /// An exhausted search answers as its race error, `UnknownMethod`, and is
    /// never read as a deleted item.
    #[test]
    fn an_exhausted_search_is_never_deleted_and_answers_as_its_race_error() {
        let exhausted = BusFailure::Bus(BusError::SearchRaceExhausted);
        assert_row(
            &exhausted,
            Availability::Temporary(TemporaryReason::Unclassified),
            UNCLASSIFIED,
        );
        let unknown_method = named(UNKNOWN_METHOD);
        assert_eq!(store_error_of(&exhausted), store_error_of(&unknown_method));
        assert_eq!(
            availability_of(&exhausted),
            availability_of(&unknown_method)
        );
        assert_eq!(delete_outcome_of(&exhausted), Err(exhausted.clone()));
    }

    /// The answer of the adapter is its own error; a key loss is never an
    /// availability.
    #[test]
    fn an_answer_of_the_adapter_is_its_own_error() {
        assert_row(
            &BusFailure::Answered(STORE_LOCKED),
            Availability::Temporary(TemporaryReason::StoreLocked),
            STORE_LOCKED,
        );
        let key_lost = FactorSourceError::KeyLost(KeyLossReason::KeyMissing);
        assert_row(
            &BusFailure::Answered(key_lost),
            Availability::Temporary(TemporaryReason::Unclassified),
            key_lost,
        );
    }

    #[test]
    fn an_object_gone_error_on_remove_is_ok() {
        assert_eq!(delete_outcome_of(&named(UNKNOWN_METHOD)), Ok(()));
    }

    #[test]
    fn a_failed_delete_of_another_kind_stays_a_failure() {
        for failure in [
            named(IS_LOCKED),
            BusFailure::Bus(BusError::Stalled),
            BusFailure::Bus(BusError::OwnerLeft),
            BusFailure::Bus(BusError::PeerUncheckable),
        ] {
            assert_eq!(delete_outcome_of(&failure), Err(failure.clone()));
        }
    }
}
