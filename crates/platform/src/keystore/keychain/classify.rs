// SPDX-License-Identifier: AGPL-3.0-only
//! The error table of the Keychain adapter (spec section 3.15.5, Error classes; every row a
//! candidate until the store runs on a Mac).
//!
//! Pure: it reads a status code of the Security framework, a probe of the keychain file and the
//! lock state read before a call, never a value. The check of the program's signature has its own
//! table ([`apple_issued`]). Every method has its own table; a status it does not list is
//! `Temporary(Unclassified)`, never key loss and never `Absent`, and `errSecMissingEntitlement`
//! (the data-protection keychain was reached, which the adapter never asks for) is
//! `Temporary(AdapterFault)` in every table.

use crate::keystore::{Availability, FactorSourceError, TemporaryReason};

/// `errSecItemNotFound`.
pub(super) const ITEM_NOT_FOUND: i32 = -25300;
/// `errSecDuplicateItem`, named for the tests: every table answers it with the rows of every
/// method.
#[cfg(test)]
pub(super) const DUPLICATE_ITEM: i32 = -25299;
/// `errSecInteractionNotAllowed`: the call would have shown a dialog.
pub(super) const INTERACTION_NOT_ALLOWED: i32 = -25308;
/// `errSecAuthFailed`.
pub(super) const AUTH_FAILED: i32 = -25293;
/// `errSecNoAccessForItem`.
pub(super) const NO_ACCESS_FOR_ITEM: i32 = -25243;
/// `errSecNoSuchKeychain`: the pinned file is not there.
pub(super) const NO_SUCH_KEYCHAIN: i32 = -25294;
/// `errSecInvalidKeychain`.
pub(super) const INVALID_KEYCHAIN: i32 = -25295;
/// `errSecCSReqFailed`: the signature of the program does not meet the requirement.
pub(super) const REQUIREMENT_FAILED: i32 = -67050;
/// `errSecCSUnsigned`: the program has no signature.
pub(super) const UNSIGNED: i32 = -67062;
/// `errSecMissingEntitlement`: the data-protection keychain was reached.
pub(super) const MISSING_ENTITLEMENT: i32 = -34018;

const STORE_LOCKED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::StoreLocked);
const PERMISSION_DENIED: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::PermissionDenied);
pub(super) const SERVICE_UNAVAILABLE: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceUnavailable);
const SERVICE_INTERRUPTED: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::ServiceInterrupted);
/// The adapter went wrong itself (a call it made wrongly, output that cannot be a factor):
/// temporary, never key loss.
pub(super) const ADAPTER_FAULT: FactorSourceError =
    FactorSourceError::Temporary(TemporaryReason::AdapterFault);
const UNCLASSIFIED: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::Unclassified);

/// Why an operation of the adapter stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CallFailure {
    /// A keychain call returned this status.
    Status(i32),
    /// The leaf could not make a call or read its answer (an argument that does not fit, an
    /// answer of another shape than the call promises).
    Malformed,
    /// A call or the operation passed its bound: the keychain was reached but did not finish.
    Bound,
    /// The system refused the worker thread of the operation.
    NoWorker,
    /// The adapter has the answer itself (a locked mark, an ambiguous match).
    Answered(FactorSourceError),
}

impl crate::keystore::t1_verdicts::WindowFailure for CallFailure {
    fn is_key_loss(&self) -> bool {
        matches!(self, Self::Answered(FactorSourceError::KeyLost(_)))
    }
}

impl CallFailure {
    /// The adapter cannot classify the state: the answer of the adapter.
    pub(super) const UNCLASSIFIED: Self = Self::Answered(UNCLASSIFIED);
}

/// The lock state of the keychain, read with its status before the call it classifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LockState {
    /// The status lacked the unlocked bit.
    Locked,
    /// The status had the unlocked bit.
    Unlocked,
}

/// The method whose table classifies a failure. A refusal of a read or a delete depends on the
/// lock state read before it: locked is the answer the user can act on, unlocked means the
/// access list or the partition refused this binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    /// `prepare_locator`.
    Prepare,
    /// `create`.
    Create,
    /// `raw_output`.
    Read(LockState),
    /// `remove`.
    Remove(LockState),
}

/// What `available` found before or at the status read of the pinned keychain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Probe {
    /// This program has no Apple-issued signature.
    NotAppleIssued,
    /// The pinned keychain file is not there (`ENOENT`).
    NoFile,
    /// The password entry of the effective uid or its home could not be read.
    NoHome,
    /// The pinned path is not a regular file.
    NotARegularFile,
    /// Any other error of the file check.
    FileError,
    /// The open or the status read failed.
    Failed(CallFailure),
    /// The state bits of the keychain.
    State {
        /// `kSecUnlockStateStatus`.
        unlocked: bool,
        /// `kSecReadPermStatus`.
        readable: bool,
        /// `kSecWritePermStatus`.
        writable: bool,
    },
}

/// Whether the check of the program's own signature proved an Apple-issued one
/// (ADR 0008 section 2.3 rule 3). Only a success is `true`, and only the two statuses that prove
/// another signer or no signature are `false`; a check without a verdict is an error, whatever
/// the tables of the keychain calls say of its status.
#[deny(clippy::wildcard_enum_match_arm)]
pub(super) const fn apple_issued(check: Result<(), CallFailure>) -> Result<bool, CallFailure> {
    match check {
        Ok(()) => Ok(true),
        Err(CallFailure::Status(REQUIREMENT_FAILED | UNSIGNED)) => Ok(false),
        Err(
            CallFailure::Status(_)
            | CallFailure::Malformed
            | CallFailure::Bound
            | CallFailure::NoWorker
            | CallFailure::Answered(_),
        ) => Err(CallFailure::UNCLASSIFIED),
    }
}

/// The answer of `available` (ADR 0008 section 2.3 rule 3): only a program without an
/// Apple-issued signature and a missing file are [`Availability::Absent`], since a first-run `Absent`
/// sets up T2 for good; a store that was there but cannot be read is temporary.
#[deny(clippy::wildcard_enum_match_arm)]
pub(super) fn availability_of(probe: Probe) -> Availability {
    let reason = match probe {
        Probe::NotAppleIssued | Probe::NoFile => return Availability::Absent,
        Probe::State {
            unlocked: true,
            readable: true,
            writable: true,
        } => return Availability::Present,
        Probe::State {
            unlocked: false, ..
        } => TemporaryReason::StoreLocked,
        Probe::Failed(CallFailure::Status(NO_SUCH_KEYCHAIN | INVALID_KEYCHAIN))
        | Probe::NoHome
        | Probe::NotARegularFile
        | Probe::FileError
        | Probe::State { unlocked: true, .. } => TemporaryReason::Unclassified,
        Probe::Failed(failure) => match common_error_of(failure) {
            FactorSourceError::Temporary(reason) => reason,
            FactorSourceError::KeyLost(_) => TemporaryReason::Unclassified,
        },
    };
    Availability::Temporary(reason)
}

/// The error of `method` for `failure`: the rows of its table, then the rows of every method.
pub(super) const fn store_error_of(failure: CallFailure, method: Method) -> FactorSourceError {
    let CallFailure::Status(status) = failure else {
        return common_error_of(failure);
    };
    match (method, status) {
        (Method::Prepare, NO_SUCH_KEYCHAIN) => SERVICE_UNAVAILABLE,
        (
            Method::Prepare | Method::Create | Method::Read(LockState::Locked),
            INTERACTION_NOT_ALLOWED,
        )
        | (
            Method::Remove(LockState::Locked),
            INTERACTION_NOT_ALLOWED | AUTH_FAILED | NO_ACCESS_FOR_ITEM,
        ) => STORE_LOCKED,
        (Method::Create, AUTH_FAILED | NO_ACCESS_FOR_ITEM)
        | (
            Method::Read(LockState::Unlocked) | Method::Remove(LockState::Unlocked),
            INTERACTION_NOT_ALLOWED | AUTH_FAILED | NO_ACCESS_FOR_ITEM,
        ) => PERMISSION_DENIED,
        _ => common_error_of(failure),
    }
}

/// The rows of every method: a passed bound was reached but not finished; the data-protection
/// keychain is an adapter bug; everything else, a duplicate and a missing item included, is
/// unclassified here (the methods read those two before they come here).
#[deny(clippy::wildcard_enum_match_arm)]
const fn common_error_of(failure: CallFailure) -> FactorSourceError {
    match failure {
        CallFailure::Bound => SERVICE_INTERRUPTED,
        CallFailure::Status(MISSING_ENTITLEMENT) => ADAPTER_FAULT,
        CallFailure::Status(_) | CallFailure::Malformed | CallFailure::NoWorker => UNCLASSIFIED,
        CallFailure::Answered(error) => error,
    }
}

#[cfg(test)]
mod tests;
