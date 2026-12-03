// SPDX-License-Identifier: AGPL-3.0-only
//! Why a publication of the own `DeviceList` ended without a list taken.
//! Each flow maps these to its own public error; none carries a key, a seed or
//! record bytes.

use pigeon_core::error::CoreError;
use pigeon_crypto::error::RecordError;

use crate::error::{RecordCause, SdkError, TransportError};

/// The ways [`super::publish_own_device_list`] ends without a list taken.
#[derive(Debug)]
pub(crate) enum OwnListError {
    /// The window of the linking is over: no request may start.
    DeadlineOver,
    /// The node answered `STALE` and no newer verified list confirms it.
    StaleNotConfirmed,
    /// The node answered `CONFLICT` and serves no newer list that changes the
    /// join, so signing again cannot satisfy it.
    ConflictNotResolved,
    /// [`crate::profile::own_records::MAX_LISTING_ATTEMPTS`] lists were
    /// signed in one publication.
    VersionFloorNotReached,
    /// The node refused the list with another code than `STALE` and
    /// `CONFLICT` (the linking tells it apart from a lost answer).
    Refused(TransportError),
    /// A request went out and no answer came, and the list the node serves
    /// does not show the listed key.
    OutcomeUnknown,
    /// The node serves no `DeviceList` for the account.
    DeviceListMissing(TransportError),
    /// A list a node served does not verify under the account's keys.
    ServedInvalid(RecordError),
    /// An active key holds the device id the recovering device chose.
    DeviceIdTaken,
    /// The spent authorization or the typed-seed proof is for another account
    /// or device than the publication acts for: nothing was signed.
    WrongWitness,
    /// The signer refused (a key to revoke not in the join, a key listed
    /// already, no free id, the end of the version range).
    Signing(CoreError),
    /// The profile, the store or the transport failed.
    Sdk(SdkError),
}

/// An [`OwnListError`] with the one fact the front ends need: whether a keep of
/// the publication returned `Ok` (spec section 3.2, "A revocation that no node
/// confirmed"). The engine sets it right after the keep, so it is not read
/// from the variant and holds for every error that follows the keep.
#[derive(Debug)]
pub(crate) struct PublishFailure {
    /// Why the publication ended.
    pub(crate) error: OwnListError,
    /// Whether a keep of this publication returned `Ok`: the signed list is
    /// kept on this device whatever a node answered.
    pub(crate) kept: bool,
}

impl From<SdkError> for OwnListError {
    fn from(error: SdkError) -> Self {
        Self::Sdk(error)
    }
}

impl From<TransportError> for OwnListError {
    fn from(error: TransportError) -> Self {
        Self::Sdk(error.into())
    }
}

impl From<OwnListError> for SdkError {
    /// The form of an error for a flow that has no variant of its own for it.
    fn from(error: OwnListError) -> Self {
        match error {
            OwnListError::Sdk(error) => error,
            OwnListError::ServedInvalid(record) => Self::PeerRecord(RecordCause(record)),
            OwnListError::DeviceListMissing(error) | OwnListError::Refused(error) => error.into(),
            OwnListError::Signing(error) => Self::from_join_signing(error),
            OwnListError::DeviceIdTaken => {
                Self::OwnRecordInvalid(RecordCause(RecordError::DeviceIdTaken(0)))
            }
            OwnListError::WrongWitness
            | OwnListError::DeadlineOver
            | OwnListError::StaleNotConfirmed
            | OwnListError::ConflictNotResolved
            | OwnListError::VersionFloorNotReached
            | OwnListError::OutcomeUnknown => {
                Self::OwnRecordInvalid(RecordCause(RecordError::InvalidJoinState))
            }
        }
    }
}
