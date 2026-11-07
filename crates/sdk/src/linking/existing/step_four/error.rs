// SPDX-License-Identifier: AGPL-3.0-only
//! Why step four of a linking (rule A9, ADR 0025 section 2.8.4) failed. No
//! variant carries a key, a grant or a record.

use crate::{
    error::{SdkError, TransportError},
    linking::LinkingError,
    own_list::OwnListError,
    profile::ProfileError,
};

/// Everything the existing device's step four can fail with. Every variant
/// except [`StepFourError::Fetch`] and [`StepFourError::NotTheAuthorizedAccount`] means the linking is over, the pending state
/// is wiped and the reply's grants are dropped; the local user starts a new
/// linking.
///
/// Whether the next own `DeviceList` revokes the offered key is **not** read
/// from the variant: a variant such as [`StepFourError::Sdk`] stands for errors
/// before and after the first request. The profile records the key before that
/// request leaves and removes it only when the linking is settled (ADR 0025 A9,
/// "Scope" and "The record of K").
#[derive(Debug, thiserror::Error)]
pub enum StepFourError {
    /// The reply broke A7 or A8 against the `DeviceList` just fetched.
    #[error(transparent)]
    Reply(#[from] LinkingError),
    /// The account's current `DeviceList` could not be fetched or did not
    /// verify. Nothing was consumed: the pending linking stays and the call may
    /// be made again until the timeout.
    #[error("the current device list could not be fetched")]
    Fetch(#[source] SdkError),
    /// The account, device or profile passed to step four is not the one the
    /// `UserAuthorization` of `send` was spent for (PS-401). Nothing was
    /// fetched, signed or stored; the pending linking stays, like after
    /// [`StepFourError::Fetch`].
    #[error("step four is not for the account and device the linking was authorized for")]
    NotTheAuthorizedAccount,
    /// The timeout of the pending linking (value LV10) was over before a
    /// `DeviceList` publish request could start, so none was sent (A9).
    #[error("the pending linking timed out before the device list was published")]
    DeadlineOver,
    /// The node answered `CONFLICT` to the `DeviceList` and serves no list
    /// newer than the ones this device knows, so there is nothing to merge
    /// (ADR 0014 section 2.4 and follow-up F6): the revocation it holds is in
    /// a list this device has not received. A `CONFLICT` with a newer served
    /// list is merged and published again, not an error.
    #[error("the node refused the device list as conflicting and serves nothing to merge")]
    DeviceListConflict,
    /// The node refused the `DeviceList` with another answer than `STALE`.
    #[error("the node refused the device list")]
    Refused(#[source] TransportError),
    /// The node kept answering `STALE`: another device publishes faster than a
    /// person links. The limit is `MAX_LISTING_ATTEMPTS` (3, ADR 0025 LV15), shared with
    /// the recovery.
    #[error("the version floor of the node was not reached")]
    VersionFloorNotReached,
    /// The node refused the `DeviceList` as `STALE`, but the list it serves
    /// does not confirm it: the reported version is above the verified served
    /// list, or the served list is no newer than the floor already known. The
    /// reported version is not signed, so nothing was signed or kept above the
    /// served list (rule A9; review SL-PS697).
    #[error("the node refused the device list as stale without a newer list to show")]
    StaleNotConfirmed,
    /// A publish request was sent and its answer did not come (a lost answer or
    /// the LV10 deadline). The list fetched afterwards does not list the key, or
    /// could not be fetched, so the grants were dropped (A9).
    #[error("the result of the device list publication is unknown")]
    OutcomeUnknown,
    /// Signing the `DeviceList` failed (no free device id, a full list, a key
    /// that is listed already) or a record of the account was refused.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// The `DeviceList` is published and lists the key, but the grants of the
    /// reply could not be stored. The device is linked; it cannot write to the
    /// mailboxes of the new device until they are given again.
    #[error("the device is listed but its grants could not be stored")]
    GrantsNotStored(#[source] ProfileError),
}

impl From<OwnListError> for StepFourError {
    fn from(error: OwnListError) -> Self {
        match error {
            OwnListError::DeadlineOver => Self::DeadlineOver,
            OwnListError::ConflictNotResolved => Self::DeviceListConflict,
            OwnListError::StaleNotConfirmed => Self::StaleNotConfirmed,
            OwnListError::VersionFloorNotReached => Self::VersionFloorNotReached,
            OwnListError::Refused(error) => Self::Refused(error),
            OwnListError::OutcomeUnknown => Self::OutcomeUnknown,
            OwnListError::Signing(error) => Self::Sdk(error.into()),
            other => Self::Sdk(other.into()),
        }
    }
}
