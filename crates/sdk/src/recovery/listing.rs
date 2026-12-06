// SPDX-License-Identifier: AGPL-3.0-only
//! Listing the new device: `DeviceList` v+1, published first (ADR 0014 section
//! 2.4, "Linking order"), with the answers a node gives when other devices
//! published meanwhile (`STALE`, ADR 0014 section 2.9) and `CONFLICT` (ADR 0014
//! section 2.4, merged by the rounds of the finishing).
//!
//! The rounds are the shared publication of the own list
//! ([`crate::own_list::publish_own_device_list`]); this module
//! builds the recovery's operations from the context of the recovery and maps
//! the ends of the publication to [`RecoveryError`].

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    account::AccountId, device_auth::DeviceAuthPublicKey, identity_records::AccountKeys,
};

use super::{TypedSeedProof, error::RecoveryError};
use crate::{
    directory::DirectoryClient,
    error::{RecordCause, SdkError},
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject, publish_own_device_list,
    },
    port::DirectoryNode,
    profile::Profile,
};

/// Everything the publication of the list needs, borrowed from the recovery.
pub(super) struct ListingContext<'recovery> {
    pub(super) account: &'recovery Account,
    pub(super) account_id: &'recovery AccountId,
    pub(super) keys: &'recovery AccountKeys,
    pub(super) device_key: DeviceAuthPublicKey,
    pub(super) profile: &'recovery Profile,
    pub(super) identity_doc_bytes: &'recovery [u8],
}

impl ListingContext<'_> {
    /// What the shared publication acts for.
    pub(super) const fn subject(&self) -> OwnListSubject<'_> {
        OwnListSubject {
            account: self.account,
            account_id: self.account_id,
            keys: self.keys,
            identity_doc_bytes: self.identity_doc_bytes,
        }
    }
}

/// Signs `DeviceList` v+1 with the new device, stores the exact bytes in the
/// profile **before** they leave (a record is signed once per
/// version), and publishes them; the result is the version the node took. On
/// `STALE` it reads the list the node serves, joins it to what it knew, and
/// signs again above the version of that verified list. `first` is the list
/// the recovery fetched when it began.
///
/// **The first keep carries the unconfirmed mark** (ADR 0025 2.8.4, the
/// recovery paragraph, point 1): from that write on a request with a list of
/// this device may have left, so every later failure keeps the profile, and the
/// mark is cleared only by the read-back of a verified list that a node serves.
/// Nothing here looks at *which* error ended a request: a refusal, a lost
/// answer and a list not served back all leave the profile with the mark, to
/// be finished or given up. A `CONFLICT` goes on as the rounds of the
/// finishing, with the lists signed so far counted against the bound of LV15.
///
/// # Errors
/// [`RecoveryError::DeviceIdTaken`] when the list the node serves holds an
/// active key under the id this device chose, or when the merge after a
/// `CONFLICT` shows the key revoked;
/// [`RecoveryError::DeviceListConflict`] when the node answers `CONFLICT` and
/// serves no newer list that explains it;
/// [`RecoveryError::VersionFloorNotReached`] when the bound of lists was
/// signed, `STALE` and `CONFLICT` rounds counted together;
/// [`RecoveryError::StaleNotConfirmed`] when the list the node serves does not
/// show the newer version `STALE` reported;
/// [`SdkError::NotServedBack`] when the node serves other bytes than it was
/// given; [`RecoveryError::DeviceList`] for a served list that does not
/// verify; [`RecoveryError::Sdk`] for the profile and the transport.
pub(super) async fn publish_listing<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
    proof: TypedSeedProof,
    first: &VerifiedOwnList,
) -> Result<u64, RecoveryError> {
    let outcome = publish_own_device_list(
        directory,
        context.profile,
        &context.subject(),
        OwnListOperation::RecoveryListing {
            proof,
            device_key: context.device_key,
            first,
        },
    )
    .await?;
    match outcome {
        OwnListOutcome::Published { version, .. }
        | OwnListOutcome::Confirmed {
            list_version: version,
        } => Ok(version),
        // The listing settles at the finishing: the key was revoked.
        OwnListOutcome::KeyRevoked => Err(RecoveryError::DeviceIdTaken),
        OwnListOutcome::Settled { .. } => Err(SdkError::OwnRecordInvalid(RecordCause(
            pigeon_crypto::error::RecordError::InvalidJoinState,
        ))
        .into()),
    }
}

impl From<OwnListError> for RecoveryError {
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "`OwnListError` is an error enum, not a state: the named variants map and every other one is passed on as it is"
    )]
    fn from(error: OwnListError) -> Self {
        match error {
            OwnListError::DeviceIdTaken => Self::DeviceIdTaken,
            OwnListError::ConflictNotResolved => Self::DeviceListConflict,
            OwnListError::StaleNotConfirmed => Self::StaleNotConfirmed,
            OwnListError::VersionFloorNotReached => Self::VersionFloorNotReached,
            OwnListError::DeviceListMissing(_) => Self::DeviceListMissing,
            OwnListError::ServedInvalid(record) => Self::DeviceList(RecordCause(record)),
            OwnListError::WrongWitness => Self::GateRefused,
            OwnListError::Sdk(error) => Self::Sdk(error),
            OwnListError::Signing(error) => Self::Sdk(error.into()),
            other => Self::Sdk(other.into()),
        }
    }
}
