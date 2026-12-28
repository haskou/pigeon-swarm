// SPDX-License-Identifier: AGPL-3.0-only
//! The checks and the publication of one revocation, of another device's key or of the own one
//! (spec section 3.2, "Revoking a device"). `revoke_in_networks` is the one caller: it checks once
//! and sends the one signed list to every network of the account.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};

use crate::{
    directory::DirectoryClient,
    error::{RecordCause, SdkError},
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject, PublishFailure,
        publish_noting_the_keep,
    },
    port::DirectoryNode,
    profile::{Profile, SpentAuthorization, UserAuthorization, own_records::PublishedRecords},
    revocation::{RevocationError, Revoked},
};

/// A revocation whose checks passed, before anything was read from the network or signed.
pub(super) struct CheckedRevocation<'a> {
    account: &'a Account,
    profile: &'a Profile,
    account_id: AccountId,
    kept: PublishedRecords,
    target: Option<DeviceAuthPublicKey>,
}

impl<'a> CheckedRevocation<'a> {
    /// The checks of every revocation, in this order: the authorization is spent for `account`;
    /// for another device's key, the profile's listing must be confirmed; the standing of this
    /// device allows the revocation.
    pub(super) fn check(
        account: &'a Account,
        profile: &'a Profile,
        authorization: UserAuthorization,
        target: Option<DeviceAuthPublicKey>,
    ) -> Result<(Self, SpentAuthorization), RevocationError> {
        let spent = authorization.spend_for(account)?;
        if target.is_some() {
            // An unconfirmed listing is no usable identity (ADR 0025 2.8.4).
            profile.refuse_unconfirmed_listing()?;
        }
        let account_id = account.account_id().map_err(SdkError::from)?;
        let kept =
            profile
                .published_records_crypto(&account_id)?
                .ok_or(SdkError::OwnRecordInvalid(RecordCause(
                    pigeon_crypto::error::RecordError::InvalidJoinState,
                )))?;
        let own_key = profile.signer().public_key().map_err(SdkError::from)?;
        // A standby device revokes only its own key.
        profile.refuse_revoking_unless_allowed(&account_id, &[], &target.unwrap_or(own_key))?;
        let checked = Self {
            account,
            profile,
            account_id,
            kept,
            target,
        };
        Ok((checked, spent))
    }

    /// The account, its keys and its identity document, as a publication names them.
    pub(super) fn subject(&self) -> OwnListSubject<'_> {
        OwnListSubject {
            account: self.account,
            account_id: &self.account_id,
            keys: self.kept.identity_doc_crypto().keys(),
            identity_doc_bytes: self.kept.identity_doc_bytes(),
        }
    }

    /// Signs, keeps and publishes the list over `directory`. `served` holds the lists the caller
    /// just fetched, the one of `directory` first.
    pub(super) async fn publish<N: DirectoryNode>(
        &self,
        spent: SpentAuthorization,
        directory: &mut DirectoryClient<N>,
        served: &[VerifiedOwnList],
    ) -> Result<Revoked, RevocationError> {
        let operation = match self.target {
            Some(key) => OwnListOperation::DeviceRevocation { spent, key, served },
            None => OwnListOperation::OwnKeyRevocation { spent, served },
        };
        let published =
            publish_noting_the_keep(directory, self.profile, &self.subject(), operation).await;
        match published.map_err(RevocationError::from)? {
            OwnListOutcome::Published { version, .. } => Ok(Revoked {
                version,
                published: true,
            }),
            OwnListOutcome::Settled { version }
            | OwnListOutcome::Confirmed {
                list_version: version,
            } => Ok(Revoked {
                version,
                published: false,
            }),
            OwnListOutcome::KeyRevoked => Err(SdkError::OwnDeviceRemoved.into()),
        }
    }

    /// The version of the list the profile keeps now.
    pub(super) fn kept_version(&self) -> Result<u64, SdkError> {
        self.profile
            .published_records_crypto(&self.account_id)?
            .map(|kept| kept.core_list().version())
            .ok_or(SdkError::OwnRecordsNotPublished)
    }
}

impl From<PublishFailure> for RevocationError {
    /// The error of a revocation, from the error of the publication and its
    /// kept fact: after a keep, the typed ends of the rounds (`STALE`,
    /// `CONFLICT`, the bound of lists) exist only because a list was kept, and
    /// every other error is [`RevocationError::Kept`]; before it,
    /// [`RevocationError::Sdk`].
    fn from(failure: PublishFailure) -> Self {
        let PublishFailure { error, kept } = failure;
        match error {
            OwnListError::StaleNotConfirmed => Self::StaleNotConfirmed,
            OwnListError::ConflictNotResolved => Self::DeviceListConflict,
            OwnListError::VersionFloorNotReached => Self::VersionFloorNotReached,
            other if kept => Self::Kept(other.into()),
            other => Self::Sdk(other.into()),
        }
    }
}
