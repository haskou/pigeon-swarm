// SPDX-License-Identifier: AGPL-3.0-only
//! Publishing the revocation of another device of the account (spec section
//! 3.2, "Revoking a device"; card PS-816, H8).

use pigeon_core::account::Account;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

use super::DeviceIdentity;
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject, publish_own_device_list,
    },
    port::DirectoryNode,
    profile::{Profile, UserAuthorization},
    revocation::{RevocationError, Revoked},
};

impl DeviceIdentity {
    /// Signs, keeps and publishes the `DeviceList` that revokes `key`, the key
    /// of another device of the account, behind the password confirmation
    /// `authorization` (spec section 3.2). The list is built from the lists the
    /// profile kept and the one the node serves, every tombstone included, so
    /// no revoked key comes back; it is kept before it leaves, and the
    /// rotation of the mailbox write keys starts in the same keep (ADR 0027
    /// section 2.8, trigger b). Nothing is returned that could be published
    /// again: a second publication reads the kept list as its floor.
    ///
    /// A device that is on standby or removed revokes no other device. A key
    /// the served list shows revoked already publishes nothing.
    ///
    /// # Errors
    /// [`RevocationError::Authorization`] when the authorization was made for
    /// another account or device; [`RevocationError::Sdk`] with
    /// `OwnKeyStandby` or `OwnDeviceRemoved` for the standing of this device
    /// (nothing is sent), with `OwnRecordInvalid` when `key` is in no list and
    /// for the profile and the transport; [`RevocationError::StaleNotConfirmed`],
    /// [`RevocationError::DeviceListConflict`] and
    /// [`RevocationError::VersionFloorNotReached`] as for every publication of
    /// the own list.
    pub async fn publish_device_revocation<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
        key: &DeviceAuthPublicKey,
    ) -> Result<Revoked, RevocationError> {
        publish_revocation(
            &self.account,
            &self.profile,
            authorization,
            directory,
            Some(*key),
        )
        .await
    }
}

/// The shared body of the two revocation entries: `target` is the key of
/// another device, or `None` for the own key of the profile.
pub(crate) async fn publish_revocation<N: DirectoryNode>(
    account: &Account,
    profile: &Profile,
    authorization: UserAuthorization,
    directory: &mut DirectoryClient<N>,
    target: Option<DeviceAuthPublicKey>,
) -> Result<Revoked, RevocationError> {
    let spent = authorization.spend_for(account)?;
    let account_id = account.account_id().map_err(SdkError::from)?;
    let kept = profile
        .published_records(&account_id)?
        .ok_or(SdkError::OwnRecordInvalid(
            pigeon_crypto::error::RecordError::InvalidJoinState,
        ))?;
    let own_key = profile
        .device()
        .auth_key()
        .public_key()
        .map_err(SdkError::from)?;
    // The standing of this device is checked before anything is read from the
    // network or signed: a standby device revokes only its own key.
    profile.refuse_revoking_unless_allowed(&account_id, &[], &target.unwrap_or(own_key))?;
    let subject = OwnListSubject {
        account,
        account_id: &account_id,
        keys: kept.identity_doc().keys(),
        identity_doc_bytes: kept.identity_doc_bytes(),
    };
    let operation = match target {
        Some(key) => OwnListOperation::DeviceRevocation(spent, key),
        None => OwnListOperation::OwnKeyRevocation(spent),
    };
    match publish_own_device_list(directory, profile, &subject, operation)
        .await
        .map_err(revocation_error)?
    {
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

fn revocation_error(error: OwnListError) -> RevocationError {
    match error {
        OwnListError::StaleNotConfirmed => RevocationError::StaleNotConfirmed,
        OwnListError::ConflictNotResolved => RevocationError::DeviceListConflict,
        OwnListError::VersionFloorNotReached => RevocationError::VersionFloorNotReached,
        OwnListError::Signing(error) => RevocationError::Sdk(SdkError::from_join_signing(error)),
        other => RevocationError::Sdk(other.into()),
    }
}
