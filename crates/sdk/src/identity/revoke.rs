// SPDX-License-Identifier: AGPL-3.0-only
//! Publishing the revocation of another device of the account (spec section
//! 3.2, "Revoking a device"), from a [`DeviceIdentity`] or
//! from an opened [`Profile`]: both entries call [`publish_revocation`], the one
//! body of the checks and of the publication over one connection. `revoke_in_networks` runs the
//! same checks and the same publication for every network of the account.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};

use super::DeviceIdentity;
use crate::{
    directory::DirectoryClient,
    error::{RecordCause, SdkError},
    identifiers::DeviceAuthPublicKey as SdkDeviceAuthPublicKey,
    own_list::{
        OwnListError, OwnListOperation, OwnListOutcome, OwnListSubject, PublishFailure,
        publish_noting_the_keep,
    },
    port::DirectoryNode,
    profile::{Profile, SpentAuthorization, UserAuthorization, own_records::PublishedRecords},
    revocation::{RevocationError, Revoked},
};

impl DeviceIdentity {
    /// The [`UserAuthorization`] of the gated operations of this identity (spec
    /// section 3.2): one line over [`Profile::authorize`].
    ///
    /// # Errors
    /// As [`Profile::authorize`].
    pub fn authorize(
        &self,
        password: &[u8],
    ) -> Result<UserAuthorization, crate::profile::ProfileError> {
        self.profile.authorize(password)
    }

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
    /// the served list shows revoked already publishes nothing only when
    /// nothing is left to sign: no offered key is recorded, the served list
    /// holds the devices of the join, and the kept list is the served one or
    /// older. Otherwise the join is signed (ADR 0025 section 9.9).
    ///
    /// # Errors
    /// [`RevocationError::Authorization`] when the authorization was made for
    /// another account or device; [`RevocationError::Sdk`] with
    /// `OwnKeyStandby` or `OwnDeviceRemoved` for the standing of this device
    /// (nothing is sent), with `OwnRecordInvalid` when `key` is in no list and
    /// for the transport; [`RevocationError::Profile`] when the profile no
    /// longer opens as an identity (its listing is unconfirmed);
    /// [`RevocationError::StaleNotConfirmed`],
    /// [`RevocationError::DeviceListConflict`] and
    /// [`RevocationError::VersionFloorNotReached`] as for every publication of
    /// the own list.
    pub async fn publish_device_revocation<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
        key: &SdkDeviceAuthPublicKey,
    ) -> Result<Revoked, RevocationError> {
        publish_revocation(
            &self.account,
            &self.profile,
            authorization,
            directory,
            Some(key.to_crypto()),
        )
        .await
    }
}

impl Profile {
    /// Signs, keeps and publishes the `DeviceList` that revokes `key`, the key
    /// of another device of the account, from an opened profile, behind the
    /// password confirmation `authorization` (spec section 3.2). It is the
    /// entry of a front end after the unlock, which holds a `Profile` and no
    /// [`DeviceIdentity`]; it runs the same body as
    /// [`DeviceIdentity::publish_device_revocation`], so the list, the keep,
    /// the rotation of the mailbox write keys (ADR 0027 section 2.8, trigger b)
    /// and the checks are the same, in the same order. No signed bytes are
    /// returned.
    ///
    /// A profile whose listing is unconfirmed (a recovery that did not settle)
    /// revokes nothing, and a device that is on standby or removed revokes no
    /// other device; each is refused before anything is read from the network.
    ///
    /// # Errors
    /// As [`DeviceIdentity::publish_device_revocation`], and
    /// [`RevocationError::Profile`] when the seed of the profile cannot be
    /// opened or its listing is unconfirmed
    /// ([`ProfileError::ListingUnconfirmed`](crate::profile::ProfileError::ListingUnconfirmed)).
    pub async fn publish_device_revocation<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
        key: &SdkDeviceAuthPublicKey,
    ) -> Result<Revoked, RevocationError> {
        let account = self.stored_account()?;
        publish_revocation(
            &account,
            self,
            authorization,
            directory,
            Some(key.to_crypto()),
        )
        .await
    }
}

/// The shared body of the revocation entries over one open connection: `target` is the key of
/// another device, or `None` for the own key of the profile.
pub(crate) async fn publish_revocation<N: DirectoryNode>(
    account: &Account,
    profile: &Profile,
    authorization: UserAuthorization,
    directory: &mut DirectoryClient<N>,
    target: Option<DeviceAuthPublicKey>,
) -> Result<Revoked, RevocationError> {
    let (checked, spent) = CheckedRevocation::check(account, profile, authorization, target)?;
    checked.publish(spent, directory, &[]).await
}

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
            // An unconfirmed listing is no usable identity (ADR 0025 2.8.4); the
            // constructor of `DeviceIdentity` holds the same rule for its own
            // paths, and this entry covers the `Profile` receiver.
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
    /// just fetched, the one of `directory` first; empty, and the publication fetches it.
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
