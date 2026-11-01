// SPDX-License-Identifier: AGPL-3.0-only
//! The two ways a device leaves an account on its own say-so (ADR 0027
//! sections 2.3 and 2.4; card PS-804), each behind the password confirmation
//! of card PS-401:
//!
//! - [`Profile::sign_own_key_revocation`] signs the `DeviceList` that revokes
//!   **this device's own key**. It is the one revocation a standby device may
//!   make; an active device may make it too; a removed device (its own key is
//!   already revoked) signs nothing. Publishing the record and the rotation of
//!   the mailbox write keys that follows are the revoke flow of card PS-025.
//! - [`Profile::delete_this_device_profile`] removes the profile of this
//!   device: the database, its sidecars, the key file and every locator,
//!   under the profile lock it holds (card PS-865). The identity itself
//!   stays in the network: only the data of this device goes (ADR 0020, the
//!   account deletion row of the store policies).
//!
//! A removed device keeps its data until the user asks for this deletion; the
//! removed state itself wipes nothing (ADR 0027 section 2.4).

use pigeon_core::revoked_list::RevokedDeviceList;
use pigeon_crypto::{
    account::AccountId,
    identity_records::device_list::{DeviceSet, observation::observed_set::ObservedKeyState},
};
use pigeon_store::{error::StoreError, key_files::PlatformFiles};

use super::{Profile, ProfileError, UserAuthorization, own_standing::OwnKeyStanding};
use crate::{
    error::SdkError,
    profile::AuthorizationError,
    revocation::{RevocationError, sign_revocation},
};

/// Why this device could not leave the account.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OwnExitError {
    /// The standing of this device forbids it: removed already, or the lists
    /// cannot be joined. No variant carries a key.
    #[error(transparent)]
    Refused(#[from] SdkError),
    /// The password confirmation was made for another account or device, or the
    /// list could not be signed.
    #[error(transparent)]
    Revocation(#[from] RevocationError),
    /// The profile's own seed could not be opened.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// A file of the profile could not be removed; the key file goes only
    /// after every database file, and the locators only after the key file,
    /// so the profile can still be opened.
    #[error("a file of this device's profile could not be removed ({0:?})")]
    FilesNotRemoved(std::io::ErrorKind),
}

impl From<AuthorizationError> for OwnExitError {
    fn from(error: AuthorizationError) -> Self {
        Self::Revocation(RevocationError::Authorization(error))
    }
}

impl Profile {
    /// Signs `DeviceList` v+1 that revokes this device's own key, on top of the
    /// join of `listed` and the list this profile kept, above the higher of
    /// `version_floor` and the kept version. Returns the record; it publishes
    /// nothing (card PS-025) and keeps nothing.
    ///
    /// Allowed for an active and for a standby device, refused for a removed
    /// one: removed in the observed set (ADR 0027 section 2.4) or in the join
    /// of `listed` and the kept list. The standing is checked first;
    /// `authorization` is spent by the signing that follows (it must be this
    /// profile's), and a refused call consumes it all the same.
    ///
    /// # Errors
    /// [`OwnExitError::Refused`] with [`SdkError::OwnDeviceRemoved`] for a
    /// removed device; [`OwnExitError::Revocation`] for another device's
    /// confirmation or a list that cannot be built; [`OwnExitError::Profile`]
    /// when the seed cannot be opened.
    pub fn sign_own_key_revocation(
        &self,
        authorization: UserAuthorization,
        listed: &DeviceSet,
        version_floor: u64,
    ) -> Result<RevokedDeviceList, OwnExitError> {
        self.refuse_sending_when_removed()?;
        let account = self.stored_account()?;
        let account_id = account.account_id().map_err(SdkError::from)?;
        if self.own_key_standing_in(&account_id, listed)? == OwnKeyStanding::Removed {
            return Err(SdkError::OwnDeviceRemoved.into());
        }
        let mut joined = listed.clone();
        let mut floor = version_floor;
        if let Some(kept) = self.published_records(&account_id)? {
            joined = joined
                .merge(kept.device_list().devices())
                .map_err(SdkError::from)?;
            floor = floor.max(kept.device_list().version());
        }
        let own_key = self
            .device()
            .auth_key()
            .public_key()
            .map_err(SdkError::from)?;
        Ok(sign_revocation(
            authorization,
            &account,
            &own_key,
            &joined,
            floor,
        )?)
    }

    /// Removes the profile of this device from the disk: the database, its
    /// sidecars, the key file and the locator of every kind. It is final for
    /// this device and changes nothing in the network: the account stays,
    /// this device's key stays listed until a remaining device revokes it.
    ///
    /// `authorization` is spent first (it must be this profile's). The
    /// database is closed before its files go, and the profile lock is held
    /// until the last file went (card PS-865): no other process opens or
    /// creates the profile in between.
    ///
    /// # Errors
    /// [`OwnExitError::Revocation`] with an authorization error for another
    /// device's confirmation, [`OwnExitError::Profile`] when the seed cannot be
    /// opened or the profile path cannot be resolved,
    /// [`OwnExitError::FilesNotRemoved`] when a file stays.
    pub fn delete_this_device_profile(
        self,
        authorization: UserAuthorization,
    ) -> Result<(), OwnExitError> {
        let account = self.stored_account()?;
        authorization.spend_for(&account)?;
        self.remove_files(&PlatformFiles)
            .map_err(|error| match error {
                ProfileError::Store(StoreError::Io(kind)) => OwnExitError::FilesNotRemoved(kind),
                other => OwnExitError::Profile(other),
            })
    }

    /// The account of this profile, derived from its seed when it opened.
    /// Paths that take a profile next to an account check the two are one
    /// (the linking send, ADR 0027 section 2.4).
    #[must_use]
    pub(crate) const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// Whether this device was removed from the account: its own key is revoked
    /// in the observed set (ADR 0027 section 2.4). A removed device sends
    /// nothing for the account. Reads the observed set under the account id
    /// the profile derived at open: the seed is not unsealed per send (review
    /// SL-PS804 L4).
    ///
    /// # Errors
    /// [`SdkError`] when the stored observed set cannot be read.
    pub(crate) fn own_device_is_removed(&self) -> Result<bool, SdkError> {
        let own_key = self.device().auth_key().public_key()?;
        Ok(self
            .observed_device_set(&self.account_id)?
            .status(&own_key)
            .map(|(_, state)| state)
            == Some(ObservedKeyState::Revoked))
    }

    /// The one refusal of the removed state (ADR 0027 section 2.4): every path
    /// that sends for the account, or signs with the device key, calls it
    /// first, and the source test `every_send_path_refuses_a_removed_device`
    /// holds that list.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device; the errors of
    /// [`Profile::own_device_is_removed`].
    pub(crate) fn refuse_sending_when_removed(&self) -> Result<(), SdkError> {
        if self.own_device_is_removed()? {
            return Err(SdkError::OwnDeviceRemoved);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
