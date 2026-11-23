// SPDX-License-Identifier: AGPL-3.0-only
//! The two ways a device leaves an account on its own say-so (ADR 0027
//! sections 2.3 and 2.4; card PS-804), each behind the password confirmation
//! of card PS-401:
//!
//! - [`Profile::publish_own_key_revocation`] signs, keeps and publishes the
//!   `DeviceList` that revokes
//!   **this device's own key**. It is the one revocation a standby device may
//!   make; an active device may make it too; a removed device (its own key is
//!   already revoked) signs nothing. The list records the revocation of the
//!   own key as the intended change of the operation (ADR 0027 section 2.3),
//!   so no notice is raised for it; this device is a removed one from the keep
//!   on, and it rotates nothing (section 2.8, point 4).
//! - [`Profile::delete_this_device_profile`] removes the profile of this
//!   device: the database, its sidecars, the key file, every locator and its
//!   T1 item, under the profile lock it holds (cards PS-865 and PS-963). The
//!   identity itself
//!   stays in the network: only the data of this device goes (ADR 0020, the
//!   account deletion row of the store policies).
//!
//! A removed device keeps its data until the user asks for this deletion; the
//! removed state itself wipes nothing (ADR 0027 section 2.4).

use pigeon_crypto::account::AccountId;
use pigeon_platform::keystore::{FactorSource, os_keychain_source};
use pigeon_store::{
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, PlatformFiles, ProfileRemoved},
};

use crate::profile::{KeyStoreClass, Profile, ProfileError, UserAuthorization};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identity::publish_revocation,
    port::DirectoryNode,
    profile::AuthorizationError,
    revocation::{RevocationError, Revoked},
};

/// Why this device could not leave the account.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OwnExitError {
    /// The standing of this device forbids it: removed already, or the lists
    /// cannot be joined. No variant carries a key.
    #[error(transparent)]
    Refused(#[from] SdkError),
    /// The password confirmation was made for another account or device, the
    /// list could not be signed, or the revoking list is kept and no node
    /// confirmed it ([`RevocationError::Kept`]).
    #[error(transparent)]
    Revocation(#[from] RevocationError),
    /// The profile's own seed could not be opened.
    #[error(transparent)]
    Profile(#[from] ProfileError),
    /// A file of the profile could not be removed before the key file went:
    /// the key file goes only after every database file, and the locators only
    /// after the key file, so the profile still opens, and a deletion after
    /// the next open tries again.
    #[error("a file of this device's profile could not be removed ({0:?})")]
    FilesNotRemoved(std::io::ErrorKind),
    /// The key store is not ready (locked, not answering, or still holding an
    /// unfinished set-up of this profile): nothing was removed. Retry once it is
    /// unlocked and answers (card PS-963).
    #[error("the key store is not available right now; nothing was removed")]
    KeyStoreNotReady,
    /// The profile is removed, but its item in the key store may still be
    /// there: its name stays recorded beside the removed profile, and the next
    /// clean-up at this path removes it (card PS-963).
    #[error("the profile is removed, but its key store item could not be removed yet")]
    KeyStoreItemKept,
    /// The profile is removed, and a key store locator that names no usable
    /// item was kept as it was (card PS-963).
    #[error("the profile is removed, but an unusable key store locator was kept")]
    UnusableLocatorKept,
    /// The profile is removed, and a locator file, which holds no secret, could
    /// not be removed (card PS-963).
    #[error("the profile is removed, but a locator file could not be removed")]
    LocatorKept,
}

impl From<AuthorizationError> for OwnExitError {
    fn from(error: AuthorizationError) -> Self {
        Self::Revocation(RevocationError::Authorization(error))
    }
}

impl OwnExitError {
    /// Whether a keep of the failed call returned `Ok`: the list that revokes
    /// this device's own key is kept here whatever the node answered (spec
    /// section 3.2, "A revocation that no node confirmed"). The same fact as
    /// [`RevocationError::kept`]; every other variant kept nothing. The removed
    /// device then publishes nothing for it (ADR 0027 section 2.4).
    #[must_use]
    pub const fn kept(&self) -> bool {
        match self {
            Self::Revocation(error) => error.kept(),
            Self::Refused(_)
            | Self::Profile(_)
            | Self::FilesNotRemoved(_)
            | Self::KeyStoreNotReady
            | Self::KeyStoreItemKept
            | Self::UnusableLocatorKept
            | Self::LocatorKept => false,
        }
    }

    /// Whether this error asks the user to retry or to restore from the seed
    /// (ADR 0008 section 2.3 rule 1), or `None` when it is not a key-store
    /// failure: the store is not ready, or the files are gone and the T1 item
    /// waits for the next clean-up, both retry; a failure of the profile itself
    /// has the class of its own site ([`ProfileError::key_store_class`]).
    #[must_use]
    pub const fn key_store_class(&self) -> Option<KeyStoreClass> {
        match self {
            Self::KeyStoreNotReady | Self::KeyStoreItemKept => Some(KeyStoreClass::Temporary),
            Self::Profile(error) => error.key_store_class(),
            Self::Refused(_)
            | Self::Revocation(_)
            | Self::FilesNotRemoved(_)
            | Self::UnusableLocatorKept
            | Self::LocatorKept => None,
        }
    }
}

impl Profile {
    /// Signs, keeps and publishes the `DeviceList` that revokes this device's
    /// own key, on top of the join of the list this profile kept and the one
    /// `directory` serves (card PS-816, H8). It returns the version that holds
    /// the revocation and no signed bytes: the list is kept before it leaves
    /// and the rotation mark starts in the same keep (ADR 0027 section 2.8,
    /// trigger b), so a second call reads it as its floor.
    ///
    /// Allowed for an active and for a standby device, refused for a removed
    /// one (ADR 0027 section 2.4). The standing is checked before anything is
    /// read from the network; `authorization` is spent first (it must be this
    /// profile's), and a refused call consumes it all the same.
    ///
    /// # Errors
    /// [`OwnExitError::Refused`] with [`SdkError::OwnDeviceRemoved`] for a
    /// removed device; [`OwnExitError::Revocation`] for another device's
    /// confirmation, a refusal of the node that no verified list explains after
    /// the keep ([`OwnExitError::kept`] is then true), or a list that cannot be
    /// built; [`OwnExitError::Profile`] when the seed
    /// cannot be opened.
    pub async fn publish_own_key_revocation<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
    ) -> Result<Revoked, OwnExitError> {
        let account = self.stored_account()?;
        publish_revocation(&account, self, authorization, directory, None)
            .await
            .map_err(|error| match error {
                RevocationError::Sdk(refused) => OwnExitError::Refused(refused),
                other => OwnExitError::Revocation(other),
            })
    }

    /// Removes the profile of this device from the disk: the database, its
    /// sidecars, the key file, the locator of every kind and its T1 item in the
    /// key store (card PS-963). It is final for this device and changes nothing
    /// in the network: the account stays, this device's key stays listed until
    /// a remaining device revokes it.
    ///
    /// `authorization` is spent first (it must be this profile's), and a
    /// refused call consumes it all the same. The database is closed before its
    /// files go, and the profile lock is held until the last file went (card
    /// PS-865): no other process opens or creates the profile in between.
    ///
    /// # Errors
    /// [`OwnExitError::Revocation`] with an authorization error for another
    /// device's confirmation, [`OwnExitError::Profile`] when the seed cannot be
    /// opened or the profile path cannot be resolved; with nothing removed,
    /// [`OwnExitError::KeyStoreNotReady`] when the key store is not ready and
    /// [`OwnExitError::FilesNotRemoved`] when a file stays before the key file
    /// went; once the files are gone, [`OwnExitError::KeyStoreItemKept`],
    /// [`OwnExitError::UnusableLocatorKept`] or [`OwnExitError::LocatorKept`]
    /// for what is left.
    pub fn delete_this_device_profile(
        self,
        authorization: UserAuthorization,
    ) -> Result<(), OwnExitError> {
        self.delete_this_device_profile_through(
            authorization,
            &PlatformFiles,
            &os_keychain_source(),
        )
    }

    /// [`Profile::delete_this_device_profile`] through the store's file-system
    /// port and a factor source, so a test can watch the removals and the
    /// store calls. The outcome is mapped arm by arm, with no catch-all for the
    /// key-store classes (holder SL-HOLD-PS963-r2 3/7 H5r).
    pub(crate) fn delete_this_device_profile_through(
        self,
        authorization: UserAuthorization,
        files: &dyn FileSystem,
        source: &dyn FactorSource,
    ) -> Result<(), OwnExitError> {
        let account = self.stored_account()?;
        let _spent = authorization.spend_for(&account)?;
        match self.remove_files(files, source) {
            Ok(ProfileRemoved::Complete) => Ok(()),
            Ok(ProfileRemoved::T1ItemKept) => Err(OwnExitError::KeyStoreItemKept),
            Ok(ProfileRemoved::UnusableT1LocatorKept) => Err(OwnExitError::UnusableLocatorKept),
            Ok(ProfileRemoved::LocatorKept) => Err(OwnExitError::LocatorKept),
            Err(ProfileError::Store(StoreError::KeyFile(KeyFileError::KeyStoreNotReady))) => {
                Err(OwnExitError::KeyStoreNotReady)
            }
            Err(ProfileError::Store(StoreError::Io(kind))) => {
                Err(OwnExitError::FilesNotRemoved(kind))
            }
            Err(other) => Err(OwnExitError::Profile(other)),
        }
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
            .is_revoked(&own_key))
    }
}

#[cfg(test)]
mod tests;
