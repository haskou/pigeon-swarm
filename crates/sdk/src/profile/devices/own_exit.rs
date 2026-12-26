// SPDX-License-Identifier: AGPL-3.0-only
//! The two ways a device leaves an account on its own say-so (ADR 0027 sections
//! 2.3 and 2.4), each behind the password confirmation.
//! [`Profile::publish_own_key_revocation`] signs, keeps and publishes the
//! `DeviceList` that revokes this device's own key: the one revocation a
//! standby device may make (an active one may too; a removed one signs
//! nothing). It is the intended change, so no notice is raised; the device
//! rotates nothing from the keep on (section 2.8, point 4).
//! [`Profile::delete_this_device_profile`] removes the files, every locator and
//! the T1 item under the profile lock; the identity stays in the network (ADR
//! 0020).

use pigeon_crypto::{account::AccountId, device_auth::DeviceAuthPublicKey};
use pigeon_key_protection::t1_store::T1Store;
use pigeon_store::{
    database::Transaction,
    error::{KeyFileError, StoreError},
    key_files::{FileSystem, PlatformFiles, ProfileRemoved},
    own_device_notices,
};

use crate::profile::{KeyStoreClass, Profile, ProfileError, UserAuthorization};
use crate::{
    directory::DirectoryClient,
    error::{SdkError, StoreCause},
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
    /// A file of the profile could not be removed. The key file is kept, since
    /// it goes only after every database file, and the locators only after it.
    /// The database may already be gone: then the profile opens no more,
    /// [`Profile::stored_in`] answers that a key file is there without its
    /// database, and [`Profile::remove_in`] finishes the removal. While the
    /// database is there the profile still opens, and a deletion after the next
    /// open tries again.
    #[error("a file of this device's profile could not be removed ({0:?})")]
    FilesNotRemoved(std::io::ErrorKind),
    /// The key store is not ready (locked, not answering, or still holding an
    /// unfinished set-up of this profile): nothing was removed. Retry once it is
    /// unlocked and answers.
    #[error("the key store is not available right now; nothing was removed")]
    KeyStoreNotReady,
    /// The profile is removed, but its item in the key store may still be
    /// there: its name stays recorded beside the removed profile, and the next
    /// clean-up at this path removes it.
    #[error("the profile is removed, but its key store item could not be removed yet")]
    KeyStoreItemKept,
    /// The profile is removed, and a key store locator that names no usable
    /// item was kept as it was.
    #[error("the profile is removed, but an unusable key store locator was kept")]
    UnusableLocatorKept,
    /// The profile is removed, and a locator file, which holds no secret, could
    /// not be removed.
    #[error("the profile is removed, but a locator file could not be removed")]
    LocatorKept,
}

impl From<AuthorizationError> for OwnExitError {
    fn from(error: AuthorizationError) -> Self {
        Self::Revocation(RevocationError::Authorization(error))
    }
}

impl OwnExitError {
    /// The error of an exit, from the error of the revocation of the own key: a refusal before the
    /// keep is [`Self::Refused`].
    pub(crate) fn of_revocation(error: RevocationError) -> Self {
        match error {
            RevocationError::Sdk(refused) => Self::Refused(refused),
            other => Self::Revocation(other),
        }
    }

    /// What a deletion of a profile left, as the result of an exit: `Ok` only for a removal that
    /// left nothing. The one place that maps [`ProfileRemoved`] to this error, arm by arm with no
    /// catch-all, so a new outcome does not compile until it is handled.
    ///
    /// # Errors
    /// [`Self::KeyStoreItemKept`], [`Self::UnusableLocatorKept`] and [`Self::LocatorKept`], each
    /// for the outcome of its name; the profile itself is gone.
    pub const fn of_removal(removed: ProfileRemoved) -> Result<(), Self> {
        match removed {
            ProfileRemoved::Complete => Ok(()),
            ProfileRemoved::T1ItemKept => Err(Self::KeyStoreItemKept),
            ProfileRemoved::UnusableT1LocatorKept => Err(Self::UnusableLocatorKept),
            ProfileRemoved::LocatorKept => Err(Self::LocatorKept),
        }
    }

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
    /// own key, kept before it leaves with the rotation mark (ADR 0027 section
    /// 2.8 trigger b); active and standby devices only (2.4); `authorization`
    /// is spent first.
    ///
    /// # Errors
    /// `OwnExitError::Refused`, `Revocation`, `Profile`.
    pub async fn publish_own_key_revocation<N: DirectoryNode>(
        &self,
        authorization: UserAuthorization,
        directory: &mut DirectoryClient<N>,
    ) -> Result<Revoked, OwnExitError> {
        let account = self.stored_account()?;
        publish_revocation(&account, self, authorization, directory, None)
            .await
            .map_err(OwnExitError::of_revocation)
    }

    /// Removes the profile of this device from the disk: database, key file,
    /// locators and the T1 item. Final for this device; its key stays listed
    /// until another device revokes it. `authorization` is spent first, even on
    /// a refused call. The item goes from the key store of the environment the
    /// profile was opened in.
    ///
    /// A copy of the folder names the same item of the key store. When that item
    /// was the second factor of the profile, the copy does not open after this
    /// call, even with the right password.
    ///
    /// # Errors
    /// `OwnExitError`, named per cause (nothing removed, or what is left).
    pub fn delete_this_device_profile(
        self,
        authorization: UserAuthorization,
    ) -> Result<(), OwnExitError> {
        let source = self.key_store();
        self.delete_this_device_profile_through(authorization, &PlatformFiles, &source)
    }

    /// [`Profile::delete_this_device_profile`] through the store's file-system
    /// port and a T1 store, so a test can watch the removals and the
    /// store calls. What the removal left is mapped by [`OwnExitError::of_removal`].
    pub(crate) fn delete_this_device_profile_through(
        self,
        authorization: UserAuthorization,
        files: &dyn FileSystem,
        source: &T1Store,
    ) -> Result<(), OwnExitError> {
        let account = self.stored_account()?;
        let _spent = authorization.spend_for(&account)?;
        match self.remove_files(files, source) {
            Ok(removed) => OwnExitError::of_removal(removed),
            Err(ProfileError::Store(StoreCause(StoreError::KeyFile(
                KeyFileError::KeyStoreNotReady,
            )))) => Err(OwnExitError::KeyStoreNotReady),
            Err(ProfileError::Store(StoreCause(StoreError::Io(kind)))) => {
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
    /// in the observed set (ADR 0027 section 2.4); a removed device sends
    /// nothing. Reads the set under the account id derived at open and checks
    /// no key of it; a set or an anchor whose layout is wrong is an error, so
    /// nothing is sent. Errors: [`SdkError`] on a read.
    pub(crate) fn own_device_is_removed(&self) -> Result<bool, SdkError> {
        let own_key = self.signer().public_key()?;
        Ok(self
            .raw_observation()?
            .is_some_and(|observed| observed.is_revoked(&own_key)))
    }

    /// As [`Profile::own_device_is_removed`], inside `transaction`, for a caller that writes only
    /// while this device belongs to the account. `own_key` is the key of this device, which the
    /// caller reads before it opens the transaction.
    ///
    /// # Errors
    /// The errors of [`own_device_notices::load_raw_observation_in`].
    pub(in crate::profile) fn own_device_is_removed_in(
        &self,
        transaction: &Transaction<'_>,
        own_key: &DeviceAuthPublicKey,
    ) -> Result<bool, StoreError> {
        let observed = own_device_notices::load_raw_observation_in(transaction, &self.account_id)?;
        Ok(observed.is_some_and(|observed| observed.is_revoked(own_key)))
    }
}

#[cfg(test)]
mod tests;
