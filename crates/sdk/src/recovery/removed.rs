// SPDX-License-Identifier: AGPL-3.0-only
//! Deleting the profile of a recovery whose device was removed from the account before its keys
//! went out (ADR 0025 section 9.9, recovery from the seed, point 6).
//!
//! The only proof is one `DeviceList` that a node served, that verifies under the keys of the
//! account and that revokes the key of the profile, by its tombstone or by its floor. A list that
//! leaves the key out is no proof, and neither is the observed set of the profile alone. The calls
//! sign nothing, send nothing and open no connection: the list is the one the candidate fetched.

use std::path::Path;

use pigeon_store::{
    error::{PrekeyError, StoreError},
    key_files::{FileSystem, PlatformFiles, ProfileRemoved},
};

use super::{
    candidate::RecoveryCandidate,
    error::RecoveryError,
    gate::{GateResult, require_confirmed},
};
use crate::{
    error::SdkError,
    profile::{Profile, ProfileError, RemovalPreview, pending_publication::PublicationState},
};

impl RecoveryCandidate {
    /// What the deletion of a removed device's profile would remove, for the user to confirm
    /// before [`delete_removed_device_profile`](Self::delete_removed_device_profile).
    ///
    /// An answer says that the list this candidate fetched proves the removal. Nothing is signed or
    /// sent, and no file goes.
    ///
    /// A front end must tell the person, before the confirmation, that the deletion removes the
    /// whole profile, the stored messages included: the preview holds the device and five counts
    /// only, and the counts are not all that goes.
    ///
    /// # Errors
    /// - [`RecoveryError::Profile`]: the password and the seed do not open the profile, or its
    ///   listing is unconfirmed (`ListingUnconfirmed`; [`finish`](Self::finish) settles it).
    /// - [`RecoveryError::NotARecoveryLeftover`]: no recovery made the profile.
    /// - [`RecoveryError::RemovalNotShown`]: the list does not prove the removal.
    /// - [`RecoveryError::Sdk`]: the profile published its keys (`PrivatePrekeysAlreadyHeld`), or
    ///   the store cannot read a record.
    pub fn preview_removed_device(
        &self,
        database_path: &Path,
        password: &[u8],
    ) -> Result<RemovalPreview, RecoveryError> {
        let profile = self.open_removed(database_path, password)?;
        Ok(profile.removal_preview()?)
    }

    /// Deletes the whole profile of a removed device: the database, the key file, the locators and
    /// the key store item, under the lock taken at the open.
    ///
    /// `preview` is what the user confirmed, and `gate` the result of the password check or the
    /// presence confirmation. The proof is read again here. Afterwards a recovery on the same path
    /// makes a new device; only [`ProfileRemoved::Complete`] says that nothing is left.
    ///
    /// # Errors
    /// Those of [`preview_removed_device`](Self::preview_removed_device), with every file kept, and
    /// - [`RecoveryError::GateRefused`], before the profile is opened;
    /// - [`RecoveryError::PreviewForAnotherProfile`] and
    ///   [`RecoveryError::PreviewOlderThanTheData`], with every file kept;
    /// - [`RecoveryError::Profile`] when a file cannot be removed: while the database is there the
    ///   same call goes on, and after it [`Profile::remove_in`] does.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "one confirmation of the user is spent by the one deletion it allows"
    )]
    pub fn delete_removed_device_profile(
        self,
        database_path: &Path,
        password: &[u8],
        gate: GateResult,
        preview: RemovalPreview,
    ) -> Result<ProfileRemoved, RecoveryError> {
        self.delete_removed_device_profile_through(
            database_path,
            password,
            gate,
            &preview,
            &PlatformFiles,
        )
    }

    /// As [`delete_removed_device_profile`](Self::delete_removed_device_profile), through `files`,
    /// the file-system port of the store, so a test can make a removal fail.
    pub(super) fn delete_removed_device_profile_through(
        self,
        database_path: &Path,
        password: &[u8],
        gate: GateResult,
        preview: &RemovalPreview,
        files: &dyn FileSystem,
    ) -> Result<ProfileRemoved, RecoveryError> {
        gate.require()?;
        let profile = self.open_removed(database_path, password)?;
        require_confirmed(preview, &profile)?;
        let source = profile.key_store();
        Ok(profile.remove_files(files, &source)?)
    }

    /// Opens the profile and refuses every one this exit is not for. The refusals come in the
    /// order of the code, and the proof is read last.
    fn open_removed(
        &self,
        database_path: &Path,
        password: &[u8],
    ) -> Result<Profile, RecoveryError> {
        let profile = Profile::open_unconfirmed_with_seed(
            database_path,
            password,
            &self.seed,
            &self.environment,
        )?;
        if !profile.made_by_recovery()? {
            return Err(RecoveryError::NotARecoveryLeftover);
        }
        refuse_published(&profile)?;
        // The list has not confirmed this profile yet, and `finish` removes it on the same proof.
        if profile.listing_unconfirmed()? {
            return Err(ProfileError::ListingUnconfirmed.into());
        }
        if !self.shows_removed(&profile)? {
            return Err(RecoveryError::RemovalNotShown);
        }
        Ok(profile)
    }

    /// Whether the list of this candidate, joined to what `profile` kept, revokes the key of
    /// `profile`. The profile observes the list first, so it keeps a removal it learns here
    /// whatever the caller does next (ADR 0027 section 2.2).
    ///
    /// # Errors
    /// The observation, a record the store cannot read, and lists that cannot be joined.
    pub(super) fn shows_removed(&self, profile: &Profile) -> Result<bool, SdkError> {
        profile.observe_received_own_list(
            &self.account_id,
            self.identity_doc.keys(),
            self.list.bytes(),
        )?;
        let own_key = profile.signer().public_key()?;
        let base = profile.next_list_base(&self.account_id, &[&self.list], None)?;
        Ok(base.revoked_in(self.list.list().devices(), &own_key))
    }
}

/// Refuses a profile whose keys a node took: it is a device that worked and holds the messages of
/// its user, and leaves by the exits of an open profile.
///
/// # Errors
/// [`RecoveryError::Sdk`] with `PrivatePrekeysAlreadyHeld`, and a publication record the store
/// cannot read.
pub(super) fn refuse_published(profile: &Profile) -> Result<(), RecoveryError> {
    match profile.publication_state()? {
        PublicationState::Fresh | PublicationState::Interrupted(_) => Ok(()),
        PublicationState::Published => {
            Err(SdkError::from(StoreError::Prekey(PrekeyError::PrivatePrekeysAlreadyHeld)).into())
        }
    }
}
