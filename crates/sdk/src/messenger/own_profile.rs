// SPDX-License-Identifier: AGPL-3.0-only
//! Editing and publishing the own profile (ADR 0011 section 2.6.4; ADR 0014 section 2.9).
//!
//! The steps run in this order, and every refusal before the last costs no signature and sends
//! nothing:
//! 1. a removed device publishes nothing, nor does one that the first check of the own list finds
//!    removed: the call waits for it, in every network it started in, before it signs;
//! 2. the kept profile is read and verified again; an edit equal to it signs nothing and sends the
//!    kept bytes, also when a node accepted them already: the record does not say which network that
//!    node was asked in, and each network has its own directory;
//! 3. each thumbnail passes the received-picture check, then the record rules, then the profile is
//!    signed as version held + 1 with the unknown extras of the held one carried forward;
//! 4. the signed bytes are kept in the profile **before** the first request leaves: both
//!    signatures are randomized, so a second signature over a version is a fork to every receiver
//!    that keeps the first, and a resend sends the kept bytes;
//! 5. the bytes go to the directory node. `STALE` means another device of the account published a
//!    version at or above this one: the served record is verified with the own keys and held, the
//!    edit is not published, and [`SdkError::ProfileStale`] tells the caller to apply it again.

use pigeon_core::profile_record::{
    PictureSlot, ProfileRecordError, check_received_pictures, sign_own_profile,
};
use pigeon_crypto::identity_records::profile::{ProfileContent, VerifiedProfile};
use pigeon_proto::directory::ErrorCode;
use pigeon_store::{
    contacts::SignedRecord,
    error::{OwnRecordError, StoreError},
    public_profiles::KeptOwnProfile,
};

use super::Messenger;
use crate::{
    directory::{DirectoryClient, FetchKind},
    error::{ProfileRecordCause, SdkError, TransportError},
    identifiers::{NetworkId, RecordKind},
    mailbox_vault::MailboxVault as _,
    node_roles::NodeRoles,
    port::{DirectoryConnector, NodeConnector},
    profile::kept_public_profiles::KeptProfile,
    public_profile::{OwnProfile, ProfileEdit, PublicProfile},
};

/// The content of the next version: the edit, and the references the held profile carries (an
/// edit never has them, and a later device may have set them).
fn content_of(edit: ProfileEdit, held: Option<&VerifiedProfile>) -> ProfileContent {
    let (avatar_original, banner_original) = held.map_or((None, None), |held| {
        (
            held.content().avatar_original,
            held.content().banner_original,
        )
    });
    ProfileContent {
        display_name: edit.display_name,
        bio: edit.bio,
        avatar_thumbnail: edit
            .avatar
            .map(|picture| PictureSlot::Avatar.thumbnail(picture.into_webp())),
        banner_thumbnail: edit
            .banner
            .map(|picture| PictureSlot::Banner.thumbnail(picture.into_webp())),
        avatar_original,
        banner_original,
    }
}

/// The error of a profile that could not be signed: the refusal of the profile the caller gave, or
/// a key that could not be made.
fn signing_error(error: ProfileRecordError) -> SdkError {
    match error {
        ProfileRecordError::Core(error) => error.into(),
        ProfileRecordError::Crypto(error) => error.into(),
        refused @ (ProfileRecordError::Picture { .. } | ProfileRecordError::Record(_)) => {
            SdkError::ProfileRefused(ProfileRecordCause(refused))
        }
    }
}

/// The kept profile is gone right after it was written: the row was changed under this call.
fn vanished() -> SdkError {
    StoreError::OwnRecord(OwnRecordError::OwnProfileMalformed).into()
}

/// The kept profile as the caller sees it.
fn view_of(kept: &KeptProfile) -> OwnProfile {
    let verified = kept.verified();
    OwnProfile::new(
        PublicProfile::of(verified, check_received_pictures(verified.content())),
        kept.kept().is_accepted(),
    )
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// The own profile this device signed last, or `None` when none was signed. Reads only the
    /// profile file: the kept bytes are verified again, and no node is asked.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordInvalid`] when the kept profile no longer verifies;
    /// [`SdkError::Store`] when it cannot be read; [`SdkError::Core`] when the keys cannot be made.
    pub fn own_profile(&self) -> Result<Option<OwnProfile>, SdkError> {
        let keys = self.account.account().keys()?;
        Ok(self.profile.kept_own_profile(keys)?.as_ref().map(view_of))
    }

    /// Signs `edit` as the next version of the own profile and publishes it in `network`, and in no
    /// other one, at the directory node of `roles` (see the module documentation). An edit equal to
    /// the kept profile signs nothing and sends the very bytes that were kept.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device (no node is asked);
    /// [`SdkError::ProfileRefused`] for a picture, a text or a size the rules refuse (nothing is
    /// signed, kept or sent); [`SdkError::ProfileStale`] when another device published a newer
    /// profile (it is held now); [`SdkError::ProfileAccountUnknown`] when the node does not know
    /// the account; [`SdkError::Transport`] when the node cannot be reached or refuses;
    /// [`SdkError::NotServedBack`] when the node reports another version than the one sent;
    /// [`SdkError::OwnRecordInvalid`] when the kept or the served own profile does not verify;
    /// [`SdkError::PeerRecord`] when the profile served after `STALE` is refused;
    /// [`SdkError::Store`] when the profile file cannot keep the record or another task changed
    /// it.
    pub async fn publish_own_profile(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        edit: ProfileEdit,
    ) -> Result<OwnProfile, SdkError> {
        let _ = self.profile.refuse_when_removed()?;
        // The profile belongs to the account and to no network, so a removal seen in any counts.
        self.own_list
            .every_first_check_over(self.profile.timer())
            .await;
        let _ = self.profile.refuse_when_removed()?;
        let keys = self.account.account().keys()?;
        let held = self.profile.kept_own_profile(keys)?;
        let content = content_of(edit, held.as_ref().map(KeptProfile::verified));
        let kept = match held {
            Some(held) if held.verified().content() == &content => held,
            held => self.sign_and_keep(held.as_ref(), content)?,
        };
        self.send_kept(network, roles, &kept).await
    }

    /// Signs `content` over `held` and keeps the bytes, then reads them back verified.
    fn sign_and_keep(
        &self,
        held: Option<&KeptProfile>,
        content: ProfileContent,
    ) -> Result<KeptProfile, SdkError> {
        let signed = sign_own_profile(
            self.account.account(),
            held.map(KeptProfile::verified),
            content,
        )
        .map_err(signing_error)?;
        let record = SignedRecord::new(signed.version(), signed.bytes().to_vec())?;
        self.profile
            .keep_own_profile(held, &KeptOwnProfile::unsent(record))?;
        // The record just signed must verify for the account before it leaves, as a receiver
        // would check it.
        let keys = self.account.account().keys()?;
        self.profile.kept_own_profile(keys)?.ok_or_else(vanished)
    }

    /// Sends the kept bytes to the directory node of `roles` in `network`.
    async fn send_kept(
        &self,
        network: &NetworkId,
        roles: &NodeRoles,
        kept: &KeptProfile,
    ) -> Result<OwnProfile, SdkError> {
        let mut directory = self.directory_in(network.as_proto(), roles.named()).await?;
        let permit = self.profile.refuse_when_removed()?;
        let record = kept.kept().record();
        match directory
            .publish_record(RecordKind::Profile, record.bytes().to_vec(), permit)
            .await
        {
            Ok(version) if version == record.version() => self.mark_accepted(kept),
            Ok(_other_version) => Err(SdkError::NotServedBack),
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::Stale,
                ..
            }) => self.adopt_served(&mut directory, kept).await,
            Err(TransportError::DirectoryRefused {
                code: ErrorCode::UnknownAccount,
                ..
            }) => Err(SdkError::ProfileAccountUnknown),
            Err(error) => Err(error.into()),
        }
    }

    /// Marks the kept bytes as accepted by a node.
    fn mark_accepted(&self, kept: &KeptProfile) -> Result<OwnProfile, SdkError> {
        let accepted = kept.kept().clone().into_accepted();
        self.profile.keep_own_profile(Some(kept), &accepted)?;
        let keys = self.account.account().keys()?;
        self.profile
            .kept_own_profile(keys)?
            .as_ref()
            .map(view_of)
            .ok_or_else(vanished)
    }

    /// The answer to `STALE`: reads the profile the node holds. The very bytes kept mean an earlier
    /// send landed and only its answer was lost, so the profile is published. Anything else is
    /// verified with the own keys, held as the accepted profile, and reported as
    /// [`SdkError::ProfileStale`]; what does not verify is held never.
    async fn adopt_served<N: crate::port::DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        kept: &KeptProfile,
    ) -> Result<OwnProfile, SdkError> {
        let keys = self.account.account().keys()?;
        let served = directory
            .fetch_record(FetchKind::Profile, *keys.account_id().as_bytes())
            .await?;
        if served == kept.kept().record().bytes() {
            return self.mark_accepted(kept);
        }
        // At or above the version kept here: the node refused one at or below its own.
        let floor = kept.kept().record().version().checked_sub(1);
        let verified = VerifiedProfile::verify(&served, keys, floor)?;
        let record = SignedRecord::new(verified.version(), served)?;
        self.profile
            .keep_own_profile(Some(kept), &KeptOwnProfile::unsent(record).into_accepted())?;
        Err(SdkError::ProfileStale)
    }
}

#[cfg(test)]
mod tests;
