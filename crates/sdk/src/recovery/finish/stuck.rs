// SPDX-License-Identifier: AGPL-3.0-only
//! The exit of a publication stuck beyond the re-sign window (ADR 0014 section
//! 2.9, the resend paragraph; ADR 0025 2.8.4, "Recovery from the seed"; spec
//! section 3.8.9).
//!
//! # The case
//!
//! A profile restored from a backup, or a device whose key went on in another
//! copy, keeps a signed bundle and batch that a node answers `STALE` with a floor
//! more than 1 024 above the highest number this profile signed. No signature of
//! this profile can answer that floor (`ProfileError::PublicationNodeFault` with
//! the cause `NodeFaultCause::BeyondWindow`), the batch can go to the node it was
//! signed for only, and no earlier exit reached the profile: its listing is
//! confirmed, or it is a linked device's, so `give_up` refuses it
//! ([`RecoveryError::ListingAlreadyConfirmed`]).
//!
//! # The exit
//!
//! [`RecoveryCandidate::give_up_stuck_publication`] gives the stuck key up under
//! the recovery gate (the typed seed and the [`GateResult`]), through the
//! operation the giving up of an unconfirmed recovery uses
//! (`OwnListOperation::RecoveryGiveUp`), and removes the profile only after a
//! verified list that a node serves shows the key revoked. The user then
//! recovers on the same path: a new profile, a fresh key, its own floor
//! (ADR 0014 section 2.6 rule (a)); the signed floor record of the old profile
//! goes with its file, so nothing of it binds the new key.
//!
//! The number a node reports is not signed (ADR 0014 section 2.9), so one
//! lying node could steer the user to an exit that drops data. The exit is
//! therefore never taken by the refusal: the user reads a [`RemovalPreview`]
//! first ([`RecoveryCandidate::preview_stuck_publication`]), confirms it, and the
//! call proves the refusal again at the node of the kept publication before it
//! signs anything. The order of the call, in one place:
//!
//! 1. the gate, before anything is opened;
//! 2. the profile is opened with the typed seed (a seed of another account is
//!    refused there);
//! 3. the preview must be of this profile, then must not show less data than the
//!    profile holds now;
//! 4. the publication must be in progress and the listing confirmed;
//! 5. the **live resend** of the kept publication at the node it was signed for:
//!    a node that takes it, or answers `STALE` inside the window, ends the call as
//!    [`StuckExit::Resumed`] and nothing is revoked; any other error is returned;
//!    only the cause `BeyondWindow` goes on;
//! 6. the revocation: the list that revokes the key is signed with the rounds of
//!    the giving up, and the profile is removed once a served list shows it.
//!
//! A profile that already kept the revocation (an earlier call lost the answer)
//! signs nothing again: the engine refuses a removed device, so the call reads
//! the served list and removes the profile only when it shows the key revoked.

use std::path::Path;

use pigeon_core::own_list::standing::{Standing, standing_of};
use pigeon_crypto::{clock::Clock, error::RecordError};

use super::{Intent, Removal, Settled, Settling, settle};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    new_device_draft::resume_new_device_keys,
    own_list::fetch_served,
    port::{DirectoryConnector, DirectoryNode},
    profile::{
        NodeFaultCause, Profile, ProfileError, RemovalPreview,
        pending_publication::PublicationState,
    },
    recovery::{
        TypedSeedProof,
        candidate::RecoveryCandidate,
        discard::discard_new_profile,
        error::RecoveryError,
        gate::GateResult,
        listing::ListingContext,
        publication::{KeysRequest, ToPublish, publish_device_keys, to_publish},
    },
};

/// What the exit of a stuck publication ended with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StuckExit {
    /// The resend of the kept publication that the exit makes first was taken
    /// by the node (or answered inside the window and signed again): the
    /// profile is not stuck. Nothing was revoked and the profile is kept.
    Resumed,
    /// A verified list that a node serves shows the key revoked and the profile
    /// was removed. Recover again, on the same path, with a fresh key.
    Removed(Removal),
}

/// What the live resend of the exit found.
#[derive(PartialEq, Eq)]
enum Resend {
    /// The publication went through.
    Taken,
    /// The node answered with a floor beyond the window again.
    BeyondWindow,
}

impl RecoveryCandidate {
    /// What the exit of a stuck publication would remove from the profile at
    /// `database_path`, for the user to confirm before the exit
    /// ([`give_up_stuck_publication`](Self::give_up_stuck_publication)). Opens
    /// the profile with the seed of this candidate and reads it; nothing is
    /// signed or sent. The preview does not say the publication is stuck beyond
    /// the window, which only a node's answer shows: it says the profile has a
    /// publication in progress, which is the state the exit applies to.
    ///
    /// # Errors
    /// [`RecoveryError::PublicationNotStuck`] when the profile has no publication
    /// in progress or its listing is unconfirmed (use
    /// [`give_up`](Self::give_up) or [`resume`](Self::resume));
    /// [`RecoveryError::Profile`] when the profile cannot be opened with the
    /// password and the seed; [`RecoveryError::Sdk`] for a record the store
    /// cannot read.
    pub fn preview_stuck_publication(
        &self,
        database_path: &Path,
        password: &[u8],
    ) -> Result<RemovalPreview, RecoveryError> {
        let profile = Profile::open_unconfirmed_with_seed(
            database_path,
            password,
            &self.seed,
            &self.environment,
        )?;
        require_stuck(&profile)?;
        Ok(profile.removal_preview()?)
    }

    /// Gives up a key whose publication is stuck beyond the re-sign window and
    /// removes its profile (see the module documentation for the case and the
    /// order). `preview` is what the user confirmed
    /// ([`preview_stuck_publication`](Self::preview_stuck_publication)); `gate`
    /// is the result of the password check or the presence confirmation.
    /// `connector` reaches the node of the kept publication for the live resend
    /// and the node of the candidate for the revocation; `clock` stamps nothing
    /// that is signed here (a resend signs again only inside the window, from the
    /// kept content).
    ///
    /// **Nothing is revoked** unless the live resend meets the beyond-window
    /// refusal again, and nothing is removed unless a verified served list shows
    /// the key revoked. Every error keeps the profile; the next call goes on.
    ///
    /// # Errors
    /// [`RecoveryError::GateRefused`]; [`RecoveryError::Profile`] for the open,
    /// and for a refusal of the resend that is not the beyond-window one (its
    /// cause is in the error, and nothing was revoked);
    /// [`RecoveryError::PreviewForAnotherProfile`];
    /// [`RecoveryError::PreviewOlderThanTheData`];
    /// [`RecoveryError::PublicationNotStuck`];
    /// [`RecoveryError::RevocationNotServed`] for a profile whose own key is
    /// revoked in what it kept and that no served list shows revoked; the errors
    /// of the rounds of [`give_up`](Self::give_up); [`RecoveryError::Sdk`] and
    /// [`RecoveryError::LinkedPublication`] for the transport and the resend.
    pub async fn give_up_stuck_publication<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
        gate: GateResult,
        preview: RemovalPreview,
        clock: &dyn Clock,
    ) -> Result<StuckExit, RecoveryError> {
        gate.require()?;
        let profile = Profile::open_unconfirmed_with_seed(
            database_path,
            password,
            &self.seed,
            &self.environment,
        )?;
        let now = profile.removal_preview()?;
        if !preview.binds_to(&now) {
            return Err(RecoveryError::PreviewForAnotherProfile);
        }
        if !preview.covers(&now) {
            return Err(RecoveryError::PreviewOlderThanTheData);
        }
        require_stuck(&profile)?;
        // A profile that kept the revocation of an earlier call is removed: it
        // sends nothing, so there is nothing to prove again either.
        let revocation_kept = profile.own_device_is_removed()?;
        if !revocation_kept
            && self
                .resend_at_the_kept_node(connector, &profile, clock)
                .await?
                == Resend::Taken
        {
            return Ok(StuckExit::Resumed);
        }
        let proof = TypedSeedProof(self.account_id);
        let Some((profile, unfinished, mut directory)) = self
            .settle_opened(profile, connector, Settling::Stuck)
            .await?
        else {
            // The stuck mode never removes a profile as one that sent nothing.
            return Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState).into());
        };
        let settled = if revocation_kept {
            served_shows_revoked(&mut directory, &unfinished.context(&profile)).await?
        } else {
            settle(
                &mut directory,
                &unfinished.context(&profile),
                proof,
                Intent::GiveUp,
            )
            .await?
        };
        match settled {
            Settled::KeyRevoked => {
                discard_new_profile(profile);
                Ok(StuckExit::Removed(Removal::KeyRevoked))
            }
            // `decide` never confirms when giving up; if it did, the profile
            // stays, as in `give_up`.
            Settled::Confirmed { .. } => {
                Err(SdkError::OwnRecordInvalid(RecordError::InvalidJoinState).into())
            }
        }
    }

    /// The live resend of the kept publication at the node it was signed for.
    /// Only a node fault with the cause `BeyondWindow` is `BeyondWindow`; any
    /// other error is the error of the call.
    async fn resend_at_the_kept_node<C: DirectoryConnector>(
        &self,
        connector: &C,
        profile: &Profile,
        clock: &dyn Clock,
    ) -> Result<Resend, RecoveryError> {
        let sent = if profile.made_by_recovery()? {
            self.resend_of_a_recovery(connector, profile, clock).await
        } else {
            self.resend_of_a_linked_device(connector, profile, clock)
                .await
        };
        match sent {
            Ok(()) => Ok(Resend::Taken),
            Err(RecoveryError::Profile(ProfileError::PublicationNodeFault {
                cause: NodeFaultCause::BeyondWindow,
                ..
            })) => Ok(Resend::BeyondWindow),
            Err(other) => Err(other),
        }
    }

    /// The resend of a profile a recovery made: the normal resume of the bundle
    /// and the batch, at the address the record keeps. The one-time prekey
    /// count is not read: a kept publication sends the batch it was signed
    /// with.
    async fn resend_of_a_recovery<C: DirectoryConnector>(
        &self,
        connector: &C,
        profile: &Profile,
        clock: &dyn Clock,
    ) -> Result<(), RecoveryError> {
        let ToPublish::Again(pending) = to_publish(profile)? else {
            return Err(RecoveryError::PublicationNotStuck);
        };
        let node_address = pending.node_address().to_owned();
        let mut directory = DirectoryClient::new(connector.connect_directory(&node_address).await?);
        publish_device_keys(
            &mut directory,
            profile,
            ToPublish::Again(pending),
            &KeysRequest {
                account: &profile.stored_account()?,
                keys: self.identity_doc.keys(),
                node_address: &node_address,
                one_time_prekeys: 0,
                clock,
            },
        )
        .await?;
        Ok(())
    }

    /// The resend of a linked device's profile: the same call the restart of
    /// the linking tail makes, at the address the record keeps.
    async fn resend_of_a_linked_device<C: DirectoryConnector>(
        &self,
        connector: &C,
        profile: &Profile,
        clock: &dyn Clock,
    ) -> Result<(), RecoveryError> {
        let PublicationState::Interrupted(pending) = profile.publication_state()? else {
            return Err(RecoveryError::PublicationNotStuck);
        };
        resume_new_device_keys(
            &self.seed,
            profile,
            connector,
            pending.node_address(),
            0,
            clock,
        )
        .await?;
        Ok(())
    }
}

/// The profile has a publication in progress and a confirmed listing: the state
/// the exit applies to. Reads the profile only.
fn require_stuck(profile: &Profile) -> Result<(), RecoveryError> {
    match profile.publication_state()? {
        PublicationState::Interrupted(_) => {}
        PublicationState::Fresh | PublicationState::Published => {
            return Err(RecoveryError::PublicationNotStuck);
        }
    }
    // An unconfirmed profile is the giving up of an unconfirmed recovery.
    if profile.listing_unconfirmed()? {
        return Err(RecoveryError::PublicationNotStuck);
    }
    Ok(())
}

/// A verified list that `directory` serves shows the key of the profile
/// revoked: the end of an exit whose revocation an earlier call kept. Signs
/// nothing.
async fn served_shows_revoked<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &ListingContext<'_>,
) -> Result<Settled, RecoveryError> {
    let own_key = context.device_key.public_key().map_err(SdkError::from)?;
    let served = fetch_served(directory, context.profile, &context.subject()).await?;
    match standing_of(served.devices(), context.profile.device_id(), &own_key) {
        Standing::Revoked => Ok(Settled::KeyRevoked),
        Standing::Absent | Standing::Shared | Standing::Alone => {
            Err(RecoveryError::RevocationNotServed)
        }
    }
}

#[cfg(test)]
mod tests;
