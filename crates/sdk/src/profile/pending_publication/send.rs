// SPDX-License-Identifier: AGPL-3.0-only
//! The one sender of a kept publication: the signed bundle, then the signed
//! batch, then the deletion of the record (cards PS-817 and PS-738; ADR 0014
//! sections 2.6 and 2.9; ADR 0027 section 2.4).
//!
//! The linking tail (`new_device_draft::publish`) and the recovery
//! (`recovery::publication`) both call [`send_publication`], so the order, the
//! refusal for a removed device and the way out of a `STALE` answer exist once.
//! The record is deleted only after the node took both messages; a failure
//! before that leaves the record and the kept keys, and the next call sends the
//! same bytes again.

use pigeon_crypto::identity_records::AccountKeys;

use super::{
    PendingPublication,
    exits::{self, DeviceNotListed, Stale},
};
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, ProfileError},
};

/// What a send did: what the node reported for the batch, and whether any
/// message was signed again on the way (then the sealed set of the profile holds
/// private keys that the kept set the caller loaded before does not).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Sent {
    /// What the node reported for the batch it took.
    pub(crate) receipt: PrekeyReceipt,
    /// Whether the bundle or the batch was signed again after a `STALE` answer.
    pub(crate) signed_again: bool,
}

/// Sends the bundle and then the batch of `pending` and deletes the record.
///
/// A removed device sends nothing, a resumed publication included (ADR 0027
/// section 2.4): the refusal comes before the first byte. Call it only after
/// the record and the private prekeys are kept (`Profile::keep_publication`),
/// or when both were kept by an earlier call.
///
/// A message the node answers `STALE` is signed again once, above the floor the
/// node reports, inside the window of `exits` (`keys` are the keys of the
/// account, which verify the kept bundle and the list that lists the device); a
/// second `STALE` answer is [`ProfileError::PublicationNodeFault`]. A re-signed
/// bundle goes with a new batch, which counts as the one re-sign of the batch.
///
/// The error type is the caller's own, so that each path keeps the variants it
/// had: `E` takes a refusal or a failed request as [`SdkError`], a record that
/// cannot be deleted as [`ProfileError`], and a list that does not list the
/// device as [`DeviceNotListed`].
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError`] for a
/// request that fails or that the node refuses; the errors of `exits::resign`
/// for a `STALE` answer; [`ProfileError`] when the record cannot be deleted (the
/// record then stays and the next publication sends the same bytes again, which
/// the node answers as applied).
pub(crate) async fn send_publication<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    keys: &AccountKeys,
    pending: PendingPublication,
) -> Result<Sent, E>
where
    N: DirectoryNode,
    E: From<SdkError> + From<ProfileError> + From<DeviceNotListed>,
{
    let mut pending = pending;
    let mut batch_signed_again = false;
    let mut signed_again = false;
    let permit = profile.refuse_sending_when_removed()?;
    if let Err(error) = directory
        .publish_bundle(pending.bundle.clone(), permit)
        .await
    {
        let Some(reported) = exits::stale_floor(&error) else {
            return Err(SdkError::from(error).into());
        };
        pending = exits::resign::<N, E>(
            directory,
            profile,
            keys,
            &pending,
            Stale::Bundle(reported.0),
        )
        .await?;
        batch_signed_again = true;
        signed_again = true;
        let permit = profile.refuse_sending_when_removed()?;
        directory
            .publish_bundle(pending.bundle.clone(), permit)
            .await
            .map_err(|error| exits::after_resign::<E>(error, &pending))?;
    }
    // One refusal per send (ADR 0027 section 2.4).
    let permit = profile.refuse_sending_when_removed()?;
    let receipt = match directory
        .publish_prekeys(pending.batch.clone(), permit)
        .await
    {
        Ok(receipt) => receipt,
        Err(error) if batch_signed_again => return Err(exits::after_resign::<E>(error, &pending)),
        Err(error) => {
            let Some(reported) = exits::stale_floor(&error) else {
                return Err(SdkError::from(error).into());
            };
            pending =
                exits::resign::<N, E>(directory, profile, keys, &pending, Stale::Batch(reported.0))
                    .await?;
            signed_again = true;
            let permit = profile.refuse_sending_when_removed()?;
            directory
                .publish_prekeys(pending.batch.clone(), permit)
                .await
                .map_err(|error| exits::after_resign::<E>(error, &pending))?
        }
    };
    profile.finish_publication()?;
    Ok(Sent {
        receipt,
        signed_again,
    })
}
