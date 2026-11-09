// SPDX-License-Identifier: AGPL-3.0-only
//! The one sender of a kept publication: the signed bundle, then the signed
//! batch, then the deletion of the record (cards PS-817 and PS-738; ADR 0014
//! sections 2.6 and 2.9; ADR 0027 section 2.4).
//!
//! The linking tail (`new_device_draft::publish`) and the recovery
//! (`recovery::publication`) both call [`send_publication`], so the order and
//! the refusal for a removed device exist once. The record is deleted only after
//! the node took both messages; a failure before that leaves the record and the
//! kept keys, and the next call sends the same bytes again.

use super::PendingPublication;
use crate::{
    directory::{DirectoryClient, PrekeyReceipt},
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, ProfileError},
};

/// Sends the bundle and then the batch of `pending` and deletes the record.
///
/// A removed device sends nothing, a resumed publication included (ADR 0027
/// section 2.4): the refusal comes before the first byte. Call it only after
/// the record and the private prekeys are kept (`Profile::keep_publication`),
/// or when both were kept by an earlier call.
///
/// The error type is the caller's own, so that each path keeps the variants it
/// had: `E` takes a refusal or a failed request as [`SdkError`] and a record
/// that cannot be deleted as [`ProfileError`].
///
/// # Errors
/// [`SdkError::OwnDeviceRemoved`] for a removed device; [`SdkError`] for a
/// request that fails or that the node refuses; [`ProfileError`] when the
/// record cannot be deleted (the record then stays and the next publication
/// sends the same bytes again, which the node answers as applied).
pub(crate) async fn send_publication<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    pending: PendingPublication,
) -> Result<PrekeyReceipt, E>
where
    N: DirectoryNode,
    E: From<SdkError> + From<ProfileError>,
{
    let permit = profile.refuse_sending_when_removed()?;
    let (bundle, batch) = pending.into_messages();
    directory
        .publish_bundle(bundle, permit)
        .await
        .map_err(SdkError::from)?;
    // One refusal per send (ADR 0027 section 2.4).
    let permit = profile.refuse_sending_when_removed()?;
    let receipt = directory
        .publish_prekeys(batch, permit)
        .await
        .map_err(SdkError::from)?;
    profile.finish_publication()?;
    Ok(receipt)
}
