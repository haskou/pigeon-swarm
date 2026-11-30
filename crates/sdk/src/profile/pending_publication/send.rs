// SPDX-License-Identifier: AGPL-3.0-only
//! The one sender of a kept publication: the signed bundle, then the signed
//! batch, then the finish (the record deleted, retired keys stamped) (ADR 0014
//! sections 2.6 and 2.9; ADR 0027 section 2.4).
//!
//! The linking tail (`new_device_draft::publish`) and the recovery
//! (`recovery::publication`) both call [`send_publication`], so the order, the
//! refusal for a removed device and the way out of a `STALE` answer exist once.
//! The record is deleted only after the node took both messages; a failure
//! before that leaves the record and the kept keys, and the next call sends the
//! same bytes again.

use pigeon_core::registration::resign::Stale;
use pigeon_crypto::{clock::Clock, identity_records::AccountKeys};
use pigeon_store::private_prekeys;

use super::{
    PendingPublication, RECORD_NAME,
    exits::{self, DeviceNotListed},
    first_refusal,
    retired::StoredRetired,
    stamp_seconds,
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
/// The finish (the record deleted, the retired keys of a replaced batch stamped)
/// takes its time from `clock`; a clock at or before 1970 leaves the record, and
/// the next call sends the same bytes again.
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
/// the node answers as applied); [`SdkError::ClockUnusable`] at the finish, with
/// the record kept the same way.
pub(crate) async fn send_publication<N, E>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    (keys, clock): (&AccountKeys, &dyn Clock),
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
    // Confirmed before the record is deleted: a stop in between sends the same
    // bytes again, which the node answers as applied.
    profile.confirm_published_batch(&pending.node_peer_id, &pending.batch, receipt)?;
    let finished_at = stamp_seconds(clock)?;
    profile.finish_publication(finished_at)?;
    Ok(Sent {
        receipt,
        signed_again,
    })
}

impl Profile {
    /// The node took both messages at `now` (Unix seconds): deletes the record
    /// and the first refusal, and stamps `now` on every retired one-time key of
    /// a replaced batch that waited for this publication (`retired`), in one
    /// transaction. The 30 days of those keys start here, never at signing.
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] for a damaged `RetiredPrekeys` list;
    /// [`ProfileError::PublicationChanged`] when the list changed meanwhile;
    /// [`ProfileError::Store`] when the write fails. The record then stays and
    /// the next publication sends the same bytes again, which the node answers
    /// as applied. Its one product caller is [`send_publication`].
    pub(super) fn finish_publication(&self, now: u64) -> Result<(), ProfileError> {
        let retired = StoredRetired::read(&self.database)?;
        let stamped = if retired.list.is_empty() {
            retired.list.clone()
        } else {
            retired.list.stamped(now, &self.held_one_time_ids()?)
        };
        let record = StoredRetired::encoded(&stamped)?;
        self.database
            .transaction(|transaction| {
                transaction.delete(RECORD_NAME)?;
                first_refusal::clear_in(transaction)?;
                retired.write_in(transaction, record.as_deref())
            })
            .map_err(exits::publication_changed)
    }

    /// The ids of the one-time prekeys the sealed set holds (none without a set).
    fn held_one_time_ids(&self) -> Result<Vec<u32>, ProfileError> {
        Ok(private_prekeys::load(
            &self.database,
            &self.root_key,
            self.device.registration_id(),
            self.device_id,
        )?
        .map(|held| held.one_time_prekey_ids())
        .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests;
