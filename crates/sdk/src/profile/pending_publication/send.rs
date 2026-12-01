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

/// Sends the bundle and then the batch of `pending` and deletes the record. A
/// removed device sends nothing, a resumed publication included (ADR 0027
/// section 2.4). A `STALE` answer is signed again once, inside the window of
/// `exits`; a second one is `PublicationNodeFault`. A clock at or before 1970
/// leaves the record; the next call sends the same bytes.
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
    /// and the first refusal and stamps `now` on every retired one-time key
    /// that waited for this publication, in one transaction: their 30 days
    /// start here, never at signing. On a failure the record stays; the next
    /// publication sends the same bytes again.
    pub(in crate::profile) fn finish_publication(&self, now: u64) -> Result<(), ProfileError> {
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
        Ok(self
            .vault
            .private_prekeys(
                &self.database,
                self.device.registration_id(),
                self.device_id,
            )?
            .map(|held| held.one_time_prekey_ids())
            .unwrap_or_default())
    }
}

#[cfg(test)]
mod tests;
