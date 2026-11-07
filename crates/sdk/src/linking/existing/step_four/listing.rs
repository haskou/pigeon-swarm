// SPDX-License-Identifier: AGPL-3.0-only
//! Publishing `DeviceList` v+1 inside the LV10 window (rule A9 of ADR 0025
//! section 2.8.4; ADR 0014 section 2.4, "Linking order", and section 2.9).
//! The rounds are the shared publication of the own list
//! ([`crate::own_list::publish_own_device_list`], card PS-816); this module
//! builds the linking operation from the context of step four and keeps the
//! rules that are its own. Three rules shape the loop:
//!
//! - **No request starts at or after the deadline.** The remaining time is read
//!   from the monotonic clock before every publish request and bounds that
//!   request.
//! - **No request is retried after the deadline, and none after an unknown
//!   outcome.** A `STALE` or a `CONFLICT` is a refusal that asks for a merge
//!   (ADR 0014 section 2.4 and follow-up F6), so a new request above the
//!   version of the verified list the node serves, over the join of that list
//!   and the devices already known, is the only repeat, and only while time
//!   is left. A request whose
//!   answer is missing is never sent again: the list is fetched to learn what
//!   the node holds.
//! - **The record is kept before it leaves** (PS-478), so one version is never
//!   signed twice. The key the list offers is recorded in the same transaction
//!   (`Profile::keep_offered_records`), so it is on disk before the first
//!   request is handed to the transport.
//! - **A failure after that is not told apart by its error.** Whether the
//!   next own list must revoke the offered key is decided by the record of the
//!   key, which is the fact "a request may have left the device" and survives a
//!   kill at any point; no variant of [`StepFourError`] adds the key or
//!   removes it (ADR 0025 A9, "Scope" and "The record of K"). The next list is
//!   built from `Profile::next_list_base`, above `max(kept, held, fetched)`
//!   with every offered key revoked.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, identity_records::AccountKeys,
    local_protection::MonotonicClock,
};

use super::{OfferedListing, error::StepFourError};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    linking::pending::Deadline,
    own_list::{
        LinkingWindow, OwnListOperation, OwnListOutcome, OwnListSubject, fetch_served,
        publish_own_device_list,
    },
    port::DirectoryNode,
    profile::Profile,
};

/// What the publication needs, borrowed from the caller.
pub(super) struct PublishContext<'step> {
    pub(super) account: &'step Account,
    pub(super) account_id: &'step AccountId,
    pub(super) keys: &'step AccountKeys,
    pub(super) profile: &'step Profile,
    pub(super) identity_doc_bytes: &'step [u8],
    pub(super) clock: &'step dyn MonotonicClock,
    pub(super) deadline: Deadline,
}

impl PublishContext<'_> {
    /// What the shared publication acts for.
    pub(super) const fn subject(&self) -> OwnListSubject<'_> {
        OwnListSubject {
            account: self.account,
            account_id: self.account_id,
            keys: self.keys,
            identity_doc_bytes: self.identity_doc_bytes,
        }
    }
}

/// The list the node holds that lists the new key.
pub(super) struct Listed {
    /// Its version.
    pub(super) version: u64,
    /// The id the key is listed under.
    pub(super) device_id: DeviceId,
}

/// Signs `DeviceList` v+1 listing the key of `offered` and publishes it, as the
/// module documentation orders. `fetched` is the list just fetched and `held`
/// the one this device already held.
///
/// # Errors
/// [`StepFourError::DeadlineOver`] when no request may start;
/// [`StepFourError::DeviceListConflict`], [`StepFourError::Refused`] and
/// [`StepFourError::VersionFloorNotReached`] for the node's refusals;
/// [`StepFourError::OutcomeUnknown`] after a request without an answer when the
/// fetched list does not list the key; [`StepFourError::Sdk`] for signing and
/// the profile.
pub(super) async fn publish_listing<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    context: &PublishContext<'_>,
    offered: &OfferedListing,
    fetched: &VerifiedOwnList,
    held: &VerifiedOwnList,
) -> Result<Listed, StepFourError> {
    let outcome = publish_own_device_list(
        directory,
        context.profile,
        &context.subject(),
        OwnListOperation::Linking {
            offered,
            window: LinkingWindow {
                clock: context.clock,
                deadline: context.deadline,
            },
            fetched,
            held,
        },
    )
    .await?;
    match outcome {
        OwnListOutcome::Published {
            version,
            device_id: Some(device_id),
        } => Ok(Listed { version, device_id }),
        _ => Err(StepFourError::OutcomeUnknown),
    }
}

/// Fetches the account's `DeviceList` as the node serves it now, observes it
/// (ADR 0027 section 2.2: the bytes, before the list is verified or joined)
/// and verifies it.
///
/// # Errors
/// [`SdkError::Transport`] when the node refuses or fails;
/// [`SdkError::PeerRecord`] for a list that does not verify;
/// [`SdkError::OwnRecordInvalid`] for a stored observation record that does
/// not decode.
pub(super) async fn fetch_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    subject: &OwnListSubject<'_>,
) -> Result<VerifiedOwnList, SdkError> {
    Ok(fetch_served(directory, profile, subject).await?)
}
