// SPDX-License-Identifier: AGPL-3.0-only
//! Publishing `DeviceList` v+1 inside the LV10 window (rule A9 of ADR 0025 section 2.8.4; ADR 0014
//! sections 2.4, "Linking order", and 2.9). The rounds are the shared publication of the own list
//! ([`crate::own_list::publish_own_device_list`]); this module builds the linking operation and
//! keeps its own rules:
//! - No request starts at or after the deadline: the remaining time is read from the monotonic
//!   clock before every publish request and bounds it.
//! - No request is retried after the deadline or after an unknown outcome: a `STALE` or `CONFLICT`
//!   allows only a new request above the verified served version, over the join, while time is
//!   left; a request without an answer is never sent again, the list is fetched instead.
//! - The record is kept before it leaves, so one version is never signed twice; the offered key is
//!   recorded in the same transaction (`Profile::keep_offered_records`).
//! - A failure after that is not told apart by its error: whether the next list revokes the offered
//!   key is decided by the record of the key, "a request may have left", which survives a kill (ADR
//!   0025 A9, "The record of K"). Further reasoning: ADR 0025 section 2.15.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    identity_records::{
        AccountKeys,
        listing_grant::{ListingGrant, PasswordAct},
    },
    local_protection::MonotonicClock,
};

use super::{OfferedListing, error::StepFourError};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    linking::Deadline,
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
/// the one this device already held; `grant` is the listing grant of the
/// confirmation that started the linking.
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
    grant: ListingGrant<PasswordAct>,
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
            grant,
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
