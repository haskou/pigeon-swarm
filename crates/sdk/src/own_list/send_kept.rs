// SPDX-License-Identifier: AGPL-3.0-only
//! The one way the kept own `DeviceList` is sent again as it is: nothing is signed, so no password
//! is asked (ADR 0025 section 10). Every caller names the network by the connection it opened, and
//! the network stops waiting for the revocation only when its node takes these bytes.

use pigeon_proto::directory::RecordKind;

use super::sent::{Sent, answered_within};
use crate::{
    directory::DirectoryClient, error::SdkError, mailbox_vault::SendPermit, port::DirectoryNode,
    profile::Profile,
};

/// Sends the list the profile keeps now over `directory`, once, when this device may: its listing
/// is confirmed, its key is active and no key of an unfinished linking is in the list. Otherwise
/// nothing is sent. Whether the node took the list.
///
/// # Errors
/// `OwnDeviceRemoved` for a removed device; those of [`publish_kept_list`] and of reading the
/// records.
pub(crate) async fn send_kept_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
) -> Result<bool, SdkError> {
    if profile.listing_unconfirmed()? {
        return Ok(false);
    }
    match profile.refuse_linking_unless_active(profile.account_id(), &[]) {
        Err(SdkError::OwnKeyStandby) => return Ok(false),
        standing => standing?,
    }
    // Asked again here, after the connection was opened: a list that came meanwhile may say that
    // this device was removed.
    let permit = profile.refuse_sending_when_removed()?;
    publish_kept_list(directory, profile, permit).await
}

/// Sends the list the profile keeps now over `directory`, once, with `permit`. A device that
/// revoked its own key calls it with a permit from before that list was kept; every other caller
/// goes through [`send_kept_list`]. Whether the node took the list: a node that holds a newer or
/// another list refuses it, and only a new signature reaches that network.
///
/// # Errors
/// The transport, another refusal of the node, and reading the records.
pub(crate) async fn publish_kept_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    profile: &Profile,
    permit: SendPermit<'_>,
) -> Result<bool, SdkError> {
    let Some(kept) = profile.published_records_crypto(profile.account_id())? else {
        return Ok(false);
    };
    if !kept.is_settled() {
        return Ok(false);
    }
    let (_, list) = kept.records_to_hand_out()?;
    let request = directory.publish_record_proto(RecordKind::DeviceList, list.to_vec(), permit);
    match answered_within(profile.timer(), None, request).await {
        Sent::Accepted => {
            if let Some(network) = directory.network() {
                profile.note_list_taken(network, list);
            }
            Ok(true)
        }
        Sent::Stale { .. } | Sent::Conflict => {
            if let Some(network) = directory.network() {
                profile.note_list_refused(network, kept.core_list().version());
            }
            Ok(false)
        }
        Sent::Refused(error) | Sent::Unanswered(Some(error)) => Err(error.into()),
        Sent::Unanswered(None) => Ok(false),
    }
}

#[cfg(test)]
mod tests;
