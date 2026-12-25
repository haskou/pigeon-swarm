// SPDX-License-Identifier: AGPL-3.0-only
//! Resolving the device a send is for when no stored session can be used (ADR
//! 0011 section 2.6, R4 and merge points 6.1 and 6.2; ADR 0014 sections 2.5 to
//! 2.7).
//!
//! The order is the rule: the peer's `IdentityDoc` and `DeviceList` are fetched
//! from the send's `directory` ([`fetch_peer_records`]), with no bundle, so no
//! prekey leaves the node; both go through the contact rules as one answer
//! (`Profile::accept_answers_after_wait`) and what they taught is stored in one
//! transaction, with a refused document, a fork or a bad list returned only
//! after that store (a list that fails to verify stores nothing); the device
//! must be the active holder of its id in the stored contact, not in the served
//! list, so a revoking list ends the send with `DeviceNotActive` and one that
//! gives the id to another key meets the holder pin; only then is the bundle
//! fetched, since the node removes a prekey when it hands the bundle out. A
//! list that teaches nothing is no error: the send goes on from the held list.
//!
//! A seal is always for a held contact: step 1 of a send stores a new account before any device is
//! sealed for. So a contact that is not held here was deleted while the send waited, and the
//! resolution ends with `ProfileNotAContact` and does not write it back.

use pigeon_crypto::{
    account::AccountId, error::DirectoryError, identity_records::device_list::RemoteDevice,
};

use super::commit::pin_holder;
use crate::{
    contacts::Source,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::SdkError,
    peer::{FetchedBundle, fetch_verified_bundle},
    port::DirectoryNode,
    profile::{
        Profile,
        devices::grants::send::PeerDevice,
        directory::stored_contacts::{NoContact, ReadContact},
    },
};

/// The records a node served for the peer of a send, unverified.
struct PeerRecords {
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
}

/// What the resolution of a send settled: the stored contact the session row is
/// committed against, the device, and its verified bundle.
pub(super) struct Resolved {
    /// The contact as stored, with the record it was stored as.
    pub(super) stored: ReadContact,
    /// The active holder of the device id in `stored`.
    pub(super) device: RemoteDevice,
    /// The bundle of `device`, verified, and the one-time prekey it came with.
    pub(super) bundle: FetchedBundle,
}

/// Asks `directory` for the `IdentityDoc` and then the `DeviceList` of `peer`:
/// two requests, no bundle. `own` is the account of this profile: its own list
/// is never read as a contact's (ADR 0027 section 2.2). Errors:
/// [`SdkError::Transport`] when a request fails or the node refuses it;
/// [`SdkError::OwnListAsContactList`] when `peer` is `own`.
async fn fetch_peer_records<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    own: &OwnAccount,
) -> Result<PeerRecords, SdkError> {
    let account = *peer.as_bytes();
    let identity_doc = directory
        .fetch_record(FetchKind::IdentityDoc, account)
        .await?;
    let device_list = directory
        .fetch_device_list(account)
        .await?
        .of_contact(own)?;
    Ok(PeerRecords {
        identity_doc,
        device_list,
    })
}

impl Profile {
    /// Runs the four steps of the module documentation for the device
    /// `target.device_id` of `target.peer`. `chosen` is the device the first
    /// round chose: a round whose holder of the id is another key is refused
    /// (`pin_holder`). Errors: `Transport`, `PeerRecord`, `PeerEquivocation`
    /// (what the answer taught is stored first), `DeviceNotActive`,
    /// `ContactChanged`, `ProfileNotAContact`.
    pub(super) async fn resolve_for_send<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        target: PeerDevice<'_>,
        chosen: &mut Option<RemoteDevice>,
    ) -> Result<Resolved, SdkError> {
        let PeerDevice { peer, device_id } = target;
        let records = fetch_peer_records(directory, peer, &OwnAccount::of_profile(self)).await?;
        let stored = self.accept_answers_after_wait(
            Source::Resolved,
            peer,
            &[(&records.identity_doc, &records.device_list)],
            NoContact::Deleted,
        )?;
        let device = stored
            .contact
            .holder_of(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        pin_holder(chosen, device)?;
        let bundle = fetch_verified_bundle(
            directory,
            peer,
            stored.contact.identity_doc_crypto().keys(),
            &device,
        )
        .await?;
        Ok(Resolved {
            stored,
            device,
            bundle,
        })
    }
}
