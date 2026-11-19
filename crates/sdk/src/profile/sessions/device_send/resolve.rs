// SPDX-License-Identifier: AGPL-3.0-only
//! Resolving the device a send is for when no stored session can be used (ADR
//! 0011 section 2.6, R4 and merge list, points 6.1 and 6.2; ADR 0014 sections 2.5
//! to 2.7).
//!
//! The order is the rule, and each step is one line of the module below:
//!
//! 1. the `IdentityDoc` and the `DeviceList` of the peer are fetched from the
//!    `directory` of the send ([`fetch_peer_records`]), and nothing else: no
//!    bundle, so no one-time prekey leaves the node;
//! 2. both go through the contact rules as one answer
//!    (`Profile::accept_answers_into_basis`): the list is sent to the join or the
//!    stale step, what it taught is **stored** in one transaction, and a refused
//!    `IdentityDoc`, a fork that taught or a bad list is returned only after that
//!    store (a list that fails to verify stores nothing);
//! 3. the device is the active holder of its id in the **stored** contact, not in
//!    the list the node served: a list that revokes the key, newer or older than
//!    the held one, ends the send here with `DeviceNotActive`, and one that gives
//!    the id to another key is stopped by the holder pin;
//! 4. only then is the bundle fetched (`peer::fetch_verified_bundle`), because the
//!    node removes a one-time prekey from its pool when it hands the bundle out.
//!    A send that refuses before this step costs no prekey.
//!
//! A list that teaches nothing (an identical copy, a lower list, another list
//! for the held version) is not an error here: the send goes on from the held
//! list, and nothing of the answer is stored.

use pigeon_crypto::{
    account::AccountId, device::DeviceId, error::DirectoryError,
    identity_records::device_list::RemoteDevice,
};

use super::commit::pin_holder;
use crate::{
    contacts::Source,
    directory::{DirectoryClient, FetchKind, OwnAccount},
    error::SdkError,
    peer::{FetchedBundle, fetch_verified_bundle},
    port::DirectoryNode,
    profile::{Profile, directory::stored_contacts::ReadContact},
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
/// two requests, no bundle. `own` is the account of this profile: its own
/// list is never read as a contact's (ADR 0027 section 2.2).
///
/// # Errors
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
    /// Runs the four steps of the module documentation for device `device_id` of
    /// `peer`. `chosen` is the device the first round of the send chose: a round
    /// whose holder of the id is another key is refused (`pin_holder`).
    ///
    /// # Errors
    /// [`SdkError::Transport`] for a request the node did not answer;
    /// [`SdkError::PeerRecord`] and [`SdkError::PeerEquivocation`] as
    /// `Profile::accept_contact` returns them (what the answer taught is stored
    /// first); [`SdkError::PeerBundle`] with `DeviceNotActive` when the stored
    /// contact lists no active key under the id, or another key than the first
    /// round chose, and for a bundle that does not verify; [`SdkError::Store`]
    /// with `ContactChanged` when another handle kept writing the contact.
    pub(super) async fn resolve_for_send<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        (peer, device_id): (&AccountId, DeviceId),
        chosen: &mut Option<RemoteDevice>,
    ) -> Result<Resolved, SdkError> {
        let records = fetch_peer_records(directory, peer, &OwnAccount::of_profile(self)).await?;
        let stored = self.accept_answers_into_basis(
            Source::Resolved,
            peer,
            &[(&records.identity_doc, &records.device_list)],
        )?;
        let device = stored
            .contact
            .device_list()
            .active_device(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        pin_holder(chosen, device)?;
        let bundle = fetch_verified_bundle(
            directory,
            peer,
            stored.contact.identity_doc().keys(),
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
