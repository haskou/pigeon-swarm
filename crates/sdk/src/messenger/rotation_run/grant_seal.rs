// SPDX-License-Identifier: AGPL-3.0-only
//! Step 3 of a rotation round (rows W8 and W10 of spec section 3.2.1; spec
//! section 4.5.7): the grant-only messages of the rotated mailbox, sealed on a
//! class N directory connection for every grantee of `Profile::grantees`. Per
//! grantee, in this order: the grant gate on the contact the profile holds
//! (`Profile::held_contact_grant_refusal`), so an account no grant of the
//! mailbox may go to causes no request; one learning fetch of its `DeviceList`;
//! one message per active device of that list, sealed by
//! `Profile::seal_grant_only_for_device`. A grantee whose stored contact can no
//! longer be read is passed over and counted; a device that cannot be sealed
//! for is skipped; a node that does not answer with a refusal leaves the round
//! waiting for its messages.

use std::sync::Arc;

use pigeon_core::payload::SizeClass;
use pigeon_crypto::account::AccountId;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::error::{ContactError, StoreError};

use super::RotationGrantMessage;
use crate::{
    contacts::StoredContact,
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    messenger::Messenger,
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
};

/// The sealed grant-only messages of one round, and how many grantees were
/// passed over because a record of theirs could not be read.
pub(super) struct SealedGrants {
    pub(super) messages: Vec<RotationGrantMessage>,
    pub(super) unreadable_contacts: usize,
}

impl<C: NodeConnector + DirectoryConnector> Messenger<'_, C> {
    /// Step 3: the grant-only messages of the mailbox in `network`, sealed on a
    /// class N directory connection to `address`, or `None` when a node did not
    /// answer.
    pub(super) async fn seal_grants(
        &self,
        address: &str,
        network: &NetworkId,
    ) -> Result<Option<SealedGrants>, SdkError> {
        let Ok(node) = self.connector.connect_directory(address).await else {
            return Ok(None);
        };
        let mut directory = DirectoryClient::new(node);
        let grantees = self.profile.grantees()?;
        let mut sealed = SealedGrants {
            messages: Vec::new(),
            unreadable_contacts: grantees.skipped,
        };
        for peer in grantees.accounts {
            let contact = match self.grantable_contact(&mut directory, &peer, network).await {
                Ok(Some(contact)) => contact,
                Ok(None) => continue,
                Err(error) if is_unreadable_contact(&error) => {
                    sealed.unreadable_contacts += 1;
                    continue;
                }
                // `learn_device_list` turns a refusal into the held list, so
                // a transport error here is always a node that did not answer.
                Err(SdkError::Transport(_)) => return Ok(None),
                Err(other) => return Err(other),
            };
            for (device_id, _key) in contact.device_list().devices().active() {
                let blob = self
                    .profile
                    .seal_grant_only_for_device(
                        &self.account,
                        &mut directory,
                        &peer,
                        device_id,
                        network,
                        SizeClass::MailboxPut,
                        Arc::clone(&self.clock),
                    )
                    .await;
                match blob {
                    Ok(blob) => sealed.messages.push(RotationGrantMessage {
                        peer,
                        device_id,
                        network: network.clone(),
                        blob,
                    }),
                    Err(SdkError::Transport(error)) if !error.is_refusal() => return Ok(None),
                    Err(error @ (SdkError::OwnDeviceRemoved | SdkError::Store(_))) => {
                        return Err(error);
                    }
                    // Row W8: a device that cannot be sealed for (no session at
                    // the floor, not confirmed, not an active holder, no grant
                    // may go) is skipped, and the round completes.
                    Err(_) => {}
                }
            }
        }
        Ok(Some(sealed))
    }

    /// The contact of `peer` for a grant of the mailbox in `network`: the grant
    /// gate on the contact the profile holds first (row W10), so a peer no
    /// grant may go to causes no request on `directory`; then the learning
    /// fetch of [`Self::learn_device_list`]. `None` when the gate refuses or no
    /// contact is held.
    ///
    /// # Errors
    /// As [`Self::learn_device_list`], and [`SdkError::PeerRecord`] for a
    /// stored contact that no longer verifies.
    async fn grantable_contact<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        network: &NetworkId,
    ) -> Result<Option<StoredContact>, SdkError> {
        if self
            .profile
            .held_contact_grant_refusal(peer, network)?
            .is_err()
        {
            return Ok(None);
        }
        self.learn_device_list(directory, peer).await
    }

    /// The contact of `peer` with its `DeviceList` as it stands now (row W8):
    /// one learning fetch on `directory`, kept by the contact rules (it
    /// counts as this open's list fetch of its active devices). A list the
    /// rules refuse (an older one, a fork, one that does not verify) or one the
    /// node refuses to serve leaves the held verified list. `None` when no
    /// contact is held.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node did not answer; [`SdkError::Store`].
    async fn learn_device_list<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
    ) -> Result<Option<StoredContact>, SdkError> {
        let served = match directory.fetch_device_list(*peer.as_bytes()).await {
            Ok(served) => served,
            Err(error) if error.is_refusal() => return self.profile.contact(peer),
            Err(error) => return Err(error.into()),
        };
        let list = served.of_contact(&OwnAccount::of_profile(self.profile))?;
        let Some(held) = self.profile.contact(peer)? else {
            return Ok(None);
        };
        match self
            .profile
            .accept_contact(peer, held.identity_doc_bytes(), &list)
        {
            Ok(contact) => {
                self.profile.note_lists_fetched(&contact);
                Ok(Some(contact))
            }
            Err(SdkError::Store(error)) => Err(error.into()),
            Err(_refused) => self.profile.contact(peer),
        }
    }
}

/// Whether `error` says that the stored contact of a grantee can no longer be
/// read: a record that no longer verifies, or one the store cannot decode. The
/// round passes such a grantee over and counts it (local damage must not hold
/// the rotation of a mailbox); any other failure of the store stops the run.
const fn is_unreadable_contact(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::PeerRecord(_)
            | SdkError::Store(StoreError::Contact(ContactError::ContactMalformed))
    )
}
