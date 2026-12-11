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

use pigeon_crypto::account::AccountId;
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::error::{ContactError, StoreError};

use super::RotationGrantMessage;
use crate::{
    contacts::StoredContact,
    directory::DirectoryClient,
    error::{SdkError, StoreCause, is_refusal},
    identifiers::{DeviceId, NetworkId as SdkNetworkId},
    messenger::Messenger,
    port::{DirectoryConnector, DirectoryNode, NodeConnector},
    size_class::SizeClass,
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
                // `learn_contact_list` turns a refusal into the held list, so
                // a transport error here is always a node that did not answer.
                Err(SdkError::Transport(_)) => return Ok(None),
                Err(other) => return Err(other),
            };
            for (device_id, _key) in contact.device_list_crypto().devices().active() {
                let blob = self
                    .profile
                    .seal_grant_only_for_device(
                        &self.account,
                        &mut directory,
                        &peer,
                        DeviceId::from_crypto(device_id),
                        &SdkNetworkId::from_proto(network.clone()),
                        SizeClass::MailboxPut,
                        Arc::clone(&self.clock),
                        // The rotation keeps its own pending record and seals
                        // again on a retry: no copy is queued here.
                        None,
                    )
                    .await;
                match blob {
                    Ok(blob) => sealed.messages.push(RotationGrantMessage {
                        peer,
                        device_id: DeviceId::from_crypto(device_id),
                        network: SdkNetworkId::from_proto(network.clone()),
                        blob,
                    }),
                    Err(SdkError::Transport(error)) if !is_refusal(&error) => return Ok(None),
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
    /// fetch of `Profile::learn_contact_list`. `None` when the gate refuses or no
    /// contact is held.
    ///
    /// # Errors
    /// As `Profile::learn_contact_list`, and [`SdkError::PeerRecord`] for a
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
        self.profile.learn_contact_list(directory, peer).await
    }
}

/// Whether `error` says that the stored contact of a grantee can no longer be
/// read: a record that no longer verifies, one the store cannot decode, or one
/// that stands beside a tombstone (the store refuses it at every load). The
/// round passes such a grantee over and counts it (local damage must not hold
/// the rotation of a mailbox); any other failure of the store stops the run.
const fn is_unreadable_contact(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::PeerRecord(_)
            | SdkError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactMalformed | ContactError::ContactTombstoneMalformed
            )))
    )
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::error::RecordError;

    use super::*;
    use crate::error::RecordCause;

    #[test]
    fn only_a_contact_that_cannot_be_read_is_passed_over() {
        let unreadable = [
            SdkError::PeerRecord(RecordCause(RecordError::WrongAccount)),
            SdkError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactMalformed,
            ))),
            SdkError::Store(StoreCause(StoreError::Contact(
                ContactError::ContactTombstoneMalformed,
            ))),
        ];
        let others = [
            SdkError::OwnKeyStandby,
            SdkError::OwnRecordInvalid(RecordCause(RecordError::WrongAccount)),
        ];
        assert!(unreadable.iter().all(is_unreadable_contact));
        assert!(!others.iter().any(is_unreadable_contact));
    }
}
