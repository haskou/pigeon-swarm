// SPDX-License-Identifier: AGPL-3.0-only
//! Joining a private network: the `IdentityDoc` that lists it, published, and the file with which
//! the owner of a node adds the account there (ADR 0038 section 2.2).
//!
//! The document goes to the node of the account, in the public network (`crate::own_doc`). The node
//! of the network to join may be another one: it is dialled so that its handshake proves its id,
//! unless that id is the one of the node of the account, told nothing, and kept as a known node of
//! that network. The access itself comes from the owner, who runs `network-member add` with the
//! file, so nothing here says that the account is a member.
//!
//! The own list is fetched through the learning exit first, so a change that another device made
//! is noticed and the file never carries a list older than the one the node serves, nor one that
//! leaves out a revocation this device knows: the owner would let the revoked device in. The
//! document is kept before it is sent, and the file comes back only when the node took it. A call
//! that failed is repeated as it is: a kept document is sent again, never signed again.

use pigeon_core::own_list::VerifiedOwnList;
use pigeon_crypto::error::RecordError;
use pigeon_proto::member_file::MemberRecords;

use crate::{
    directory::{DirectoryClient, if_held::fetch_list_if_held},
    error::{RecordCause, SdkError, TransportError},
    identifiers::{AccountId, NetworkId},
    own_doc::DocUse,
    port::{DirectoryConnector, DirectoryNode, NetworkEntry},
    profile::{Profile, ProfileError, StoredNode, own_records::PublishedRecords},
};

/// What a person gives to the owner of a node to be added to a network. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct JoinedNetwork {
    /// The account, to be compared over another way than the file: the file does not say who made
    /// it.
    pub account_id: AccountId,
    /// The bytes of the file for `network-member add`.
    pub member_file: Vec<u8>,
    /// The version of the device list in the file, which the owner compares: an older list is
    /// signed as well as the newest one.
    pub device_list_version: u64,
    /// How many devices the device list in the file lists as active, to be compared too.
    pub active_devices: usize,
}

/// Why [`Profile::join_network`] made no file.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JoinNetworkError {
    /// Every account is in the public network from its creation.
    #[error("the account is in the public network already")]
    PublicNetwork,
    /// The node serves a device list that this device did not take over: a newer one that does not
    /// say all that this device knows, or another one of the same version. Or this device knows a
    /// revocation that the list it keeps does not say yet. The password ends both: a revocation or
    /// [`Profile::reconcile_device_list`] signs the next list, and then the join works.
    #[error(
        "the device list that this device keeps is not the newest of the account: finish the \
         revocation or publish the device list first, then join again"
    )]
    DeviceListNotCurrent,
    /// The node, the signature or the records of the profile.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// The profile refused: its seed could not be opened, or its listing is unconfirmed
    /// ([`ProfileError::ListingUnconfirmed`]).
    #[error(transparent)]
    Profile(#[from] ProfileError),
}

impl From<TransportError> for JoinNetworkError {
    fn from(error: TransportError) -> Self {
        Self::Sdk(error.into())
    }
}

impl Profile {
    /// Adds `network` to the networks of the account and returns what the owner of a node of it
    /// needs. `address` is a node of `network`, which is kept as a known one: its id is that of the
    /// node of the account, or it proved it. The document goes to the kept node of the account, or
    /// to `address` for a profile that kept none.
    ///
    /// # Errors
    /// [`JoinNetworkError::PublicNetwork`] and [`JoinNetworkError::DeviceListNotCurrent`]. As
    /// [`JoinNetworkError::Sdk`]: `OwnDeviceRemoved` and `OwnKeyStandby`, for this device may sign
    /// nothing; `OwnRecordsNotPublished` when this profile or the node holds no records of the
    /// account; the refusal of the node, for example `STALE` when another device published at the
    /// same time, after which the call is repeated. [`JoinNetworkError::Profile`].
    pub async fn join_network<C: DirectoryConnector>(
        &self,
        connector: &C,
        network: &NetworkId,
        address: &str,
    ) -> Result<JoinedNetwork, JoinNetworkError> {
        if network.is_public() {
            return Err(JoinNetworkError::PublicNetwork);
        }
        let node = StoredNode::from_text(address).ok_or(TransportError::InvalidAddress)?;
        self.refuse_unconfirmed_listing()?;
        self.refuse_linking_unless_active(self.account_id(), &[])?;
        let account = self.stored_account()?;
        let own_node = self.stored_node()?.unwrap_or_else(|| node.clone());
        if own_node.peer_id() != node.peer_id() {
            drop(
                connector
                    .connect_directory(NetworkEntry::public(), address)
                    .await?,
            );
        }
        let own_address = own_node.address().to_string();
        let mut directory =
            DirectoryClient::connect(connector, NetworkEntry::public(), &own_address).await?;
        self.learn_served_list(&mut directory).await?;
        let usage = DocUse::Sign {
            account: &account,
            joined: Some(network.as_proto()),
        };
        self.take_over_own_doc(&mut directory, usage).await?;
        self.keep_node_of_network(network.as_proto(), node)?;
        let records = self.records_for_others()?;
        let (identity_doc, device_list) = records.records_to_hand_out()?;
        let member_file = MemberRecords {
            identity_doc,
            device_list,
        }
        .to_file()
        .map_err(|_| SdkError::OwnRecordInvalid(RecordCause(RecordError::Internal)))?;
        // Read here, not by the caller: a later read can find a newer list than the one in the file.
        let list = records.device_list_crypto();
        Ok(JoinedNetwork {
            account_id: AccountId::from_crypto(*self.account_id()),
            member_file,
            device_list_version: list.version(),
            active_devices: list.devices().active().len(),
        })
    }

    /// Learns the list that the node serves, and refuses the join while this device keeps another.
    async fn learn_served_list<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
    ) -> Result<(), JoinNetworkError> {
        let account_id = self.account_id();
        let kept = self.records_or_refuse()?;
        let served = fetch_list_if_held(directory, *account_id.as_bytes()).await?;
        let served = served.ok_or(SdkError::OwnRecordsNotPublished)?;
        let keys = kept.identity_doc_crypto().keys();
        let served = served.observe_to_learn(self, account_id, keys)?;
        let served = VerifiedOwnList::verify(served.into_bytes(), keys)
            .map_err(|error| SdkError::PeerRecord(RecordCause(error)))?;
        self.refuse_linking_unless_active(account_id, &[served.list()])?;
        let kept = self.records_for_others()?;
        let known = kept.core_list();
        if served.version() >= known.version() && served.bytes() != known.bytes() {
            return Err(JoinNetworkError::DeviceListNotCurrent);
        }
        Ok(())
    }

    /// The kept records, when their list says every revocation that this device knows.
    fn records_for_others(&self) -> Result<PublishedRecords, JoinNetworkError> {
        if self.kept_list_needs_a_signature()? {
            return Err(JoinNetworkError::DeviceListNotCurrent);
        }
        Ok(self.records_or_refuse()?)
    }
}

#[cfg(test)]
mod tests;
