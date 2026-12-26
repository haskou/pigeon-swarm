// SPDX-License-Identifier: AGPL-3.0-only
//! Which networks of the own account a node serves, and which it does not.
//!
//! The networks are those of the own `IdentityDoc`; what the node says only sorts them, so a
//! network that the node names and the account is not in is never shown. Where else a network can
//! be reached comes from what this device keeps by itself, never from the node.
//!
//! | what the node answered | a network it lists | a network it leaves out |
//! | --- | --- | --- |
//! | the list | available | not available from this node |
//! | the list, with the mark that it may lack one | available | not known |
//! | nothing, or anything else | not known | not known |

use pigeon_platform::error_chain::chain_text;

use crate::{
    error::{SdkError, TransportError},
    identifiers::NetworkId,
    port::{AccessList, DirectoryConnector},
    profile::{Profile, StoredNode},
};

/// A network of the account and what one node said about it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkAtNode {
    /// The network.
    pub network: NetworkId,
    /// What the node said.
    pub standing: NetworkStanding,
}

/// What one node said about a network of the account.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkStanding {
    /// The node serves the network to this account.
    Available,
    /// The node does not serve the network, or not to this account: it does not tell the two
    /// apart.
    NotAvailableFromThisNode {
        /// The other nodes of the network that this device knows, the newest first; empty when it
        /// knows none.
        reach: Vec<StoredNode>,
    },
    /// The node gave no answer that says it. Never a sign that the network is not there.
    NotKnown,
}

impl Profile {
    /// Asks the node at `address` which networks of the account it serves, on one connection that
    /// proves the account to it and carries nothing else. Every network of the account comes back,
    /// ascending; a node that cannot be reached leaves each one [`NetworkStanding::NotKnown`].
    ///
    /// # Errors
    /// [`TransportError::InvalidAddress`] for an address that is none;
    /// [`SdkError::OwnDeviceRemoved`] for a device that is not of the account any more;
    /// [`SdkError::NodeAddressMalformed`] and [`SdkError::Store`] for a profile that cannot be
    /// read.
    pub async fn networks_at_node<D: DirectoryConnector>(
        &self,
        connector: &D,
        address: &str,
    ) -> Result<Vec<NetworkAtNode>, SdkError> {
        let networks = self.account_networks()?;
        let signer = self.signer_of_the_access_list()?;
        let list = match connector.networks_of_account(signer, address).await {
            Ok(list) => Some(list),
            Err(TransportError::InvalidAddress) => {
                return Err(TransportError::InvalidAddress.into());
            }
            Err(error) => {
                tracing::warn!(error = %chain_text(&error), "a node did not say its networks");
                None
            }
        };
        let asked = StoredNode::from_text(address);
        networks
            .into_iter()
            .map(|network| {
                let standing = self.standing_of(&network, list.as_ref(), asked.as_ref())?;
                Ok(NetworkAtNode { network, standing })
            })
            .collect()
    }

    fn standing_of(
        &self,
        network: &NetworkId,
        list: Option<&AccessList>,
        asked: Option<&StoredNode>,
    ) -> Result<NetworkStanding, SdkError> {
        Ok(match list.and_then(|list| list.serves(network)) {
            Some(true) => NetworkStanding::Available,
            Some(false) => {
                let mut reach = self.nodes_of_network(network.as_proto())?;
                reach.retain(|node| asked.is_none_or(|asked| asked.peer_id() != node.peer_id()));
                NetworkStanding::NotAvailableFromThisNode { reach }
            }
            None => NetworkStanding::NotKnown,
        })
    }
}

#[cfg(test)]
mod tests;
