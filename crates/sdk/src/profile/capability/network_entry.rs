// SPDX-License-Identifier: AGPL-3.0-only
//! The network of a connection of class N, with what proves the account there (ADR 0038 section
//! 2.1, ADR 0039 section 2.1).
//!
//! A private network is entered with a signer or not at all: [`Profile::entry_to`] is the one place
//! that makes such an entry, and it refuses a removed device. A device that no list names yet (a
//! first publication, a recovery, a linking) has nothing to prove and names the public network,
//! [`NetworkEntry::public`].

use pigeon_proto::identity_records::NetworkId as ProtoNetworkId;

use super::AccessSigner;
use crate::{error::SdkError, identifiers::NetworkId, profile::Profile};

/// The network that a connection of class N names, spent by the one connection it was made for.
#[must_use = "an entry is spent by the one connection it was made for"]
pub struct NetworkEntry<'a> {
    /// `None` in the public network, where nothing is opened and nothing is proven.
    private: Option<AccessSigner<'a>>,
}

impl<'a> NetworkEntry<'a> {
    /// The public network: the connection opens no network and proves no account.
    pub const fn public() -> Self {
        Self { private: None }
    }

    /// The network that the connection names.
    #[must_use]
    pub fn network(&self) -> NetworkId {
        let network = self.private.as_ref().map(AccessSigner::network);
        NetworkId::from_proto(network.map_or_else(ProtoNetworkId::public, Clone::clone))
    }

    /// The signer of the account proof, for the connection that opens the private network which it
    /// names; `None` in the public network.
    #[must_use]
    pub fn into_signer(self) -> Option<AccessSigner<'a>> {
        self.private
    }
}

impl Profile {
    /// The entry of this device to `network` for one connection of class N.
    ///
    /// # Errors
    /// For a private network, [`SdkError::OwnDeviceRemoved`] for a removed device and the errors of
    /// reading the observed set. The public network refuses nothing here: each send there takes
    /// its own permit.
    pub(crate) fn entry_to(&self, network: &ProtoNetworkId) -> Result<NetworkEntry<'_>, SdkError> {
        if network.is_public() {
            return Ok(NetworkEntry::public());
        }
        let signer = self.permitted_signer()?;
        Ok(NetworkEntry {
            private: Some(signer.access_signer(network.clone())),
        })
    }

    /// The signer that proves the account on one connection in the public network, which asks the
    /// node for the networks it serves to the account and does nothing else (ADR 0039 section 2.1).
    ///
    /// # Errors
    /// As [`Profile::entry_to`] for a private network.
    pub(crate) fn signer_of_the_access_list(&self) -> Result<AccessSigner<'_>, SdkError> {
        Ok(self
            .permitted_signer()?
            .access_signer(ProtoNetworkId::public()))
    }

    /// The entry of this device to `network` for one connection of class N that the caller opens
    /// itself, to a directory for example.
    ///
    /// # Errors
    /// For a private network, [`SdkError::OwnDeviceRemoved`] for a removed device and the errors of
    /// reading the observed set.
    pub fn network_entry(&self, network: &NetworkId) -> Result<NetworkEntry<'_>, SdkError> {
        self.entry_to(network.as_proto())
    }
}

#[cfg(test)]
mod tests;
