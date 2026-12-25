// SPDX-License-Identifier: AGPL-3.0-only
//! Opening the key files of the private networks at start, while the operator
//! key is held (ADR 0031 section 5.3).

use pigeon_crypto::node_keys::{NetworkKey, NodeInstance};

use crate::{
    config::PrivateNetwork,
    identity::{
        IdentityError, KeyFiles, NetworkKeyFile, NodeKeypair, OpenedIdentity, open_identity,
        open_network_key_file,
    },
};

/// A private network whose key files opened: what its instance is built from.
pub struct OpenedNetwork {
    /// The network, as the configuration describes it.
    pub network: PrivateNetwork,
    /// The libp2p key of the instance, which no other network has.
    pub keypair: NodeKeypair,
    /// The `pnet` key of the network.
    pub key: NetworkKey,
}

/// Opens the key files of `networks`, in their order. A network without a
/// `pnet` key file is left out, with one warning that names the file, and no
/// identity is made for it.
///
/// # Errors
/// [`IdentityError`] when a file is there and cannot be read or does not open.
/// The `pnet` file is opened first, so a refused one leaves no new identity.
pub fn open_private_networks(
    files: &mut KeyFiles<'_>,
    networks: &[PrivateNetwork],
) -> Result<Vec<OpenedNetwork>, IdentityError> {
    let mut opened = Vec::new();
    for network in networks {
        let key = match open_network_key_file(files, network.id())? {
            NetworkKeyFile::Opened(key) => key,
            NetworkKeyFile::Absent(path) => {
                tracing::warn!(
                    path = %path.display(),
                    "a private network has no key file, so the node does not run it"
                );
                continue;
            }
        };
        // The node secret hedges the nonces of challenges, and a private
        // instance issues none.
        let OpenedIdentity { keypair, .. } =
            open_identity(files, &NodeInstance::Private(network.id().clone()))?;
        opened.push(OpenedNetwork {
            network: network.clone(),
            keypair,
            key,
        });
    }
    Ok(opened)
}

#[cfg(test)]
mod tests;
