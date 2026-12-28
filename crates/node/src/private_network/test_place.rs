// SPDX-License-Identifier: AGPL-3.0-only
//! A data directory with sealed `pnet` key files, for the tests of the private
//! networks. Every key comes from a sealed file, as in the node.

use std::path::PathBuf;

use clap::Parser as _;
use pigeon_crypto::node_keys::{NodeInstance, OperatorKey, seal_network_key_for_tests};
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    clock::SystemClock,
    data_dir::{DataDirLock, prepare_locked, private_tempdir, set_permission_bits},
    key_files::{NodeInstanceName, NodeKeyFile},
    locked_memory::LockedBytes,
};
use pigeon_proto::identity_records::NetworkId;

use super::{OpenedNetwork, PrivateInstance, open_private_networks};
use crate::{
    config::Config,
    identity::{IdentityError, KeyFiles},
};

/// An operator key of the byte `byte`.
pub(super) fn operator_key(byte: u8) -> OperatorKey {
    OperatorKey::from_file_block(&NodeCharter::mint(), block(byte)).unwrap()
}

fn block(byte: u8) -> LockedBytes<32> {
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().fill(byte);
    block
}

/// The network whose id is the one byte `byte`.
pub(super) fn network(byte: u8) -> NetworkId {
    NetworkId::new(vec![byte]).unwrap()
}

/// The configuration of a node with `arguments`.
pub(super) fn config(arguments: &[&str]) -> Config {
    let config = Config::try_parse_from([&["pigeon-node"], arguments].concat()).unwrap();
    config.validate().unwrap();
    config
}

/// A locked data directory and the operator key of the node.
pub(super) struct Place {
    directory: tempfile::TempDir,
    lock: DataDirLock,
    key: OperatorKey,
}

impl Place {
    pub(super) fn new() -> Self {
        let directory = private_tempdir().unwrap();
        let (_, lock) = prepare_locked(&directory.path().join("data")).unwrap();
        Self {
            directory,
            lock,
            key: operator_key(1),
        }
    }

    fn data(&self) -> PathBuf {
        self.directory.path().join("data")
    }

    /// Where the `pnet` key file of `network` lies.
    pub(super) fn key_path(&self, network: &NetworkId) -> PathBuf {
        let instance = NodeInstance::Private(network.clone());
        let name = NodeInstanceName::new(&instance.locator()).unwrap();
        self.data().join(NodeKeyFile::Pnet(name).file_name())
    }

    /// The names of the files that hold a sealed secret.
    pub(super) fn sealed_files(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.data())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| {
                std::path::Path::new(name)
                    .extension()
                    .is_some_and(|extension| extension == "v1")
            })
            .collect();
        names.sort();
        names
    }

    /// Seals the key of the byte `key` for `network` under the operator key of
    /// the byte `operator` and writes it where the key file of `slot` lies.
    pub(super) fn seal_as(&self, network: &NetworkId, key: u8, operator: u8, slot: &NetworkId) {
        let sealed = seal_network_key_for_tests(
            &NodeCharter::mint(),
            &operator_key(operator),
            network,
            block(key),
        )
        .unwrap();
        let path = self.key_path(slot);
        std::fs::write(&path, sealed.as_bytes()).unwrap();
        assert!(set_permission_bits(&path, 0o600).unwrap());
    }

    /// Seals the key of the byte `key` as the key file of `network`.
    pub(super) fn seal(&self, network: &NetworkId, key: u8) {
        self.seal_as(network, key, 1, network);
    }

    /// Opens the private networks of `config` as the start does.
    pub(super) fn open(&mut self, config: &Config) -> Result<Vec<OpenedNetwork>, IdentityError> {
        let directory = self.data();
        open_private_networks(
            &mut KeyFiles {
                charter: &NodeCharter::mint(),
                operator_key: &self.key,
                lock: &mut self.lock,
                directory: &directory,
                clock: &SystemClock,
            },
            &config.private_networks().unwrap(),
        )
    }

    /// The listening instances of `config`, in the order of its networks.
    pub(super) fn instances(&mut self, config: &Config) -> Vec<PrivateInstance> {
        PrivateInstance::build_all(config, self.open(config).unwrap()).unwrap()
    }
}
