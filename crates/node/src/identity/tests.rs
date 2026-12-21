// SPDX-License-Identifier: AGPL-3.0-only
//! The state table of ADR 0031 section 5.3 rule 8 against a real data
//! directory, and the holder of the libp2p key.

use std::fs;

use libp2p::PeerId;

use pigeon_crypto::node_keys::OperatorKey;
use pigeon_node_charter::NodeCharter;
use pigeon_platform::{
    clock::SystemClock,
    data_dir::{DataDirLock, prepare_locked, private_tempdir},
    key_files::{NodeInstanceName, NodeKeyFile},
    locked_memory::LockedBytes,
};
use pigeon_proto::identity_records::NetworkId;

use super::*;

fn operator_key(byte: u8) -> OperatorKey {
    let mut block = LockedBytes::<32>::zeroed();
    block.bytes_mut().fill(byte);
    OperatorKey::from_file_block(&NodeCharter::mint(), block).unwrap()
}

/// A data directory, its lock and the operator key of the tests.
struct Place {
    directory: tempfile::TempDir,
    lock: DataDirLock,
}

impl Place {
    fn new() -> Self {
        let directory = private_tempdir().unwrap();
        let (_, lock) = prepare_locked(&directory.path().join("data")).unwrap();
        Self { directory, lock }
    }

    fn data(&self) -> std::path::PathBuf {
        self.directory.path().join("data")
    }

    fn file(&self, file: &NodeKeyFile) -> std::path::PathBuf {
        self.data().join(file.file_name())
    }

    /// Opens the identity of `instance` under `key`.
    fn open(
        &mut self,
        key: &OperatorKey,
        instance: &NodeInstance,
    ) -> Result<NodeKeypair, IdentityError> {
        let directory = self.data();
        open_identity(
            &mut KeyFiles {
                charter: &NodeCharter::mint(),
                operator_key: key,
                lock: &mut self.lock,
                directory: &directory,
                clock: &SystemClock,
            },
            instance,
        )
        .map(|opened| opened.keypair)
    }

    /// Opens the node secret of `instance` under `key` and makes nothing.
    fn open_secret_only(
        &mut self,
        key: &OperatorKey,
        instance: &NodeInstance,
    ) -> Result<NodeSecret, IdentityError> {
        let directory = self.data();
        open_existing_node_secret(
            &mut KeyFiles {
                charter: &NodeCharter::mint(),
                operator_key: key,
                lock: &mut self.lock,
                directory: &directory,
                clock: &SystemClock,
            },
            instance,
        )
    }
}

impl Place {
    /// Opens the identity key of `instance` under `key` and makes nothing.
    fn open_identity_only(
        &mut self,
        key: &OperatorKey,
        instance: &NodeInstance,
    ) -> Result<NodeKeypair, IdentityError> {
        let directory = self.data();
        open_existing_identity(
            &mut KeyFiles {
                charter: &NodeCharter::mint(),
                operator_key: key,
                lock: &mut self.lock,
                directory: &directory,
                clock: &SystemClock,
            },
            instance,
        )
    }
}

fn files(instance: &NodeInstance) -> (NodeKeyFile, NodeKeyFile) {
    let name = NodeInstanceName::new(&instance.locator()).unwrap();
    (
        NodeKeyFile::NodeSecret(name.clone()),
        NodeKeyFile::Identity(name),
    )
}

fn private_instance() -> NodeInstance {
    NodeInstance::Private(NetworkId::new(vec![7; 16]).unwrap())
}

#[test]
fn both_files_absent_makes_both_and_the_next_start_gives_the_same_peer_id() {
    for instance in [NodeInstance::Public, private_instance()] {
        let mut place = Place::new();
        let key = operator_key(1);
        let (secret_file, identity_file) = files(&instance);
        let first = place.open(&key, &instance).unwrap().peer_id();
        assert!(place.file(&secret_file).is_file());
        assert!(place.file(&identity_file).is_file());
        let sealed = fs::read(place.file(&identity_file)).unwrap();
        assert_eq!(place.open(&key, &instance).unwrap().peer_id(), first);
        assert_eq!(fs::read(place.file(&identity_file)).unwrap(), sealed);
    }
}

#[test]
fn the_public_bytes_are_the_key_of_the_peer_id() {
    let mut place = Place::new();
    let keypair = place.open(&operator_key(1), &NodeInstance::Public).unwrap();
    let public =
        libp2p::identity::ed25519::PublicKey::try_from_bytes(&keypair.public_bytes()).unwrap();
    assert_eq!(
        libp2p::PeerId::from_public_key(&public.into()),
        keypair.peer_id()
    );
}

#[test]
fn the_node_secret_alone_keeps_its_file_and_makes_a_new_identity() {
    let mut place = Place::new();
    let key = operator_key(1);
    let instance = NodeInstance::Public;
    let (secret_file, identity_file) = files(&instance);
    let first = place.open(&key, &instance).unwrap().peer_id();
    let secret = fs::read(place.file(&secret_file)).unwrap();
    fs::remove_file(place.file(&identity_file)).unwrap();
    let second = place.open(&key, &instance).unwrap().peer_id();
    assert_ne!(first, second);
    assert_eq!(fs::read(place.file(&secret_file)).unwrap(), secret);
}

#[test]
fn an_identity_without_a_node_secret_is_refused_and_nothing_is_made() {
    let mut place = Place::new();
    let key = operator_key(1);
    let instance = NodeInstance::Public;
    let (secret_file, _) = files(&instance);
    place.open(&key, &instance).unwrap();
    fs::remove_file(place.file(&secret_file)).unwrap();
    let refused = place.open(&key, &instance);
    assert!(matches!(
        refused,
        Err(IdentityError::NodeSecretMissing { .. })
    ));
    assert!(!place.file(&secret_file).exists());
}

#[test]
fn another_operator_key_does_not_open_the_files_and_makes_nothing() {
    let mut place = Place::new();
    let instance = NodeInstance::Public;
    let (secret_file, identity_file) = files(&instance);
    place.open(&operator_key(1), &instance).unwrap();
    let before = [&secret_file, &identity_file].map(|file| fs::read(place.file(file)).unwrap());
    let refused = place.open(&operator_key(2), &instance);
    match refused {
        Err(IdentityError::Open { path, source }) => {
            assert_eq!(path, place.file(&secret_file));
            assert_eq!(source, NodeKeyFileError::TagMismatch);
        }
        other => panic!("{:?}", other.map(|_| "opened")),
    }
    let after = [&secret_file, &identity_file].map(|file| fs::read(place.file(file)).unwrap());
    assert_eq!(before, after);
}

#[test]
fn a_node_secret_that_does_not_open_makes_no_identity() {
    let mut place = Place::new();
    let key = operator_key(1);
    let instance = NodeInstance::Public;
    let (secret_file, identity_file) = files(&instance);
    place.open(&key, &instance).unwrap();
    fs::remove_file(place.file(&identity_file)).unwrap();
    let mut bytes = fs::read(place.file(&secret_file)).unwrap();
    bytes[10] ^= 1;
    fs::write(place.file(&secret_file), bytes).unwrap();
    assert!(matches!(
        place.open(&key, &instance),
        Err(IdentityError::Open { .. })
    ));
    assert!(!place.file(&identity_file).exists());
}

#[test]
fn a_file_of_another_instance_in_the_slot_is_refused_by_its_header() {
    let mut place = Place::new();
    let key = operator_key(1);
    let (public_secret, _) = files(&NodeInstance::Public);
    let (private_secret, _) = files(&private_instance());
    place.open(&key, &NodeInstance::Public).unwrap();
    fs::copy(place.file(&public_secret), place.file(&private_secret)).unwrap();
    let refused = place.open(&key, &private_instance());
    assert!(matches!(
        refused,
        Err(IdentityError::Open {
            source: NodeKeyFileError::NetworkMismatch,
            ..
        })
    ));
}

#[test]
fn a_refusal_names_the_file_and_no_key_byte() {
    let mut place = Place::new();
    let instance = NodeInstance::Public;
    let (secret_file, _) = files(&instance);
    place.open(&operator_key(1), &instance).unwrap();
    let error = place.open(&operator_key(2), &instance).err().unwrap();
    let text = pigeon_platform::error_chain::chain_text(&error);
    assert!(text.contains(&secret_file.file_name()), "{text}");
    assert!(!text.contains("0101"), "{text}");
}

#[test]
fn the_holder_signs_with_the_key_its_peer_id_names() {
    let mut place = Place::new();
    let holder = place.open(&operator_key(1), &NodeInstance::Public).unwrap();
    let signature = holder.sign(b"message").unwrap();
    assert!(holder.public().verify(b"message", &signature));
    assert!(!holder.public().verify(b"another", &signature));
    assert_eq!(PeerId::from(holder.public()), holder.peer_id());
    assert_eq!(PeerId::from(holder.for_swarm().public()), holder.peer_id());
}

/// The node secret that the opened identity returns is the node secret of its
/// file: the node hedge key of the secret that a later command opens is the
/// one of the start (the nonces of the two hedge with the same key, so a
/// command and a start of one data directory share one secret).
#[test]
fn the_start_and_a_later_command_open_the_same_node_secret() {
    use pigeon_crypto::canary_bytes::node_secret;
    let mut place = Place::new();
    let key = operator_key(1);
    let instance = NodeInstance::Public;
    let directory = place.data();
    let started = open_identity(
        &mut KeyFiles {
            charter: &NodeCharter::mint(),
            operator_key: &key,
            lock: &mut place.lock,
            directory: &directory,
            clock: &SystemClock,
        },
        &instance,
    )
    .unwrap();
    let later = place.open_secret_only(&key, &instance).unwrap();
    assert_eq!(*node_secret(&started.node_secret), *node_secret(&later));
}

#[test]
fn a_command_opens_the_node_secret_of_a_started_instance_for_both_kinds_of_instance() {
    for instance in [NodeInstance::Public, private_instance()] {
        let mut place = Place::new();
        let key = operator_key(1);
        place.open(&key, &instance).unwrap();
        assert!(place.open_secret_only(&key, &instance).is_ok());
    }
}

#[test]
fn a_command_refuses_a_data_dir_with_no_node_secret_and_makes_no_file() {
    let mut place = Place::new();
    let key = operator_key(1);
    let before = fs::read_dir(place.data()).unwrap().count();
    let outcome = place.open_secret_only(&key, &NodeInstance::Public);
    assert!(
        matches!(outcome, Err(IdentityError::NoNodeSecret { .. })),
        "{:?}",
        outcome.err()
    );
    assert_eq!(fs::read_dir(place.data()).unwrap().count(), before);
    let (secret_file, identity_file) = files(&NodeInstance::Public);
    assert!(!place.file(&secret_file).exists());
    assert!(!place.file(&identity_file).exists());
}

/// A node secret of another network does not stand in for this one: the slot
/// of the file names its network, so the opener refuses it.
#[test]
fn a_command_does_not_take_the_node_secret_of_another_instance() {
    let mut place = Place::new();
    let key = operator_key(1);
    place.open(&key, &NodeInstance::Public).unwrap();
    let outcome = place.open_secret_only(&key, &private_instance());
    assert!(
        matches!(outcome, Err(IdentityError::NoNodeSecret { .. })),
        "{:?}",
        outcome.err()
    );
}

#[test]
fn a_command_with_another_operator_key_is_refused_with_the_open_error() {
    let mut place = Place::new();
    let instance = NodeInstance::Public;
    place.open(&operator_key(1), &instance).unwrap();
    let outcome = place.open_secret_only(&operator_key(2), &instance);
    assert!(
        matches!(
            outcome,
            Err(IdentityError::Open {
                source: NodeKeyFileError::TagMismatch,
                ..
            })
        ),
        "{:?}",
        outcome.err()
    );
}

#[test]
fn a_command_opens_the_identity_a_start_made_and_gets_the_same_peer_id() {
    let mut place = Place::new();
    let key = operator_key(1);
    let made = place.open(&key, &NodeInstance::Public).unwrap();
    let before = fs::read_dir(place.data()).unwrap().count();

    let opened = place
        .open_identity_only(&key, &NodeInstance::Public)
        .unwrap();

    assert_eq!(opened.peer_id(), made.peer_id());
    assert_eq!(fs::read_dir(place.data()).unwrap().count(), before);
}

#[test]
fn a_command_refuses_a_data_dir_with_no_identity_and_makes_no_file() {
    let mut place = Place::new();
    let before = fs::read_dir(place.data()).unwrap().count();
    let outcome = place.open_identity_only(&operator_key(1), &NodeInstance::Public);
    assert!(
        matches!(outcome, Err(IdentityError::NoIdentity { .. })),
        "{:?}",
        outcome.err()
    );
    assert_eq!(fs::read_dir(place.data()).unwrap().count(), before);
}

#[test]
fn a_command_does_not_take_the_identity_of_another_instance() {
    let mut place = Place::new();
    let key = operator_key(1);
    place.open(&key, &NodeInstance::Public).unwrap();
    let outcome = place.open_identity_only(&key, &private_instance());
    assert!(
        matches!(outcome, Err(IdentityError::NoIdentity { .. })),
        "{:?}",
        outcome.err()
    );
}

#[test]
fn a_command_with_another_operator_key_cannot_open_the_identity() {
    let mut place = Place::new();
    place.open(&operator_key(1), &NodeInstance::Public).unwrap();
    let outcome = place.open_identity_only(&operator_key(2), &NodeInstance::Public);
    assert!(
        matches!(
            outcome,
            Err(IdentityError::Open {
                source: NodeKeyFileError::TagMismatch,
                ..
            })
        ),
        "{:?}",
        outcome.err()
    );
}
mod seal;
