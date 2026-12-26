// SPDX-License-Identifier: AGPL-3.0-only
//! The network of the profile tests: the mesh of the other messenger tests, plus a directory node
//! that keeps the `Profile` records it is asked for and publishes. Only the transport is a double;
//! the accounts, the records and the signatures that pass through it are the real ones.
//!
//! A node answers a publish as the test scripts it ([`ProfileNet::answer_publishes`]) and serves a
//! profile at an address only when the test says so ([`ProfileNet::serve`]); every publish and
//! every fetch is logged with its address. Requests of any other kind go to the mesh.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    sync::{Arc, Mutex, MutexGuard},
};

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    dual_signature::dual_sign,
    identity_records::{
        AccountKeys, RecordSigner, device_list::DeviceSet, profile::ProfileContent,
    },
    registration_id::RegistrationId,
};
use pigeon_proto::{
    directory::{DirectoryRequest, DirectoryResponse, ErrorCode, RecordKind},
    identity_records::{
        Extension, IdentityRecordFields, Profile, RecordExtras, RecordSignature, Signed,
    },
};

use crate::{
    contact_card::ContactCard,
    error::TransportError,
    identifiers::NetworkId,
    port::{DirectoryConnector, DirectoryNode, NetworkEntry, NodeConnector, ViaClient},
    profile::own_observation::tests::device,
    test_support::mesh::{Mesh, MeshDirectory, MeshOutbound, MeshOwn},
};

/// What a node answers to one publish of a `Profile`.
#[derive(Clone, Copy)]
pub(crate) enum Reply {
    /// The node stores the record and says it holds this version.
    Stored(u64),
    /// The node holds this version or a higher one and refuses (`STALE`).
    Stale(u64),
    /// The node does not know the account (`UNKNOWN_ACCOUNT`).
    UnknownAccount,
    /// The node does not answer.
    Silence,
}

#[derive(Default)]
struct NodeState {
    served: HashMap<(String, [u8; 32]), Vec<u8>>,
    answers: VecDeque<Reply>,
    publishes: Vec<(String, Vec<u8>)>,
    fetches: Vec<(String, [u8; 32])>,
}

/// The mesh and the profile directory behind it.
#[derive(Clone, Default)]
pub(crate) struct ProfileNet {
    pub(crate) mesh: Mesh,
    node: Arc<Mutex<NodeState>>,
}

impl ProfileNet {
    fn node(&self) -> MutexGuard<'_, NodeState> {
        self.node.lock().expect("the profile node lock")
    }

    /// The node at `address` serves `bytes` as the `Profile` of `account`.
    pub(crate) fn serve(&self, address: &str, account: [u8; 32], bytes: Vec<u8>) {
        self.node()
            .served
            .insert((address.to_owned(), account), bytes);
    }

    /// The next publishes are answered with `answers`, in order; a publish after them is refused
    /// as `INVALID`.
    pub(crate) fn answer_publishes(&self, answers: impl IntoIterator<Item = Reply>) {
        self.node().answers.extend(answers);
    }

    /// Every `Profile` a node was sent, in order.
    pub(crate) fn published(&self) -> Vec<Vec<u8>> {
        self.node()
            .publishes
            .iter()
            .map(|(_, record)| record.clone())
            .collect()
    }

    /// How many `Profile` fetches reached a node.
    pub(crate) fn profile_fetches(&self) -> usize {
        self.node().fetches.len()
    }

    /// The addresses of the `Profile` fetches, in order.
    pub(crate) fn profile_fetch_addresses(&self) -> Vec<String> {
        self.node()
            .fetches
            .iter()
            .map(|(address, _)| address.clone())
            .collect()
    }
}

/// A directory connection to the mesh that also keeps `Profile` records.
pub(crate) struct ProfileDirectory {
    inner: MeshDirectory,
    net: ProfileNet,
    address: String,
}

impl DirectoryNode for ProfileDirectory {
    fn node_peer_id(&self) -> Vec<u8> {
        self.inner.node_peer_id()
    }

    async fn request(
        &mut self,
        request: DirectoryRequest,
        via: &ViaClient,
    ) -> Result<DirectoryResponse, TransportError> {
        match request {
            DirectoryRequest::PublishRecord {
                kind: RecordKind::Profile,
                record,
            } => {
                let mut node = self.net.node();
                node.publishes.push((self.address.clone(), record));
                match node.answers.pop_front() {
                    Some(Reply::Stored(version)) => {
                        Ok(DirectoryResponse::PublishRecord { version })
                    }
                    Some(Reply::Stale(current)) => Ok(DirectoryResponse::stale(current)),
                    Some(Reply::UnknownAccount) => {
                        Ok(DirectoryResponse::error(ErrorCode::UnknownAccount))
                    }
                    Some(Reply::Silence) => Err(TransportError::TimedOut),
                    None => Ok(DirectoryResponse::error(ErrorCode::Invalid)),
                }
            }
            DirectoryRequest::FetchRecord {
                kind: RecordKind::Profile,
                account_id,
            } => {
                let mut node = self.net.node();
                node.fetches.push((self.address.clone(), account_id));
                Ok(node
                    .served
                    .get(&(self.address.clone(), account_id))
                    .map_or_else(
                        || DirectoryResponse::error(ErrorCode::NotFound),
                        |record| DirectoryResponse::FetchRecord {
                            record: record.clone(),
                        },
                    ))
            }
            other => self.inner.request(other, via).await,
        }
    }
}

impl DirectoryConnector for ProfileNet {
    type Node = ProfileDirectory;

    fn connect_directory(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<ProfileDirectory, TransportError>> + Send {
        let dialled = self.mesh.connect_directory(entry, address);
        let address = address.to_owned();
        async move {
            let inner = dialled.await?;
            Ok(ProfileDirectory {
                inner,
                net: self.clone(),
                address,
            })
        }
    }
}

impl NodeConnector for ProfileNet {
    type Own = MeshOwn;
    type Outbound = MeshOutbound;

    fn connect_own(
        &self,
        network: &NetworkId,
        address: &str,
    ) -> impl Future<Output = Result<MeshOwn, TransportError>> + Send {
        self.mesh.connect_own(network, address)
    }

    fn connect_outbound(
        &self,
        entry: NetworkEntry<'_>,
        address: &str,
    ) -> impl Future<Output = Result<MeshOutbound, TransportError>> + Send {
        self.mesh.connect_outbound(entry, address)
    }
}

/// A node address no other test node has.
pub(crate) fn address(index: u8) -> String {
    format!(
        "/ip4/10.0.0.{index}/tcp/4001/p2p/{}",
        crate::test_network::fixed_peer_id(index)
    )
}

/// The text of `address(1)` and of `address(2)`, for the places that need a constant.
pub(crate) const ADDRESS_ONE: &str =
    "/ip4/10.0.0.1/tcp/4001/p2p/1AWR4A2YXCzotpPjJshv1QUwSTExoYWiwr33C4briAGpCY";
pub(crate) const ADDRESS_TWO: &str =
    "/ip4/10.0.0.2/tcp/4001/p2p/1AWUyTAqzDb7C3XpZP9DLKmpDDV81kBndfbSrifEkm29XF";

#[test]
fn the_constant_addresses_are_the_ones_the_function_makes() {
    assert_eq!(ADDRESS_ONE, address(1));
    assert_eq!(ADDRESS_TWO, address(2));
}

/// The two records a card node serves.
#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) identity_doc: Vec<u8>,
    pub(crate) device_list: Vec<u8>,
}

/// An account of the tests, with its first device.
pub(crate) struct Peer {
    pub(crate) account: Account,
    device_key: DeviceAuthKey,
}

impl Peer {
    pub(crate) fn new(seed: &[u8; 64]) -> Self {
        Self {
            account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
            device_key: DeviceAuthKey::generate_for_tests().unwrap(),
        }
    }

    pub(crate) fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The account's keys from its seed pair, as a safety number takes them.
    pub(crate) fn keys(&self) -> AccountKeys {
        self.account.keys().unwrap().clone()
    }

    pub(crate) fn signed<T>(&self, sign: impl FnOnce(&RecordSigner<'_>) -> T) -> T {
        let identity = self.account.identity().unwrap();
        let identity_pq = self.account.identity_pq().unwrap();
        sign(&RecordSigner::new(&identity, &identity_pq).unwrap())
    }

    pub(crate) fn identity_doc(&self) -> Vec<u8> {
        self.signed(|signer| {
            signer
                .identity_doc(1, network_ids(&[b"public".to_vec()]).unwrap(), None)
                .unwrap()
        })
    }

    pub(crate) fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signed(|signer| {
            crate::test_support::signing::device_list(signer, version, devices).unwrap()
        })
    }

    /// The first device alone.
    pub(crate) fn first_devices(&self) -> DeviceSet {
        crate::test_support::seed::first_devices(
            self.account.device_id(),
            self.device_key.public_key().unwrap(),
        )
    }

    /// The first device and a second one with `second` as its key, revoked when
    /// `revoked`.
    pub(crate) fn with_second_device(
        &self,
        second: &DeviceAuthPublicKey,
        revoked: bool,
    ) -> DeviceSet {
        let mut devices = self.first_devices();
        devices.add(device(2), *second).unwrap();
        if revoked {
            devices.revoke(second).unwrap();
        }
        devices
    }

    /// The conflict records (mode (a), the test-only signer) of this account:
    /// its identity key with the ML-DSA-87 key of `other`, under this account,
    /// signed by both. Their keys name a third account (spec section 3.13.7).
    pub(crate) fn served_with_pq_key_of(&self, other: &Self) -> Served {
        let identity = self.account.identity().unwrap();
        let foreign_pq = other.account.identity_pq().unwrap();
        let victim = self.account.keys().unwrap();
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        Served {
            identity_doc: RecordSigner::conflicting_identity_doc_for_tests(
                &identity,
                victim,
                &foreign_pq,
                1,
                networks,
            )
            .unwrap(),
            device_list: RecordSigner::conflicting_device_list_for_tests(
                &identity,
                victim,
                &foreign_pq,
                1,
                &self.first_devices(),
            )
            .unwrap(),
        }
    }

    /// What a node serves for this account at `list_version`.
    pub(crate) fn served(&self, list_version: u64) -> Served {
        Served {
            identity_doc: self.identity_doc(),
            device_list: self.device_list(list_version, &self.first_devices()),
        }
    }

    pub(crate) fn card(&self, addresses: &[&str]) -> ContactCard {
        let addresses: Vec<String> = addresses
            .iter()
            .map(|address| (*address).to_owned())
            .collect();
        ContactCard::new_crypto(&self.account_id(), &addresses).unwrap()
    }

    /// A profile of this account at `version` with `name` and `bio`.
    pub(crate) fn profile(&self, version: u64, name: &str, bio: &str) -> Vec<u8> {
        self.profile_of(version, content(name, bio))
    }

    /// A profile of this account at `version` with `content`.
    pub(crate) fn profile_of(&self, version: u64, content: ProfileContent) -> Vec<u8> {
        self.signed(|signer| signer.profile(version, content, None).unwrap())
    }

    /// A profile of this account at `version` with an unknown capability and an unknown
    /// non-critical extension, as a device of a newer build would publish it.
    pub(crate) fn profile_with_extras(&self, version: u64) -> Vec<u8> {
        let extras = RecordExtras::new(
            vec![41],
            vec![Extension::new(9, false, b"unknown".to_vec()).unwrap()],
        )
        .unwrap();
        sign_profile(
            &self.account,
            Profile {
                display_name: "Extra".to_owned(),
                extras,
                ..forged_fields(&self.account_id(), version)
            },
        )
    }

    /// A profile whose fields name `named` and which this account signs with both keys, whatever
    /// the fields name: the shape of a record forged for another account.
    pub(crate) fn profile_signed_for(&self, named: &AccountId, version: u64) -> Vec<u8> {
        sign_profile(&self.account, forged_fields(named, version))
    }
}

/// A profile content of `name` and `bio` and nothing else.
pub(crate) fn content(name: &str, bio: &str) -> ProfileContent {
    ProfileContent {
        display_name: name.to_owned(),
        bio: bio.to_owned(),
        ..ProfileContent::default()
    }
}

/// Fields that name `named` at `version`, with a name and nothing else.
fn forged_fields(named: &AccountId, version: u64) -> Profile {
    Profile {
        account_id: *named.as_bytes(),
        version,
        display_name: "Forged".to_owned(),
        bio: String::new(),
        avatar_thumbnail: None,
        banner_thumbnail: None,
        avatar_original: None,
        banner_original: None,
        extras: RecordExtras::default(),
    }
}

/// `fields` signed with both keys of `signer`, whatever account the fields name.
fn sign_profile(signer: &Account, fields: Profile) -> Vec<u8> {
    let message = fields.signed_message().unwrap();
    let signature = dual_sign(
        &signer.identity().unwrap(),
        &signer.identity_pq().unwrap(),
        Profile::DOMAIN,
        &message[Profile::DOMAIN.as_bytes().len()..],
    )
    .unwrap();
    Signed {
        fields,
        signature: RecordSignature::new(
            *signature.classical(),
            Box::new(*signature.post_quantum()),
        ),
    }
    .encode()
    .unwrap()
}

/// A simple lossy `WebP` whose key frame header claims `width` x `height`: the smallest file the
/// picture check accepts.
pub(crate) fn webp(width: u16, height: u16) -> Vec<u8> {
    let mut payload = vec![0x10, 0, 0, 0x9d, 0x01, 0x2a];
    payload.extend_from_slice(&width.to_le_bytes());
    payload.extend_from_slice(&height.to_le_bytes());
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&u32::try_from(4 + 8 + payload.len()).unwrap().to_le_bytes());
    file.extend_from_slice(b"WEBPVP8 ");
    file.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    file.extend_from_slice(&payload);
    file
}

/// An extended `WebP` that carries an `EXIF` chunk: camera metadata nothing may sign or show.
pub(crate) fn webp_with_exif() -> Vec<u8> {
    let mut body = b"WEBP".to_vec();
    body.extend_from_slice(b"VP8X");
    body.extend_from_slice(&10_u32.to_le_bytes());
    body.extend_from_slice(&[0x08, 0, 0, 0, 191, 0, 0, 191, 0, 0]);
    body.extend_from_slice(b"EXIF");
    body.extend_from_slice(&2_u32.to_le_bytes());
    body.extend_from_slice(&[0, 0]);
    let mut file = b"RIFF".to_vec();
    file.extend_from_slice(&u32::try_from(body.len()).unwrap().to_le_bytes());
    file.extend_from_slice(&body);
    file
}
