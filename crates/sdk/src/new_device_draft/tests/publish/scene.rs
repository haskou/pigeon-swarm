// SPDX-License-Identifier: AGPL-3.0-only
//! The people of the tail tests: the account of the seed with its existing
//! device 1, the new device 2 with a real profile, the lists that list or
//! revoke it, and a contact that writes to it.

use crate::test_support::seed::device_id as id;
use std::sync::Arc;

use pigeon_core::{
    account::Account,
    outbound::{OutboundConversation, SendingDevice},
    payload::{OutgoingPayload, SizeClass},
    registration::network_ids,
};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DeviceAuthKey, DeviceAuthPublicKey},
    device_bundle::VerifiedDeviceBundle,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    registration_id::RegistrationId,
    seed::Seed,
};
use pigeon_platform::clock::SystemClock;
use pigeon_proto::directory::RecordKind;

use super::node::Node;
use crate::{
    directory::DirectoryClient,
    new_device_draft::publish::{KeyFacts, PublishKeysError, PublishedKeys, publish_through},
    profile::Profile,
};

/// The seed of the account the tests link.
pub(in crate::new_device_draft::tests) const SEED_TEXT: &[u8; 64] =
    pigeon_crypto::mothers::provisioning_a();
const PASSWORD: &[u8] = b"a password for the tail tests";
/// The device id the new device takes.
const NEW_DEVICE: u8 = 2;
/// The address the tests connect to the node of the scene at.
pub(super) const NODE_ADDRESS: &str = "the node of the tail";

pub(super) struct Scene {
    _directory: tempfile::TempDir,
    pub(super) node: Node,
    pub(super) profile: Profile,
    seed: Seed,
    existing_account: Account,
    existing_key: DeviceAuthKey,
    doc: VerifiedIdentityDoc,
    doc_bytes: Vec<u8>,
    account_id: AccountId,
    new_key: DeviceAuthPublicKey,
    /// The key the facts name as the device key of the linking.
    facts_key: DeviceAuthPublicKey,
    /// The device id the facts name for the linked device.
    facts_device_id: DeviceId,
    listed_version: u64,
}

impl Scene {
    /// A node that serves the `IdentityDoc` and the list at `version` that
    /// lists the new device, which the linking saw listed at that version.
    pub(super) async fn listed(version: u64) -> Self {
        Self::listed_at(version, version).await
    }

    /// As [`Scene::listed`], with the node serving `served` and the linking
    /// having seen the device listed at `seen`.
    pub(super) async fn listed_at(served: u64, seen: u64) -> Self {
        let mut scene = Self::unlisted().await;
        scene.listed_version = seen;
        scene.profile.plant_listing_seen_at_activation(seen);
        scene.serve(scene.list(served, false)).await;
        scene.node.clear();
        scene
    }

    /// A node that serves the `IdentityDoc` and no `DeviceList`.
    pub(super) async fn unlisted() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let seed = crate::test_support::seed::from_provisioning(SEED_TEXT).unwrap();
        let profile = {
            Profile::create_with_seed_as_device(
                &directory.path().join("profile.db"),
                PASSWORD,
                &seed,
                id(NEW_DEVICE),
                &crate::profile::environment::ProfileEnvironment::for_open(),
            )
            .unwrap()
        };
        let new_key = profile.signer().public_key().unwrap();
        let existing_account =
            Account::from_seed_bytes(SEED_TEXT, RegistrationId::generate()).unwrap();
        let existing_key = DeviceAuthKey::generate_for_tests().unwrap();
        let records = crate::test_support::signing::first_records(
            &existing_account,
            &existing_key,
            network_ids(&[b"public".to_vec()]).unwrap(),
            &SystemClock,
        )
        .unwrap();
        let account_id = existing_account.account_id().unwrap();
        let doc =
            VerifiedIdentityDoc::verify(&records.identity_doc, &account_id, None, None).unwrap();
        let scene = Self {
            _directory: directory,
            node: Node::new(b"the node of the tail"),
            profile,
            seed,
            existing_account,
            existing_key,
            doc,
            doc_bytes: records.identity_doc,
            account_id,
            new_key,
            facts_key: new_key,
            facts_device_id: id(NEW_DEVICE),
            listed_version: 2,
        };
        scene
            .serve_record(RecordKind::IdentityDoc, scene.doc_bytes.clone())
            .await;
        scene.node.clear();
        scene
    }

    async fn serve_record(&self, kind: RecordKind, bytes: Vec<u8>) {
        DirectoryClient::new(self.node.clone())
            .publish_record_proto(kind, bytes, crate::port::SendPermit::for_test())
            .await
            .unwrap();
    }

    /// The node serves `bytes` as the `DeviceList`.
    pub(super) async fn serve(&self, bytes: Vec<u8>) {
        self.serve_record(RecordKind::DeviceList, bytes).await;
    }

    fn sign(account: &Account, version: u64, devices: &DeviceSet) -> Vec<u8> {
        crate::test_support::signing::device_list(
            &RecordSigner::new(
                &account.identity().unwrap(),
                &account.identity_pq().unwrap(),
            )
            .unwrap(),
            version,
            devices,
        )
        .unwrap()
    }

    /// The list at `version` with device 1 and the new device, which is
    /// revoked when `new_device_revoked`.
    pub(super) fn list(&self, version: u64, new_device_revoked: bool) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        devices
            .add(id(1), self.existing_key.public_key().unwrap())
            .unwrap();
        devices.add(id(NEW_DEVICE), self.new_key).unwrap();
        if new_device_revoked {
            devices.revoke(&self.new_key).unwrap();
        }
        Self::sign(&self.existing_account, version, &devices)
    }

    /// The list at `version` that gives the new device's id to another key.
    pub(super) fn list_with_other_key_at_our_id(&self, version: u64) -> Vec<u8> {
        let mut devices = DeviceSet::new();
        devices
            .add(id(1), self.existing_key.public_key().unwrap())
            .unwrap();
        let other = pigeon_crypto::mothers::device_auth_public_key();
        devices.add(id(NEW_DEVICE), other).unwrap();
        Self::sign(&self.existing_account, version, &devices)
    }

    /// A list at `version` signed by the keys of another account.
    pub(super) fn list_of_another_account(&self, version: u64) -> Vec<u8> {
        let other = Account::from_seed_bytes(
            &pigeon_crypto::mothers::provisioning_b()[..],
            RegistrationId::generate(),
        )
        .unwrap();
        let mut devices = DeviceSet::new();
        devices.add(id(1), self.new_key).unwrap();
        Self::sign(&other, version, &devices)
    }

    /// The facts of a linking that listed the new device.
    pub(super) fn facts(&self) -> KeyFacts<'_> {
        KeyFacts {
            seed: &self.seed,
            account_id: &self.account_id,
            keys: self.doc.keys(),
            device_id: self.facts_device_id,
            device_key: self.facts_key,
            listed_version: self.listed_version,
        }
    }

    /// The seed of the account the scene links.
    pub(super) const fn seed(&self) -> &Seed {
        &self.seed
    }

    /// The facts name a key that is not the profile's.
    pub(super) fn facts_name_another_key(&mut self) {
        self.facts_key = pigeon_crypto::mothers::device_auth_public_key();
    }

    /// The facts name a device id that is not the profile's, with the
    /// profile's own key.
    pub(super) fn facts_name_another_device_id(&mut self) {
        self.facts_device_id = id(NEW_DEVICE + 1);
    }

    /// The tail over this scene's node.
    pub(super) async fn publish(
        &self,
        one_time_prekeys: usize,
    ) -> Result<PublishedKeys, PublishKeysError> {
        self.publish_to(&self.node, NODE_ADDRESS, one_time_prekeys)
            .await
    }

    /// The tail over `node`, reached at `node_address`.
    pub(super) async fn publish_to(
        &self,
        node: &Node,
        node_address: &str,
        one_time_prekeys: usize,
    ) -> Result<PublishedKeys, PublishKeysError> {
        publish_through(
            &mut DirectoryClient::new(node.clone()),
            node_address,
            &self.facts(),
            &self.profile,
            one_time_prekeys,
            &SystemClock,
        )
        .await
    }

    /// As [`Scene::publish_to`], on `clock` (the first refusal at another node
    /// and its 24 hours are on the clock of the call).
    pub(super) async fn publish_to_at(
        &self,
        node: &Node,
        node_address: &str,
        one_time_prekeys: usize,
        clock: &dyn pigeon_platform::clock::Clock,
    ) -> Result<PublishedKeys, PublishKeysError> {
        publish_through(
            &mut DirectoryClient::new(node.clone()),
            node_address,
            &self.facts(),
            &self.profile,
            one_time_prekeys,
            clock,
        )
        .await
    }

    /// A second node that serves the list at `version` that lists the new
    /// device, and has seen no other request.
    pub(super) async fn other_node_listing(&self, version: u64) -> Node {
        let other = Node::new(b"another node");
        DirectoryClient::new(other.clone())
            .publish_record_proto(
                RecordKind::DeviceList,
                self.list(version, false),
                crate::port::SendPermit::for_test(),
            )
            .await
            .unwrap();
        other.clear();
        other
    }

    /// The account of the seed as the new device.
    pub(super) fn new_device_account(&self) -> Account {
        Account::for_device(
            crate::test_support::seed::from_provisioning(SEED_TEXT).unwrap(),
            id(NEW_DEVICE),
            self.profile.signer().registration_id(),
        )
    }

    /// The new device as a contact sees it in the list at `version`.
    fn remote(&self, version: u64) -> pigeon_crypto::identity_records::device_list::RemoteDevice {
        VerifiedDeviceList::verify(&self.list(version, false), self.doc.keys(), None)
            .unwrap()
            .active_device(id(NEW_DEVICE))
            .unwrap()
    }
}

/// A connector that opens the one in-memory node.
pub(super) struct Connector(pub(super) Node);

impl crate::port::DirectoryConnector for Connector {
    type Node = Node;

    fn connect_directory(
        &self,
        _entry: crate::port::NetworkEntry<'_>,
        _address: &str,
    ) -> impl std::future::Future<Output = Result<Node, crate::error::TransportError>> + Send {
        std::future::ready(Ok(self.0.clone()))
    }
}

/// A contact: another account, one device, with records of its own.
pub(super) struct Contact {
    pub(super) account: Account,
    key: DeviceAuthKey,
    doc_bytes: Vec<u8>,
    list_bytes: Vec<u8>,
    own_list: VerifiedDeviceList,
}

impl Contact {
    /// The node serves this contact's `IdentityDoc`.
    pub(super) async fn publish_identity_doc_to(&self, node: &Node) {
        DirectoryClient::new(node.clone())
            .publish_record_proto(
                RecordKind::IdentityDoc,
                self.doc_bytes.clone(),
                crate::port::SendPermit::for_test(),
            )
            .await
            .unwrap();
    }
}

pub(super) fn contact() -> Contact {
    let account = Account::from_seed_bytes(
        pigeon_crypto::mothers::provisioning_c(),
        RegistrationId::generate(),
    )
    .unwrap();
    let key = DeviceAuthKey::generate_for_tests().unwrap();
    let records = crate::test_support::signing::first_records(
        &account,
        &key,
        network_ids(&[b"public".to_vec()]).unwrap(),
        &SystemClock,
    )
    .unwrap();
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let own_list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    Contact {
        account,
        key,
        doc_bytes: records.identity_doc,
        list_bytes: records.device_list,
        own_list,
    }
}

/// A first message from a contact to the new device, made from the bundle and
/// the one-time prekey the node hands out for it, as a contact does.
pub(super) async fn sealed_for(scene: &Scene, text: &[u8]) -> Vec<u8> {
    let contact = contact();
    let fetched = DirectoryClient::new(scene.node.clone())
        .fetch_bundle(*scene.account_id.as_bytes(), NEW_DEVICE)
        .await
        .unwrap();
    let remote = scene.remote(scene.listed_version);
    let bundle = VerifiedDeviceBundle::verify(&fetched.bundle, scene.doc.keys(), &remote).unwrap();
    let mut conversation = OutboundConversation::start_to_device(
        &contact.account,
        &remote,
        &bundle,
        fetched.one_time_prekey.as_ref(),
        Arc::new(SystemClock),
    )
    .unwrap();
    let sending = SendingDevice::new(
        &contact.key,
        &contact.own_list,
        &contact.doc_bytes,
        &contact.list_bytes,
    )
    .unwrap();
    conversation
        .seal_from_device(
            &OutgoingPayload::text(
                text,
                &pigeon_core::outbox::MessageId::from_bytes([0x4D; 16]),
                crate::test_network::SENT_MS,
            ),
            SizeClass::MailboxPut,
            &sending,
        )
        .unwrap()
}
