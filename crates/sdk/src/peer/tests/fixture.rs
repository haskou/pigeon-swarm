// SPDX-License-Identifier: AGPL-3.0-only
//! Real accounts, device keys and signed records for the tests of `peer`, and
//! the helpers that break one part of them. Only the transport is a double.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_core::{
    account::Account,
    registration::{FirstRecords, network_ids},
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::sign_device_bundle,
    identity_pq::IdentityPqPublicKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    prekey_batch::generate_one_time_prekeys,
    prekeys::generate_static_prekeys_with_registration_id,
    registration_id::RegistrationId,
};
use pigeon_proto::directory::{DirectoryRequest, DirectoryResponse};
use pigeon_proto::{
    directory::{DeviceBundle, OneTimePrekey},
    identity_records::{DeviceList, IdentityDoc, RecordSignature, Signed},
};

use crate::{
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    peer::{PeerPins, ResolvedPeer, resolve_peer},
    scripted::ScriptedNode,
};

pub(super) const ALICE_SEED: &[u8; 64] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
pub(super) const BOB_SEED: &[u8; 64] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
pub(super) const MALLORY_SEED: &[u8; 64] =
    b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";
/// The seed of the account that resolves the peers of these tests. Its own
/// list is never read as a contact's, so it is none of the accounts asked.
const READER_SEED: &[u8; 64] = b"readerreaderreaderreaderreaderreaderreaderreaderreaderreader0123";

/// The account of the device that resolves the peers of these tests.
pub(super) fn reader() -> OwnAccount {
    OwnAccount::of_account(&Person::new(READER_SEED).account).unwrap()
}

pub(super) struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

/// An account with its first device (id 1) and that device's key.
pub(super) struct Person {
    pub(super) account: Account,
    pub(super) device_key: DeviceAuthKey,
}

/// What a node serves for one device, in the order `resolve_peer` asks.
#[derive(Clone)]
pub(super) struct Served {
    pub(super) identity_doc: Vec<u8>,
    pub(super) device_list: Vec<u8>,
    pub(super) bundle: DeviceBundle,
    pub(super) one_time_prekey: Option<OneTimePrekey>,
}

impl Person {
    pub(super) fn new(seed: &[u8; 64]) -> Self {
        Self {
            account: Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap(),
            device_key: DeviceAuthKey::generate_for_tests().unwrap(),
        }
    }

    pub(super) fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    /// The first records of the account, signed, and one real one-time prekey.
    pub(super) fn first_records(&self) -> FirstRecords {
        let networks = network_ids(&[b"public".to_vec()]).unwrap();
        crate::test_signing::first_records(&self.account, &self.device_key, networks, &TestClock)
            .unwrap()
    }

    pub(super) fn served(&self) -> Served {
        let records = self.first_records();
        let (mut prekeys, _private) = generate_one_time_prekeys(1, &|_| false).unwrap();
        Served {
            identity_doc: records.identity_doc,
            device_list: records.device_list,
            bundle: records.device_bundle,
            one_time_prekey: prekeys.pop(),
        }
    }

    /// The ML-DSA-87 identity key of the account, as a contact pins it.
    pub(super) fn identity_pq(&self) -> IdentityPqPublicKey {
        let (identity, identity_pq) = self.private_keys();
        RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .keys()
            .identity_pq_public_key()
            .clone()
    }

    fn private_keys(
        &self,
    ) -> (
        pigeon_crypto::identity::IdentityPrivateKey,
        pigeon_crypto::identity_pq::IdentityPqKey,
    ) {
        (
            self.account.identity().unwrap(),
            self.account.identity_pq().unwrap(),
        )
    }

    /// A signed `DeviceList` of `version` over `devices`.
    pub(super) fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        let (identity, identity_pq) = self.private_keys();
        crate::test_signing::device_list(
            &RecordSigner::new(&identity, &identity_pq).unwrap(),
            version,
            devices,
        )
        .unwrap()
    }

    /// A signed `IdentityDoc` of `version` listing `networks`.
    pub(super) fn identity_doc(&self, version: u64, networks: &[&[u8]]) -> Vec<u8> {
        let raw: Vec<Vec<u8>> = networks.iter().map(|network| network.to_vec()).collect();
        let (identity, identity_pq) = self.private_keys();
        RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .identity_doc(version, network_ids(&raw).unwrap(), None)
            .unwrap()
    }

    /// The bundle of device `device_id` under `key`, signed by `key`.
    pub(super) fn bundle_of(&self, device_id: u8, key: &DeviceAuthKey) -> DeviceBundle {
        let (identity, _) = self.private_keys();
        let (public, _private) = generate_static_prekeys_with_registration_id(
            &identity,
            device(device_id),
            RegistrationId::generate(),
            &TestClock,
        )
        .unwrap();
        sign_device_bundle(key, self.account.keys().unwrap(), 1, &public).unwrap()
    }

    /// The set with the first device only.
    pub(super) fn first_devices(&self) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(
                self.account.device_id(),
                self.device_key.public_key().unwrap(),
            )
            .unwrap();
        devices
    }

    /// The set with the first device and, as device 2, `second`.
    pub(super) fn two_devices(&self, second: &DeviceAuthKey) -> DeviceSet {
        let mut devices = DeviceSet::new();
        devices
            .add(
                self.account.device_id(),
                self.device_key.public_key().unwrap(),
            )
            .unwrap();
        devices
            .add(device(2), second.public_key().unwrap())
            .unwrap();
        devices
    }
}

pub(super) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

/// What a resolution did on the wire, with its outcome.
pub(super) struct Outcome {
    pub(super) result: Result<ResolvedPeer, SdkError>,
    pub(super) requests: Vec<DirectoryRequest>,
}

impl Outcome {
    pub(super) fn error(&self) -> Option<&SdkError> {
        self.result.as_ref().err()
    }

    /// A one-time prekey is consumed by the bundle request only.
    pub(super) fn asked_for_the_bundle(&self) -> bool {
        self.requests
            .iter()
            .any(|request| matches!(request, DirectoryRequest::FetchBundle { .. }))
    }
}

impl Served {
    /// Resolves device `device_id` of `asked` against a node that serves
    /// exactly these three answers.
    pub(super) async fn resolve(&self, asked: &AccountId, device_id: u8) -> Outcome {
        self.resolve_with(asked, device_id, &PeerPins::default())
            .await
    }

    pub(super) async fn resolve_with(
        &self,
        asked: &AccountId,
        device_id: u8,
        pins: &PeerPins<'_>,
    ) -> Outcome {
        let mut directory = DirectoryClient::new(ScriptedNode::answering(vec![
            DirectoryResponse::FetchRecord {
                record: self.identity_doc.clone(),
            },
            DirectoryResponse::FetchRecord {
                record: self.device_list.clone(),
            },
            DirectoryResponse::FetchBundle {
                bundle: Box::new(self.bundle.clone()),
                one_time_prekey: self.one_time_prekey,
            },
        ]));
        let result = resolve_peer(&mut directory, asked, device(device_id), pins, &reader()).await;
        Outcome {
            result,
            requests: directory.into_node().requests,
        }
    }
}

/// Which of the two signatures of a record to break.
#[derive(Clone, Copy)]
pub(super) enum Part {
    Classical,
    PostQuantum,
}

fn broken(signature: &RecordSignature, part: Part) -> RecordSignature {
    let mut classical = *signature.classical();
    let mut post_quantum = Box::new(*signature.post_quantum());
    match part {
        Part::Classical => classical[0] ^= 1,
        Part::PostQuantum => post_quantum[0] ^= 1,
    }
    RecordSignature::new(classical, post_quantum)
}

/// `record` with one bit of one signature flipped.
pub(super) fn identity_doc_with_broken(record: &[u8], part: Part) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(record).unwrap();
    signed.signature = broken(&signed.signature, part);
    signed.encode().unwrap()
}

/// `record` with one bit of one signature flipped.
pub(super) fn device_list_with_broken(record: &[u8], part: Part) -> Vec<u8> {
    let mut signed = Signed::<DeviceList>::decode(record).unwrap();
    signed.signature = broken(&signed.signature, part);
    signed.encode().unwrap()
}

/// `bundle` signed again by `key` after a change, so only the change can fail.
pub(super) fn re_signed(mut bundle: DeviceBundle, key: &DeviceAuthKey) -> DeviceBundle {
    bundle.signature = *key.sign(&bundle.signed_message()).unwrap().as_bytes();
    bundle
}
