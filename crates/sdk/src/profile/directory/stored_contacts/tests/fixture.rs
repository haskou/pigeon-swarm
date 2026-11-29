// SPDX-License-Identifier: AGPL-3.0-only
//! Real accounts, device keys and signed records for the contact tests. Only
//! the transport of `resolve_peer` is a double.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_core::{account::Account, registration::network_ids};
use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    identity_records::{RecordSigner, device_list::DeviceSet},
    mothers,
    registration_id::RegistrationId,
};
use pigeon_platform::clock::FixedClock;
use pigeon_proto::directory::DeviceBundle;
use pigeon_proto::directory::DirectoryResponse;

use crate::{
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    peer::{PeerPins, ResolvedPeer, resolve_peer},
    scripted::ScriptedNode,
};

/// Test accounts A and B of the shared mothers of `pigeon-crypto` (PS-1227).
pub(super) const ALICE_SEED: &[u8; 64] = mothers::provisioning_a();
pub(super) const BOB_SEED: &[u8; 64] = mothers::provisioning_b();
/// The seed of the account that resolves the peers of these tests.
const READER_SEED: &[u8; 64] = b"readerreaderreaderreaderreaderreaderreaderreaderreaderreader0123";

pub(super) const PUBLIC: &[u8] = b"public";
pub(super) const OTHER: &[u8] = b"other";

/// The platform test double at the instant every record here is signed.
fn test_clock() -> FixedClock {
    FixedClock::at(UNIX_EPOCH + Duration::from_hours(500_000))
}

/// An account with its first device (id 1) and that device's key.
pub(super) struct Person {
    pub(super) account: Account,
    pub(super) device_key: DeviceAuthKey,
    first_bundle: DeviceBundle,
}

impl Person {
    pub(super) fn new(seed: &[u8; 64]) -> Self {
        let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
        let device_key = DeviceAuthKey::generate_for_tests().unwrap();
        let networks = network_ids(&[PUBLIC.to_vec()]).unwrap();
        let first_bundle =
            crate::test_signing::first_records(&account, &device_key, networks, &test_clock())
                .unwrap()
                .device_bundle;
        Self {
            account,
            device_key,
            first_bundle,
        }
    }

    pub(super) fn account_id(&self) -> AccountId {
        self.account.account_id().unwrap()
    }

    fn signer_over(&self, pq_from: &Account) -> Signing {
        Signing {
            identity: self.account.identity().unwrap(),
            identity_pq: pq_from.identity_pq().unwrap(),
        }
    }

    /// A signed `IdentityDoc` of `version` listing `networks`.
    pub(super) fn identity_doc(&self, version: u64, networks: &[&[u8]]) -> Vec<u8> {
        self.signer_over(&self.account)
            .identity_doc(version, networks)
    }

    /// The conflict `IdentityDoc` (mode (a)) of this account: its identity key
    /// with the ML-DSA-87 key of `other`, signed by both (the test-only signer:
    /// a signer refuses keys of two seeds). Its keys name another account.
    pub(super) fn identity_doc_with_pq_key_of(&self, other: &Person, version: u64) -> Vec<u8> {
        let signing = self.signer_over(&other.account);
        RecordSigner::conflicting_identity_doc_for_tests(
            &signing.identity,
            self.account.keys().unwrap(),
            &signing.identity_pq,
            version,
            network_ids(&[PUBLIC.to_vec()]).unwrap(),
        )
        .unwrap()
    }

    /// A signed `DeviceList` of `version` over `devices`.
    pub(super) fn device_list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        let signing = self.signer_over(&self.account);
        crate::test_signing::device_list(
            &RecordSigner::new(&signing.identity, &signing.identity_pq).unwrap(),
            version,
            devices,
        )
        .unwrap()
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
        let mut devices = self.first_devices();
        devices
            .add(device(2), second.public_key().unwrap())
            .unwrap();
        devices
    }

    /// What a node serves for device 1 with these two records: the real
    /// bundle of the first publication.
    pub(super) fn served(&self, identity_doc: &[u8], device_list: &[u8]) -> Served {
        Served {
            identity_doc: identity_doc.to_vec(),
            device_list: device_list.to_vec(),
            bundle: self.first_bundle.clone(),
        }
    }
}

pub(super) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

struct Signing {
    identity: pigeon_crypto::identity::IdentityPrivateKey,
    identity_pq: pigeon_crypto::identity_pq::IdentityPqKey,
}

impl Signing {
    fn identity_doc(&self, version: u64, networks: &[&[u8]]) -> Vec<u8> {
        let raw: Vec<Vec<u8>> = networks.iter().map(|network| network.to_vec()).collect();
        RecordSigner::new(&self.identity, &self.identity_pq)
            .unwrap()
            .identity_doc(version, network_ids(&raw).unwrap(), None)
            .unwrap()
    }
}

/// The three answers of a node to `resolve_peer`.
pub(super) struct Served {
    identity_doc: Vec<u8>,
    device_list: Vec<u8>,
    bundle: DeviceBundle,
}

impl Served {
    /// Resolves device `device_id` of `account_id` against these answers, with
    /// `pins`; the requests the node saw are not needed by these tests.
    pub(super) async fn resolve_with(
        &self,
        account_id: &AccountId,
        device_id: u8,
        pins: &PeerPins<'_>,
    ) -> Result<ResolvedPeer, SdkError> {
        let mut directory = DirectoryClient::new(ScriptedNode::answering(vec![
            DirectoryResponse::FetchRecord {
                record: self.identity_doc.clone(),
            },
            DirectoryResponse::FetchRecord {
                record: self.device_list.clone(),
            },
            DirectoryResponse::FetchBundle {
                bundle: Box::new(self.bundle.clone()),
                one_time_prekey: None,
            },
        ]));
        // The reader is an account none of these tests asks for: its own list
        // is never read as a contact's.
        let reader = OwnAccount::of_account(
            &Account::from_seed_bytes(READER_SEED, RegistrationId::generate()).unwrap(),
        )
        .unwrap();
        resolve_peer(&mut directory, account_id, device(device_id), pins, &reader).await
    }
}
