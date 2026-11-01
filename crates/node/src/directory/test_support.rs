// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the directory tests: real accounts and device keys, real signed
//! records, bundles and batches (`pigeon-crypto` builders, no doubles), and the
//! four stores on one real `SQLite` file opened the way the node opens them.

use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::Instant;

use libp2p::PeerId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::profile::ProfileContent;
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch,
};
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::service::{DirectoryService, Requester};
use super::stores::DirectoryStores;
use crate::connection_gate::SourcePrefix;
use crate::records::identity_doc::{IdentityAdmission, ServedNetworks, SqliteIdentityDocStore};
use crate::records::prekeys::PrekeyLimits;

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4); strings,
/// not accounts anybody uses.
const SEED_ALICE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_BOB: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The network the open nodes of the tests serve.
pub(super) const SERVED: &str = "public";

/// The user's limits of ADR 0014 section 2.7.
pub(super) fn users_limits() -> PrekeyLimits {
    PrekeyLimits::new(10, 5, 200, 100).unwrap()
}

/// A node that takes up to `max_identities` identities listing `SERVED`.
pub(super) fn open_admission(max_identities: u64) -> IdentityAdmission {
    IdentityAdmission::Open {
        max_identities: NonZeroU64::new(max_identities).unwrap(),
        served_networks: ServedNetworks::new([network(SERVED)]).unwrap(),
    }
}

pub(super) fn network(name: &str) -> NetworkId {
    NetworkId::new(name.as_bytes().to_vec()).unwrap()
}

/// An account with its private keys, to sign records.
pub(super) struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
    pub(super) fn alice() -> Self {
        Self::of(SEED_ALICE)
    }

    pub(super) fn bob() -> Self {
        Self::of(SEED_BOB)
    }

    fn of(seed: &[u8; 64]) -> Self {
        let seed = Seed::from_provisioning(seed).unwrap();
        Self {
            identity: seed.identity().unwrap(),
            identity_pq: seed.identity_pq().unwrap(),
        }
    }

    fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).unwrap()
    }

    pub(super) fn id(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.signer().keys().account_id().as_bytes()
    }

    /// An `IdentityDoc` of `version` listing `networks`.
    pub(super) fn doc(&self, version: u64, networks: &[&str]) -> Vec<u8> {
        let networks = networks.iter().map(|name| network(name)).collect();
        self.signer().identity_doc(version, networks).unwrap()
    }

    pub(super) fn profile(&self, version: u64, name: &str) -> Vec<u8> {
        let content = ProfileContent {
            display_name: name.to_owned(),
            ..ProfileContent::default()
        };
        self.signer().profile(version, content).unwrap()
    }

    pub(super) fn list(&self, version: u64, devices: &[&Device]) -> Vec<u8> {
        let mut set = DeviceSet::new();
        for device in devices {
            set.add(device.device_id(), device.public).unwrap();
        }
        self.signer().device_list(version, &set).unwrap()
    }

    /// A signed `DeviceBundle` of `device`, `version`, with fresh real prekeys.
    pub(super) fn bundle(&self, device: &Device, version: u64) -> DeviceBundle {
        let clock = ManualClock::at_unix_secs(1_800_000_000);
        let (public, _) = generate_static_prekeys_with_registration_id(
            &self.identity,
            device.device_id(),
            RegistrationId::generate(),
            &clock,
        )
        .unwrap();
        let bytes = sign_device_bundle(&device.key, version, &public)
            .unwrap()
            .encode()
            .unwrap();
        DeviceBundle::decode(&bytes).unwrap()
    }

    /// A batch of `count` fresh one-time prekeys signed by `device` for the node
    /// `peer`.
    pub(super) fn batch(
        &self,
        peer: &PeerId,
        device: &Device,
        sequence: u64,
        count: usize,
    ) -> PrekeyBatch {
        let keys = generate_one_time_prekeys(count, &|_| false).unwrap().0;
        let bytes = sign_prekey_batch(
            &device.key,
            &peer.to_bytes(),
            PrekeyBatchContent {
                account_id: self.signer().keys().account_id(),
                device_id: device.device_id(),
                sequence,
                one_time_prekeys: keys,
            },
        )
        .unwrap()
        .encode()
        .unwrap();
        PrekeyBatch::decode(&bytes).unwrap()
    }
}

/// A device of an account: its number and its authentication key (real key, OS
/// random).
pub(super) struct Device {
    pub(super) id: u8,
    key: DeviceAuthKey,
    public: DeviceAuthPublicKey,
}

impl Device {
    pub(super) fn new(id: u8) -> Self {
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let public = key.public_key().unwrap();
        Self { id, key, public }
    }

    fn device_id(&self) -> DeviceId {
        DeviceId::new(self.id).unwrap()
    }
}

/// The record kinds as requests.
pub(super) fn publish(kind: RecordKind, record: Vec<u8>) -> DirectoryRequest {
    DirectoryRequest::PublishRecord { kind, record }
}

pub(super) fn fetch(kind: RecordKind, account: &Account) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind,
        account_id: account.id(),
    }
}

/// A node's stores on one fresh file, opened as the node opens them, and the
/// service over them.
pub(super) struct Fixture {
    pub(super) service: DirectoryService,
    pub(super) peer: PeerId,
    pub(super) path: PathBuf,
    _files: tempfile::TempDir,
}

impl Fixture {
    pub(super) fn new(admission: IdentityAdmission) -> Self {
        let files = tempfile::tempdir().unwrap();
        let path = files.path().join("directory.db");
        let peer = PeerId::random();
        let stores = DirectoryStores::open(&path, &peer, admission, users_limits()).unwrap();
        Self {
            service: stores.service(),
            peer,
            path,
            _files: files,
        }
    }

    /// A requester from the source prefix `number`, now.
    pub(super) fn requester(number: u32) -> Requester {
        Requester {
            source: Some(SourcePrefix::V4(number)),
            at: Instant::now(),
        }
    }

    /// `request` from the source prefix 1.
    pub(super) fn send(&self, request: DirectoryRequest) -> DirectoryResponse {
        self.service.handle(&Self::requester(1), request)
    }

    /// The `IdentityDoc` store on the same file with the intake that skips the
    /// admission policy, as a replica or bridge channel would hold it (not
    /// built; used here as the control).
    pub(super) fn replica_docs(&self) -> SqliteIdentityDocStore {
        SqliteIdentityDocStore::open(&self.path).unwrap()
    }

    /// Publishes `account`'s first document on an open node (setup).
    pub(super) fn admit(&self, account: &Account) {
        let response = self.send(publish(RecordKind::IdentityDoc, account.doc(1, &[SERVED])));
        assert_eq!(response, DirectoryResponse::PublishRecord { version: 1 });
    }
}
