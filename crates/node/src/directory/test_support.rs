// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the directory tests: real accounts and device keys, real signed
//! records, bundles and batches (`pigeon-crypto` builders, no doubles), and the
//! four stores on one real `SQLite` file opened the way the node opens them.

use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use libp2p::PeerId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::profile::ProfileContent;
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::prekey_batch::{
    PrekeyBatchContent, generate_one_time_prekeys, sign_prekey_batch,
};
use pigeon_crypto::prekeys::generate_static_prekeys_with_registration_id;
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_net::directory::{DirectoryRequest, DirectoryResponse, RecordKind};
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{DeviceBundle, PrekeyBatch};
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::publish_shares::{Admitted, PublishShares};
use super::service::{ClientIdentityDocs, DirectoryService, Requester};
use super::stores::DirectoryStores;
use crate::connection_gate::SourcePrefix;
use crate::intro::CombinedPurge;
use crate::records::bundle::SqliteBundleStore;
use crate::records::device_list::SqliteDeviceListStore;
use crate::records::identity_doc::{IdentityAdmission, ServedNetworks, SqliteIdentityDocStore};
use crate::records::prekeys::PrekeyLimits;
use crate::records::profile::ProfileStore;

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4); strings,
/// not accounts anybody uses.
const SEED_ALICE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_BOB: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The network the open nodes of the tests serve.
pub(crate) const SERVED: &str = "public";

/// The user's limits of ADR 0014 section 2.7.
pub(crate) fn users_limits() -> PrekeyLimits {
    PrekeyLimits::new(10, 5, 200, 100).unwrap()
}

/// A node that takes up to `max_identities` identities listing `SERVED`.
pub(crate) fn open_admission(max_identities: u64) -> IdentityAdmission {
    IdentityAdmission::Open {
        max_identities: NonZeroU64::new(max_identities).unwrap(),
        served_networks: ServedNetworks::new([network(SERVED)]).unwrap(),
    }
}

pub(crate) fn network(name: &str) -> NetworkId {
    NetworkId::new(name.as_bytes().to_vec()).unwrap()
}

/// An account with its private keys, to sign records.
pub(crate) struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
    pub(crate) fn alice() -> Self {
        Self::of(SEED_ALICE)
    }

    pub(crate) fn bob() -> Self {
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

    pub(crate) fn id(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.signer().keys().account_id().as_bytes()
    }

    /// The keys the stores verify this account's records under.
    pub(crate) fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    /// An `IdentityDoc` of `version` listing `networks`.
    pub(crate) fn doc(&self, version: u64, networks: &[&str]) -> Vec<u8> {
        let networks = networks.iter().map(|name| network(name)).collect();
        self.signer().identity_doc(version, networks, None).unwrap()
    }

    pub(crate) fn profile(&self, version: u64, name: &str) -> Vec<u8> {
        let content = ProfileContent {
            display_name: name.to_owned(),
            ..ProfileContent::default()
        };
        self.signer().profile(version, content, None).unwrap()
    }

    pub(crate) fn list(&self, version: u64, devices: &[&Device]) -> Vec<u8> {
        let mut set = DeviceSet::new();
        for device in devices {
            set.add(device.device_id(), device.public).unwrap();
        }
        self.signer().device_list(version, &set, &[]).unwrap()
    }

    /// A signed `DeviceBundle` of `device`, `version`, with fresh real prekeys.
    pub(crate) fn bundle(&self, device: &Device, version: u64) -> DeviceBundle {
        let clock = ManualClock::at_unix_secs(1_800_000_000);
        let (public, _) = generate_static_prekeys_with_registration_id(
            &self.identity,
            device.device_id(),
            RegistrationId::generate(),
            &clock,
        )
        .unwrap();
        let bytes = sign_device_bundle(&device.key, self.signer().keys(), version, &public)
            .unwrap()
            .encode()
            .unwrap();
        DeviceBundle::decode(&bytes).unwrap()
    }

    /// A batch of `count` fresh one-time prekeys signed by `device` for the node
    /// `peer`.
    pub(crate) fn batch(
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
pub(crate) struct Device {
    pub(crate) id: u8,
    key: DeviceAuthKey,
    public: DeviceAuthPublicKey,
}

impl Device {
    pub(crate) fn new(id: u8) -> Self {
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let public = key.public_key().unwrap();
        Self { id, key, public }
    }

    fn device_id(&self) -> DeviceId {
        DeviceId::new(self.id).unwrap()
    }
}

/// The record kinds as requests.
pub(crate) fn publish(kind: RecordKind, record: Vec<u8>) -> DirectoryRequest {
    DirectoryRequest::PublishRecord { kind, record }
}

pub(crate) fn fetch(kind: RecordKind, account: &Account) -> DirectoryRequest {
    DirectoryRequest::FetchRecord {
        kind,
        account_id: account.id(),
    }
}

/// A share of publishes per source prefix that no test of another subject can
/// fill.
pub(crate) const ROOMY_SHARE: NonZeroUsize = NonZeroUsize::MIN.saturating_add(63);

/// `request` of `requester` through admission and the service, with the share it
/// took returned before this returns: what a test that is not about the jobs
/// does. `None` is a request dropped unanswered, by the share or by a full gate.
pub(crate) fn answer(
    service: &DirectoryService,
    requester: &Requester,
    request: DirectoryRequest,
) -> Option<DirectoryResponse> {
    let Admitted { request, share } = service.admit(requester, request)?;
    let response = service.handle(requester, request);
    drop(share);
    response
}

/// A service whose `Profile` store is `profiles`, the other three stores real on
/// a fresh file, with `share` publishes per source prefix: a test of what the
/// jobs do when a store breaks. The map of its shares comes back to read.
pub(crate) fn service_over_profiles(
    profiles: Arc<dyn ProfileStore>,
    share: NonZeroUsize,
) -> (DirectoryService, PublishShares, tempfile::TempDir) {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("directory.db");
    let gate = crate::records::verification_gate::roomy_gate_for_tests();
    let keys = Arc::new(SqliteIdentityDocStore::open(&path, gate.clone()).unwrap());
    let purge = Arc::new(CombinedPurge::new());
    let device_lists =
        Arc::new(SqliteDeviceListStore::open(&path, keys.clone(), purge, gate.clone()).unwrap());
    let bundles = Arc::new(
        SqliteBundleStore::open(
            &path,
            keys.clone(),
            device_lists.clone(),
            &PeerId::random(),
            users_limits(),
            gate,
        )
        .unwrap(),
    );
    let shares = PublishShares::new(share);
    let service = DirectoryService::new(
        ClientIdentityDocs::of(keys),
        device_lists,
        profiles,
        bundles,
        shares.clone(),
    );
    (service, shares, files)
}

/// A node's stores on one fresh file, opened as the node opens them, and the
/// service over them.
pub(crate) struct Fixture {
    pub(crate) service: DirectoryService,
    /// The one map of publishes in flight of this node, as its stores hold it.
    pub(crate) shares: PublishShares,
    pub(crate) peer: PeerId,
    pub(crate) path: PathBuf,
    /// The one verification gate of this node's stores.
    pub(crate) gate: Arc<VerificationGate>,
    _files: tempfile::TempDir,
}

impl Fixture {
    pub(crate) fn new(admission: IdentityAdmission) -> Self {
        Self::with_gate(
            admission,
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
    }

    /// As [`new`](Self::new), over the verification `gate` that every store of
    /// the node shares: a test that fills the gate passes its own.
    pub(crate) fn with_gate(admission: IdentityAdmission, gate: Arc<VerificationGate>) -> Self {
        Self::with_gate_and_share(admission, gate, ROOMY_SHARE)
    }

    /// As [`with_gate`](Self::with_gate), with `publishes_per_prefix` as the share
    /// of publishes in flight of one source prefix: a test of the share passes its
    /// own.
    pub(crate) fn with_gate_and_share(
        admission: IdentityAdmission,
        gate: Arc<VerificationGate>,
        publishes_per_prefix: NonZeroUsize,
    ) -> Self {
        let files = tempfile::tempdir().unwrap();
        let path = files.path().join("directory.db");
        let peer = PeerId::random();
        let stores = DirectoryStores::open(
            &path,
            &peer,
            admission,
            users_limits(),
            &gate,
            publishes_per_prefix,
        )
        .unwrap();
        Self {
            service: stores.service(),
            shares: stores.publish_shares(),
            peer,
            path,
            gate,
            _files: files,
        }
    }

    /// A requester from the source prefix `number`, now.
    pub(crate) fn requester(number: u32) -> Requester {
        Requester {
            source: Some(SourcePrefix::V4(number)),
            at: Instant::now(),
        }
    }

    /// `request` from the source prefix 1.
    pub(crate) fn send(&self, request: DirectoryRequest) -> DirectoryResponse {
        self.try_send(request).expect("the request is answered")
    }

    /// As [`send`](Self::send), but `None` is a request that was dropped
    /// unanswered because the verification gate was full.
    pub(crate) fn try_send(&self, request: DirectoryRequest) -> Option<DirectoryResponse> {
        answer(&self.service, &Self::requester(1), request)
    }

    /// The `IdentityDoc` store on the same file with the intake that skips the
    /// admission policy, as a replica or bridge channel would hold it (not
    /// built; used here as the control).
    pub(crate) fn replica_docs(&self) -> SqliteIdentityDocStore {
        SqliteIdentityDocStore::open(&self.path, self.gate.clone()).unwrap()
    }

    /// Publishes `account`'s first document on an open node (setup).
    pub(crate) fn admit(&self, account: &Account) {
        let response = self.send(publish(RecordKind::IdentityDoc, account.doc(1, &[SERVED])));
        assert_eq!(response, DirectoryResponse::PublishRecord { version: 1 });
    }
}
