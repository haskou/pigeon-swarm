// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the bundle and prekey tests: real accounts, real device keys,
//! real signed bundles and batches (`pigeon-crypto` builders, no doubles), the
//! four stores on one real `SQLite` file wired the way the node wires them, and
//! direct access to the file to look at and damage rows.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use pigeon_crypto::account::AccountId;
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
use pigeon_platform::clock::ManualClock;
use pigeon_proto::directory::{OneTimePrekey, PrekeyBatch};
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::Connection;

use super::{
    BundleFetchOutcome, BundlePublishOutcome, BundlePurge, BundleStore, SqliteBundleStore,
};
use crate::connection_gate::SourcePrefix;
use crate::records::device_list::{
    DeviceListStore, PublishOutcome, RecordFormat, SqliteDeviceListStore,
};
use crate::records::identity_doc::{IdentityDocStore, SqliteIdentityDocStore};
use crate::records::prekeys::{PrekeyLimits, PrekeyPublishOutcome};
use crate::records::versioned::{self, RecordTable};

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4); strings,
/// not accounts anybody uses.
const SEED_ALICE: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_BOB: &[u8; 64] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// The user's limits of ADR 0014 section 2.7: 10 per hour, burst 5, 200 per
/// hour per target, a pool of 100.
pub(in crate::records) fn users_limits() -> PrekeyLimits {
    PrekeyLimits::new(10, 5, 200, 100).unwrap()
}

/// An account with its private keys, to sign records.
pub(in crate::records) struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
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

    /// An `IdentityDoc` of `version` under this account's id, with this
    /// account's identity key and the ML-DSA key of `other` (a conflict
    /// record, mode (a) of the conflicting signer): both signatures verify
    /// under the document's own keys, and those keys hash to another account
    /// (spec section 3.13.7), so a publication of it is refused as
    /// `WrongAccount`. Stored by hand, it stands for an account re-created
    /// with other keys, which no publication can make.
    pub(in crate::records) fn doc_with_pq_key_of(&self, other: &Self, version: u64) -> Vec<u8> {
        RecordSigner::conflicting_identity_doc_for_tests(
            &self.identity,
            &self.keys(),
            &other.identity_pq,
            version,
            Vec::new(),
        )
        .unwrap()
    }

    /// A `Profile` of `version` with `name`.
    pub(in crate::records) fn profile(&self, version: u64, name: &str) -> Vec<u8> {
        let content = ProfileContent {
            display_name: name.to_owned(),
            ..ProfileContent::default()
        };
        self.signer().profile(version, content, None).unwrap()
    }

    /// An `IdentityDoc` of `version` that lists no network.
    pub(in crate::records) fn doc(&self, version: u64) -> Vec<u8> {
        self.signer()
            .identity_doc(version, Vec::new(), None)
            .unwrap()
    }

    /// A `DeviceList` of `version`, signed, not published.
    pub(in crate::records) fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signer().device_list(version, devices, &[]).unwrap()
    }

    pub(in crate::records) fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    pub(in crate::records) fn id(&self) -> AccountId {
        *self.signer().keys().account_id()
    }

    pub(in crate::records) fn bytes(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.id().as_bytes()
    }
}

/// A device of an account: its number and its authentication key (real key,
/// OS random).
pub(in crate::records) struct Device {
    pub(in crate::records) id: u8,
    pub(in crate::records) key: DeviceAuthKey,
    pub(in crate::records) public: DeviceAuthPublicKey,
}

impl Device {
    pub(in crate::records) fn new(id: u8) -> Self {
        let key = DeviceAuthKey::generate_for_tests().unwrap();
        let public = key.public_key().unwrap();
        Self { id, key, public }
    }

    pub(in crate::records) fn device_id(&self) -> DeviceId {
        DeviceId::new(self.id).unwrap()
    }
}

/// A set that lists each device under its id.
pub(in crate::records) fn set_of(devices: &[&Device]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for device in devices {
        set.add(device.device_id(), device.public).unwrap();
    }
    set
}

/// Two devices that two concurrent links gave the same `id`, and the set that
/// lists both: the first returned is the standby one (the smaller key), the
/// second holds the id (ADR 0014 section 2.13, "Writers").
pub(in crate::records) fn standby_and_active(id: u8) -> (Device, Device, DeviceSet) {
    let (mut standby, mut active) = (Device::new(id), Device::new(id));
    if standby.public.serialize() > active.public.serialize() {
        std::mem::swap(&mut standby, &mut active);
    }
    let set = set_of(&[&standby]).merge(&set_of(&[&active])).unwrap();
    (standby, active, set)
}

/// `set` with the key of `device` revoked.
pub(in crate::records) fn revoking(mut set: DeviceSet, device: &Device) -> DeviceSet {
    set.revoke(&device.public).unwrap();
    set
}

/// `count` fresh one-time prekeys with random ids and real keys.
pub(in crate::records) fn fresh_keys(count: usize) -> Vec<OneTimePrekey> {
    generate_one_time_prekeys(count, &|_| false).unwrap().0
}

/// A one-time prekey whose curve point is not canonical.
pub(in crate::records) fn bad_key() -> OneTimePrekey {
    let mut key = fresh_keys(1).remove(0);
    key.public_key[32] |= 0x80;
    key
}

/// The source prefix `number`: a distinct requester.
pub(in crate::records) const fn prefix(number: u32) -> SourcePrefix {
    SourcePrefix::V4(number)
}

/// Stores `record` as the `IdentityDoc` of `account_id` through the database
/// of `docs`, past every check: a row no publication can write (another
/// ML-DSA key under the account, which `AccountId` v2 forbids, spec section
/// 3.13.7), for the tests of the re-check of the keys inside a write
/// (`check_keys`), which stays as defence in depth.
pub(in crate::records) fn store_doc_past_the_checks(
    docs: &SqliteIdentityDocStore,
    account_id: &[u8; ACCOUNT_ID_BYTES],
    record: &[u8],
) {
    let connection = docs.database_for_tests().writer();
    versioned::write(
        &connection,
        RecordTable::IdentityDoc,
        account_id,
        record,
        RecordFormat::V2,
    )
    .unwrap();
}

/// A signed `DeviceBundle` of `device` of `account`, `version`, with fresh
/// real prekeys.
pub(in crate::records) fn bundle_bytes(
    account: &Account,
    device: &Device,
    version: u64,
) -> Vec<u8> {
    let clock = ManualClock::at_unix_secs(1_800_000_000);
    let (public, _) = generate_static_prekeys_with_registration_id(
        &account.identity,
        device.device_id(),
        RegistrationId::generate(),
        &clock,
    )
    .unwrap();
    sign_device_bundle(&device.key, &account.keys(), version, &public)
        .unwrap()
        .encode()
        .unwrap()
}

/// A batch of `keys` signed by `device` of `account` for `node_peer_id`.
pub(in crate::records) fn batch_for(
    node_peer_id: &PeerId,
    account: &Account,
    device: &Device,
    sequence: u64,
    keys: Vec<OneTimePrekey>,
) -> Vec<u8> {
    sign_prekey_batch(
        &device.key,
        &node_peer_id.to_bytes(),
        PrekeyBatchContent {
            account_id: &account.id(),
            device_id: device.device_id(),
            sequence,
            one_time_prekeys: keys,
        },
    )
    .unwrap()
    .encode()
    .unwrap()
}

/// The stores on one fresh database file, wired as the node wires them: the
/// `IdentityDoc` store is the key lookup of the others, the `DeviceList` store
/// purges through [`BundlePurge`] and the bundle store authorizes writers
/// through the `DeviceList` store. Alice and Bob each have an `IdentityDoc`.
pub(in crate::records) struct Node {
    pub(in crate::records) alice: Account,
    pub(in crate::records) bob: Account,
    pub(in crate::records) docs: Arc<SqliteIdentityDocStore>,
    pub(in crate::records) lists: Arc<SqliteDeviceListStore>,
    pub(in crate::records) store: SqliteBundleStore,
    pub(in crate::records) peer: PeerId,
    pub(in crate::records) path: PathBuf,
    /// The one verification gate of this node's stores.
    pub(in crate::records) gate: Arc<VerificationGate>,
    start: Instant,
    _files: tempfile::TempDir,
}

impl Node {
    pub(in crate::records) fn new() -> Self {
        Self::with_limits(users_limits())
    }

    pub(in crate::records) fn with_limits(limits: PrekeyLimits) -> Self {
        Self::with_gate(
            limits,
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
    }

    /// As [`with_limits`](Self::with_limits), with the verification `gate` that
    /// every store of the node shares: a test that fills the gate passes its own.
    pub(in crate::records) fn with_gate(limits: PrekeyLimits, gate: Arc<VerificationGate>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("directory.db");
        let docs = Arc::new(SqliteIdentityDocStore::open(&path, gate.clone()).unwrap());
        let alice = Account::of(SEED_ALICE);
        let bob = Account::of(SEED_BOB);
        for account in [&alice, &bob] {
            let doc = account.signer().identity_doc(1, Vec::new(), None).unwrap();
            let _ = docs.publish(&doc).unwrap();
        }
        let lists = Arc::new(
            SqliteDeviceListStore::open(&path, docs.clone(), Arc::new(BundlePurge), gate.clone())
                .unwrap(),
        );
        let peer = PeerId::random();
        let store = SqliteBundleStore::open(
            &path,
            docs.clone(),
            lists.clone(),
            &peer,
            limits,
            gate.clone(),
        )
        .unwrap();
        Self {
            alice,
            bob,
            docs,
            lists,
            store,
            peer,
            path,
            gate,
            start: Instant::now(),
            _files: directory,
        }
    }

    /// A direct connection to the file, to look at and damage rows.
    pub(in crate::records) fn raw(&self) -> Connection {
        let connection = Connection::open(&self.path).unwrap();
        connection.busy_timeout(Duration::from_secs(5)).unwrap();
        connection
    }

    /// Another bundle store on the same file (the node restarted).
    pub(in crate::records) fn restarted_store(&self, limits: PrekeyLimits) -> SqliteBundleStore {
        SqliteBundleStore::open(
            &self.path,
            self.docs.clone(),
            self.lists.clone(),
            &self.peer,
            limits,
            self.gate.clone(),
        )
        .unwrap()
    }

    /// The instant `seconds` after the start of the test.
    pub(in crate::records) fn at(&self, seconds: u64) -> Instant {
        self.start + Duration::from_secs(seconds)
    }

    /// Publishes a `DeviceList` of Alice that must be accepted (setup).
    pub(in crate::records) fn alice_list(&self, version: u64, devices: &DeviceSet) {
        let record = self
            .alice
            .signer()
            .device_list(version, devices, &[])
            .unwrap();
        assert!(matches!(
            self.lists.publish(&record).unwrap(),
            PublishOutcome::Accepted { .. }
        ));
    }

    /// A `DeviceList` of Alice, signed, not published.
    pub(in crate::records) fn alice_list_bytes(
        &self,
        version: u64,
        devices: &DeviceSet,
    ) -> Vec<u8> {
        self.alice
            .signer()
            .device_list(version, devices, &[])
            .unwrap()
    }

    /// A `DeviceList` of Bob that must be accepted (setup).
    pub(in crate::records) fn bob_list(&self, version: u64, devices: &DeviceSet) {
        let record = self
            .bob
            .signer()
            .device_list(version, devices, &[])
            .unwrap();
        assert!(matches!(
            self.lists.publish(&record).unwrap(),
            PublishOutcome::Accepted { .. }
        ));
    }

    /// Alice's `device` publishes a bundle of `version` that must be accepted.
    pub(in crate::records) fn publish_bundle(&self, device: &Device, version: u64) -> Vec<u8> {
        let record = bundle_bytes(&self.alice, device, version);
        assert_eq!(
            self.store.publish_bundle(&record).unwrap(),
            BundlePublishOutcome::Accepted { version }
        );
        record
    }

    /// Alice's batch of `keys` for this node.
    pub(in crate::records) fn batch(
        &self,
        device: &Device,
        sequence: u64,
        keys: Vec<OneTimePrekey>,
    ) -> Vec<u8> {
        batch_for(&self.peer, &self.alice, device, sequence, keys)
    }

    /// Alice's batch for this node, signed over `keys` **as they are**, bad
    /// ones included (`sign_prekey_batch` refuses them): the signature is good,
    /// only a key form is wrong.
    pub(in crate::records) fn batch_with_unchecked_keys(
        &self,
        device: &Device,
        sequence: u64,
        keys: Vec<OneTimePrekey>,
    ) -> Vec<u8> {
        let mut batch = PrekeyBatch {
            account_id: self.alice.bytes(),
            device_id: device.id,
            sequence,
            one_time_prekeys: keys,
            signature: [0; 64],
        };
        let message = batch.signed_message(&self.peer.to_bytes()).unwrap();
        batch.signature = *device.key.sign(&message).unwrap().as_bytes();
        batch.encode().unwrap()
    }

    /// Alice's `device` publishes a batch that must be stored (setup); the
    /// number of keys now in the pool.
    pub(in crate::records) fn fill_pool(
        &self,
        device: &Device,
        sequence: u64,
        count: usize,
    ) -> u32 {
        let request = self.batch(device, sequence, fresh_keys(count));
        match self.store.publish_prekeys(&request).unwrap() {
            PrekeyPublishOutcome::Stored { stored, .. } => stored,
            other => panic!("setup batch was not stored: {other:?}"),
        }
    }

    /// A fetch of Alice's device `device_id`.
    pub(in crate::records) fn fetch(
        &self,
        device_id: u8,
        requester: Option<SourcePrefix>,
        seconds: u64,
    ) -> BundleFetchOutcome {
        self.store
            .fetch_bundle(
                &self.alice.bytes(),
                DeviceId::new(device_id).unwrap(),
                requester,
                self.at(seconds),
            )
            .unwrap()
    }

    /// The prekey id handed out by a fetch, if any.
    pub(in crate::records) fn handed_out(outcome: &BundleFetchOutcome) -> Option<u32> {
        match outcome {
            BundleFetchOutcome::Served {
                one_time_prekey, ..
            } => one_time_prekey.map(|prekey| prekey.id),
            BundleFetchOutcome::NotFound => None,
        }
    }

    /// The ids in the pool of Alice's device `device_id`, oldest first.
    pub(in crate::records) fn pool_ids(&self, device_id: u8) -> Vec<u32> {
        self.ids_of("one_time_prekeys", &self.alice, device_id)
    }

    /// How many rows `table` holds for `account`.
    pub(in crate::records) fn rows(&self, table: &str, account: &Account) -> i64 {
        self.raw()
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE account_id = ?1"),
                [account.bytes().as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    }

    fn ids_of(&self, table: &str, account: &Account, device_id: u8) -> Vec<u32> {
        let connection = self.raw();
        let mut statement = connection
            .prepare(&format!(
                "SELECT prekey_id FROM {table} WHERE account_id = ?1 AND device_id = ?2
                 ORDER BY position"
            ))
            .unwrap();
        statement
            .query_map(
                rusqlite::params![account.bytes().as_slice(), device_id],
                |row| row.get(0),
            )
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The stored bundle bytes of Alice's device `device_id`.
    pub(in crate::records) fn stored_bundle(&self, device_id: u8) -> Option<Vec<u8>> {
        self.raw()
            .query_row(
                "SELECT record FROM device_bundles WHERE account_id = ?1 AND device_id = ?2",
                rusqlite::params![self.alice.bytes().as_slice(), device_id],
                |row| row.get(0),
            )
            .ok()
    }
}
