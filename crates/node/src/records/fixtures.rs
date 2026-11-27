// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the `IdentityDoc` and `Profile` store tests: real accounts, real
//! dual-signed records (`pigeon-crypto` builders, no doubles), and the three
//! stores on one real `SQLite` file, wired the way the node wires them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::identity_pq::IdentityPqKey;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::profile::ProfileContent;
use pigeon_crypto::identity_records::{AccountKeys, RecordSigner};
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::signature_gate::VerificationGate;
use pigeon_proto::identity_records::{
    ACCOUNT_ID_BYTES, IdentityDoc, NetworkId, Profile, RecordSignature, Signed,
};
use rusqlite::Connection;

use super::RecordStoreError;
use super::device_list::{DevicePurge, PurgeScope, SqliteDeviceListStore};
use super::identity_doc::{IdentityAdmission, ServedNetworks, SqliteIdentityDocStore};
use super::profile::SqliteProfileStore;

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4, test
/// accounts A and B of `pigeon_crypto::mothers`); not accounts anybody uses.
pub(super) const SEED_ALICE: &[u8; 64] = mothers::provisioning_a();
pub(super) const SEED_BOB: &[u8; 64] = mothers::provisioning_b();

/// An account with its private keys, to sign records.
pub(super) struct Account {
    identity: IdentityPrivateKey,
    identity_pq: IdentityPqKey,
}

impl Account {
    pub(super) fn of(seed: &[u8; 64]) -> Self {
        let seed = Seed::from_provisioning(seed).unwrap();
        Self {
            identity: seed.identity().unwrap(),
            identity_pq: seed.identity_pq().unwrap(),
        }
    }

    fn signer(&self) -> RecordSigner<'_> {
        RecordSigner::new(&self.identity, &self.identity_pq).unwrap()
    }

    pub(super) fn account_bytes(&self) -> [u8; ACCOUNT_ID_BYTES] {
        *self.signer().keys().account_id().as_bytes()
    }

    /// The keys a store must give for this account.
    pub(super) fn keys(&self) -> AccountKeys {
        self.signer().keys().clone()
    }

    /// An `IdentityDoc` of `version` listing `networks`.
    pub(super) fn doc(&self, version: u64, networks: &[&str]) -> Vec<u8> {
        let networks = networks
            .iter()
            .map(|name| NetworkId::new(name.as_bytes().to_vec()).unwrap())
            .collect();
        self.signer().identity_doc(version, networks, None).unwrap()
    }

    /// An `IdentityDoc` of `version` under this account's id, with this
    /// account's identity key and the ML-DSA key of `other` (a conflict
    /// record, mode (a) of the conflicting signer): both signatures verify
    /// under the document's own keys, and those keys hash to another account
    /// (spec section 3.13.7), so the node refuses it as `WrongAccount` before
    /// any signature, with or without a stored document.
    pub(super) fn doc_with_pq_key_of(&self, other: &Self, version: u64) -> Vec<u8> {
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
    pub(super) fn profile(&self, version: u64, name: &str) -> Vec<u8> {
        let content = ProfileContent {
            display_name: name.to_owned(),
            ..ProfileContent::default()
        };
        self.signer().profile(version, content, None).unwrap()
    }

    /// A `DeviceList` of `version`.
    pub(super) fn list(&self, version: u64, devices: &DeviceSet) -> Vec<u8> {
        self.signer().device_list(version, devices, &[]).unwrap()
    }
}

/// An admission policy that takes up to `max_identities` identities that list
/// one of the `served` networks.
pub(super) fn open_admission(max_identities: u64, served: &[&str]) -> IdentityAdmission {
    let networks = served
        .iter()
        .map(|name| NetworkId::new(name.as_bytes().to_vec()).unwrap());
    IdentityAdmission::Open {
        max_identities: std::num::NonZeroU64::new(max_identities).unwrap(),
        served_networks: ServedNetworks::new(networks).unwrap(),
    }
}

/// A third account, for the tests that need more than Alice and Bob.
pub(super) const SEED_CAROL: &[u8; 64] =
    b"0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// A fresh device authentication key (real key, OS random).
pub(super) fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

/// A set that lists `key` under device id 1.
pub(super) fn set_of(key: &DeviceAuthPublicKey) -> DeviceSet {
    let mut set = DeviceSet::new();
    set.add(DeviceId::new(1).unwrap(), *key).unwrap();
    set
}

/// The account whose `account_id` bytes are replaced with `account`'s, the
/// signatures kept: still canonical, and not the account's own.
pub(super) fn doc_claiming(record: &[u8], account: &AccountId) -> Vec<u8> {
    let mut signed = Signed::<IdentityDoc>::decode(record).unwrap();
    signed.fields.account_id = *account.as_bytes();
    signed.encode().unwrap()
}

/// As [`doc_claiming`] for a `Profile`.
pub(super) fn profile_claiming(record: &[u8], account: &AccountId) -> Vec<u8> {
    let mut signed = Signed::<Profile>::decode(record).unwrap();
    signed.fields.account_id = *account.as_bytes();
    signed.encode().unwrap()
}

/// The account id of `account`, as a typed value.
pub(super) fn account_id_of(account: &Account) -> AccountId {
    *account.signer().keys().account_id()
}

/// Which signature to damage.
#[derive(Clone, Copy)]
pub(super) enum Signature {
    Classical,
    PostQuantum,
}

fn damaged(signature: &RecordSignature, which: Signature) -> RecordSignature {
    let mut classical = *signature.classical();
    let mut post_quantum = Box::new(*signature.post_quantum());
    match which {
        Signature::Classical => classical[0] ^= 1,
        Signature::PostQuantum => post_quantum[0] ^= 1,
    }
    RecordSignature::new(classical, post_quantum)
}

/// The same `IdentityDoc` with one bit of one signature flipped: still
/// canonical, no longer valid.
pub(super) fn doc_with_bad_signature(record: &[u8], which: Signature) -> Vec<u8> {
    let signed = Signed::<IdentityDoc>::decode(record).unwrap();
    Signed {
        signature: damaged(&signed.signature, which),
        fields: signed.fields,
    }
    .encode()
    .unwrap()
}

/// As [`doc_with_bad_signature`] for a `Profile`.
pub(super) fn profile_with_bad_signature(record: &[u8], which: Signature) -> Vec<u8> {
    let signed = Signed::<Profile>::decode(record).unwrap();
    Signed {
        signature: damaged(&signed.signature, which),
        fields: signed.fields,
    }
    .encode()
    .unwrap()
}

/// A purge that has nothing to purge: no bundle store exists yet.
pub(super) struct NoBundles;

impl DevicePurge for NoBundles {
    fn purge(
        &self,
        _scope: &PurgeScope<'_>,
        _account_id: &AccountId,
        _device_id: DeviceId,
        _key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        Ok(())
    }
}

/// The three stores on one fresh database file, wired as the node wires them:
/// the `IdentityDoc` store is the key lookup of the other two.
pub(super) struct Directory {
    pub(super) alice: Account,
    pub(super) bob: Account,
    pub(super) docs: Arc<SqliteIdentityDocStore>,
    pub(super) profiles: SqliteProfileStore,
    pub(super) lists: SqliteDeviceListStore,
    pub(super) path: PathBuf,
    /// The one verification gate of this node's stores.
    pub(super) gate: Arc<VerificationGate>,
    _files: tempfile::TempDir,
}

impl Directory {
    pub(super) fn new() -> Self {
        Self::with_admission(IdentityAdmission::Closed)
    }

    /// As [`new`](Self::new), for a node with an admission policy.
    pub(super) fn with_admission(admission: IdentityAdmission) -> Self {
        Self::with_gate(
            admission,
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
    }

    /// As [`with_admission`](Self::with_admission), with the verification `gate`
    /// that every store of the node shares: a test that fills the gate passes
    /// its own.
    pub(super) fn with_gate(admission: IdentityAdmission, gate: Arc<VerificationGate>) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("directory.db");
        let docs = Arc::new(
            SqliteIdentityDocStore::open_with_admission(&path, admission, gate.clone()).unwrap(),
        );
        Self {
            alice: Account::of(SEED_ALICE),
            bob: Account::of(SEED_BOB),
            profiles: SqliteProfileStore::open(&path, docs.clone(), gate.clone()).unwrap(),
            lists: SqliteDeviceListStore::open(
                &path,
                docs.clone(),
                Arc::new(NoBundles),
                gate.clone(),
            )
            .unwrap(),
            docs,
            path,
            gate,
            _files: directory,
        }
    }

    /// Another handle on the same file with a cold key cache (the node
    /// restarted, or a second process).
    pub(super) fn another_docs_handle(&self) -> SqliteIdentityDocStore {
        SqliteIdentityDocStore::open(
            &self.path,
            crate::records::verification_gate::roomy_gate_for_tests(),
        )
        .unwrap()
    }

    /// A direct connection to the file, to look at and damage rows.
    pub(super) fn raw(&self) -> Connection {
        raw(&self.path)
    }

    /// Replaces the stored `IdentityDoc` bytes of `account` with `record`, past
    /// every check: a row no publication can write (a damaged file, or a key
    /// change the `AccountId` forbids), for the checks that read the row.
    pub(super) fn overwrite_stored_doc(&self, account: &[u8; ACCOUNT_ID_BYTES], record: &[u8]) {
        let changed = self
            .raw()
            .execute(
                "UPDATE identity_docs SET record = ?1 WHERE account_id = ?2",
                rusqlite::params![record, account.as_slice()],
            )
            .unwrap();
        assert_eq!(changed, 1, "the account has a stored document");
    }

    /// How many rows `table` holds for `account`.
    pub(super) fn rows(&self, table: &str, account: &[u8; ACCOUNT_ID_BYTES]) -> i64 {
        self.raw()
            .query_row(
                &format!("SELECT count(*) FROM {table} WHERE account_id = ?1"),
                [account.as_slice()],
                |row| row.get(0),
            )
            .unwrap()
    }
}

fn raw(path: &Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    connection
}
