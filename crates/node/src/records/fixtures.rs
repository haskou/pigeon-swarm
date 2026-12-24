// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the `IdentityDoc` and `Profile` store tests: real accounts, real
//! dual-signed records (`pigeon-crypto` builders, no doubles), and the three
//! stores on one real `SQLite` file, wired the way the node wires them.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::directory::NodeGate;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::handle::index_key::{HandleIndexKey, IndexKind};
use pigeon_crypto::handle::name::HandleName;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::handle_entry::HandleEntryDraft;
use pigeon_crypto::mothers;
use pigeon_proto::handle_entry::HandleKind;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, IdentityDoc, NetworkId, Profile, Signed};
use rusqlite::Connection;

use super::RecordStoreError;
use super::device_list::{DevicePurge, PurgeScope, SqliteDeviceListStore};
use super::handle_entry::{
    HandlePublish, HandlePublishOutcome, HandleStore as _, HandleStoreSetup, SqliteHandleStore,
};
use super::identity_doc::{IdentityAdmission, ServedNetworks, SqliteIdentityDocStore};
use super::profile::SqliteProfileStore;

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4, test
/// accounts A and B of `pigeon_crypto::mothers`); not accounts anybody uses.
pub(super) const SEED_ALICE: &[u8; 64] = mothers::provisioning_a();
pub(super) const SEED_BOB: &[u8; 64] = mothers::provisioning_b();

/// An `IdentityDoc` of `version` under `account`'s id, with `account`'s identity
/// key and the ML-DSA key of `other` (a conflict record, mode (a) of the
/// conflicting signer): both signatures verify under the document's own keys,
/// and those keys hash to another account (spec section 3.13.7), so a node
/// refuses it as `WrongAccount` before any signature, with or without a stored
/// document. It lives here, not in `mothers`: it pairs keys of two seeds on
/// purpose.
pub(super) fn doc_with_pq_key_of(
    account: &mothers::Account,
    other: &mothers::Account,
    version: u64,
) -> Vec<u8> {
    RecordSigner::conflicting_identity_doc_for_tests(
        account.identity(),
        account.keys(),
        other.identity_pq(),
        version,
        Vec::new(),
    )
    .unwrap()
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

/// An admission policy that takes no new identity and serves the `served` networks to the accounts
/// that hold a place.
pub(super) fn closed_serving(served: &[&str]) -> IdentityAdmission {
    let networks = served
        .iter()
        .map(|name| NetworkId::new(name.as_bytes().to_vec()).unwrap());
    IdentityAdmission::ClosedServing {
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
pub(super) fn account_id_of(account: &mothers::Account) -> AccountId {
    *account.keys().account_id()
}

/// Which signature to damage, and an `IdentityDoc` or a `Profile` with one bit
/// of it flipped: still canonical, no longer valid (`pigeon_crypto::mothers`).
pub(super) use mothers::{
    SignatureHalf as Signature, flipped_identity_doc as doc_with_bad_signature,
    flipped_profile as profile_with_bad_signature,
};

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
    pub(super) alice: mothers::Account,
    pub(super) bob: mothers::Account,
    pub(super) docs: Arc<SqliteIdentityDocStore>,
    pub(super) profiles: SqliteProfileStore,
    pub(super) lists: SqliteDeviceListStore,
    pub(super) path: PathBuf,
    /// The one verification gate of this node's stores.
    pub(super) gate: NodeGate,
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
    pub(super) fn with_gate(admission: IdentityAdmission, gate: NodeGate) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("directory.db");
        let docs = Arc::new(
            SqliteIdentityDocStore::open_with_admission(&path, admission, gate.clone()).unwrap(),
        );
        Self {
            alice: mothers::Account::of(SEED_ALICE),
            bob: mothers::Account::of(SEED_BOB),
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

    /// Gives `account` a place by a username record in the network `public`, as this node stored it
    /// while it took new identities. The account gets no document.
    pub(super) fn hold_place_by_username(&self, account: &mothers::Account) {
        let network_id = NetworkId::new(b"public".to_vec()).unwrap();
        let name = HandleName::from_canonical(b"alice").unwrap();
        let record = account
            .signer()
            .handle_entry(&HandleEntryDraft {
                kind: HandleKind::Entry,
                index: IndexKind::Name,
                name: &name,
                network_id: &network_id,
                version: 1,
                clock_now: 1_800_000_000,
                supersedes: None,
            })
            .unwrap();
        let handles = SqliteHandleStore::open(
            &self.path,
            open_admission(10, &["public"]),
            HandleStoreSetup::for_tests(),
            self.gate.clone(),
        )
        .unwrap();
        let outcome = handles
            .publish(&HandlePublish {
                index_kind: IndexKind::Name,
                network_id: &network_id,
                index_key: *HandleIndexKey::name(&name).as_bytes(),
                record: &record,
            })
            .unwrap();
        assert_eq!(outcome, HandlePublishOutcome::Stored { version: 1 });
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
