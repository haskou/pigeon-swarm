// SPDX-License-Identifier: AGPL-3.0-only
//! Fixtures of the `DeviceList` store tests: real accounts and device keys,
//! real dual-signed records (`pigeon-crypto` builders, no doubles), a real
//! `SQLite` file, and a spy for the purge port that deletes from a table of
//! the same database through the open transaction.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::identity_records::device_list::DeviceSet;
use pigeon_crypto::identity_records::identity_doc::VerifiedIdentityDoc;
use pigeon_crypto::mothers;
use pigeon_crypto::signature_gate::Slot;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, DeviceList, RecordSignature, Signed};
use rusqlite::{Connection, params};

use super::{
    AccountKeyLookup, DeviceListStore, DevicePurge, PublishOutcome, PurgeScope,
    SqliteDeviceListStore,
};
use crate::records::RecordStoreError;
use crate::records::delete_guard;
use crate::records::identity_doc::{IdentityDocStore as _, SqliteIdentityDocStore};
use crate::records::versioned::RecordPublishOutcome;
use crate::store::lock;

/// Two canonical test seeds (the vectors of ADR 0001 section 2.4, test accounts A
/// and B of `pigeon_crypto::mothers`); strings, not accounts anybody uses.
pub(super) const SEED_ALICE: &[u8; 64] = mothers::provisioning_a();
pub(super) const SEED_BOB: &[u8; 64] = mothers::provisioning_b();

/// A test account: the shared `mothers::Account` (it derefs to it: keys, ids, signer,
/// `doc`) plus the record builders this module needs.
pub(super) struct Account {
    account: mothers::Account,
}

impl std::ops::Deref for Account {
    type Target = mothers::Account;

    fn deref(&self) -> &mothers::Account {
        &self.account
    }
}

impl Account {
    pub(super) fn of(seed: &[u8; 64]) -> Self {
        Self {
            account: mothers::Account::of(seed),
        }
    }

    /// The account's public keys, as the node's `IdentityDoc` store gives them.
    pub(super) fn stored_keys(&self) -> AccountKeys {
        let doc = self.doc(1, &[]);
        let account = *self.keys().account_id();
        VerifiedIdentityDoc::verify_gated(
            &doc,
            &account,
            None,
            None,
            &mut crate::records::verification_gate::roomy_gate_for_tests().slot(),
        )
        .unwrap()
        .keys()
        .clone()
    }
}

/// A fresh device authentication key (real key, OS random).
pub(super) fn new_key() -> DeviceAuthPublicKey {
    DeviceAuthKey::generate_for_tests()
        .unwrap()
        .public_key()
        .unwrap()
}

pub(super) fn device(id: u8) -> DeviceId {
    DeviceId::new(id).unwrap()
}

/// A set with each `(id, key)` listed.
pub(super) fn set_of(listed: &[(u8, &DeviceAuthPublicKey)]) -> DeviceSet {
    let mut set = DeviceSet::new();
    for (id, key) in listed {
        set.add(device(*id), **key).unwrap();
    }
    set
}

/// `set` with `key` revoked.
pub(super) fn revoking(mut set: DeviceSet, key: &DeviceAuthPublicKey) -> DeviceSet {
    set.revoke(key).unwrap();
    set
}

/// The same record with one bit of its `XEdDSA` signature flipped: still
/// canonical, no longer valid.
pub(super) fn with_bad_classical_signature(record: &[u8]) -> Vec<u8> {
    resigned(record, |classical, _| classical[0] ^= 1)
}

/// The same record with one bit of its ML-DSA-87 signature flipped.
pub(super) fn with_bad_post_quantum_signature(record: &[u8]) -> Vec<u8> {
    resigned(record, |_, post_quantum| post_quantum[0] ^= 1)
}

fn resigned(record: &[u8], tamper: impl FnOnce(&mut [u8], &mut [u8])) -> Vec<u8> {
    let signed = Signed::<DeviceList>::decode(record).unwrap();
    let mut classical = *signed.signature.classical();
    let mut post_quantum = Box::new(*signed.signature.post_quantum());
    tamper(&mut classical, post_quantum.as_mut_slice());
    Signed {
        fields: signed.fields,
        signature: RecordSignature::new(classical, post_quantum),
    }
    .encode()
    .unwrap()
}

/// The keys the node's `IdentityDoc` store would give, by account.
#[derive(Default)]
pub(super) struct KeyBook(Mutex<HashMap<[u8; ACCOUNT_ID_BYTES], AccountKeys>>);

impl KeyBook {
    pub(super) fn register(&self, account: &Account) {
        lock(&self.0).insert(account.account_id_bytes(), account.stored_keys());
    }
}

impl AccountKeyLookup for KeyBook {
    fn account_keys(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        _slot: &mut Slot<'_>,
    ) -> Result<Option<AccountKeys>, RecordStoreError> {
        Ok(lock(&self.0).get(account_id).cloned())
    }
}

/// The bundle store as the purge port sees it: records each call and deletes
/// the device's rows of a `fake_bundles` table through the open transaction.
#[derive(Default)]
pub(super) struct BundleSpy {
    calls: Mutex<Vec<(u8, [u8; 33])>>,
    fail: AtomicBool,
}

impl BundleSpy {
    /// The `(device id, key)` of every purge so far, in call order.
    pub(super) fn calls(&self) -> Vec<(u8, [u8; 33])> {
        lock(&self.calls).clone()
    }

    /// How many purges happened so far.
    pub(super) fn call_count(&self) -> usize {
        lock(&self.calls).len()
    }

    /// Makes the next purges fail, as a broken disk would.
    pub(super) fn fail_from_now_on(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }
}

impl DevicePurge for BundleSpy {
    fn purge(
        &self,
        scope: &PurgeScope<'_>,
        account_id: &AccountId,
        device_id: DeviceId,
        key: &DeviceAuthPublicKey,
    ) -> Result<(), RecordStoreError> {
        // The table of the stand-in is in the guarded file like the real ones, so
        // its purge is a helper too.
        delete_guard::with_deletes(scope.connection(), || {
            scope.connection().execute(
                "DELETE FROM fake_bundles WHERE account = ?1 AND device_id = ?2 AND writer = ?3",
                params![
                    account_id.as_bytes().as_slice(),
                    device_id.get(),
                    key.serialize().as_slice()
                ],
            )?;
            Ok(())
        })?;
        if self.fail.load(Ordering::SeqCst) {
            return Err(RecordStoreError::Collaborator("disk full".into()));
        }
        lock(&self.calls).push((device_id.get(), key.serialize()));
        Ok(())
    }
}

/// A store on a fresh database file with Alice's `IdentityDoc` known: in the
/// key book, and stored in the file, which the guard trigger of the
/// `device_lists` table requires.
pub(super) struct Fixture {
    pub(super) alice: Account,
    pub(super) store: SqliteDeviceListStore,
    pub(super) bundles: Arc<BundleSpy>,
    pub(super) keys: Arc<KeyBook>,
    pub(super) path: PathBuf,
    _directory: tempfile::TempDir,
}

impl Fixture {
    pub(super) fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("directory.db");
        let alice = Account::of(SEED_ALICE);
        let keys = Arc::new(KeyBook::default());
        keys.register(&alice);
        let bundles = Arc::new(BundleSpy::default());
        let store = open(&path, &keys, &bundles);
        store_the_identity_doc(&path, &alice);
        raw(&path)
            .execute_batch(
                "CREATE TABLE fake_bundles (account BLOB, device_id INTEGER, writer BLOB);",
            )
            .unwrap();
        Self {
            alice,
            store,
            bundles,
            keys,
            path,
            _directory: directory,
        }
    }

    /// Another handle on the same file, sharing the key book and the spy
    /// (the node restarted, or a second process).
    pub(super) fn another_handle(&self) -> SqliteDeviceListStore {
        open(&self.path, &self.keys, &self.bundles)
    }

    /// Publishes a record and returns the answer.
    pub(super) fn publish(&self, record: &[u8]) -> PublishOutcome {
        self.store.publish(record).unwrap()
    }

    /// Publishes a record that must be accepted (setup of a test).
    pub(super) fn accept(&self, record: &[u8]) {
        assert!(
            matches!(self.publish(record), PublishOutcome::Accepted { .. }),
            "setup list was not accepted"
        );
    }

    /// The version of the stored list.
    pub(super) fn floor(&self) -> Option<u64> {
        self.store
            .join(&self.alice.account_id_bytes())
            .unwrap()
            .map(|join| join.version())
    }

    /// The bytes served for Alice.
    pub(super) fn served(&self) -> Option<Vec<u8>> {
        self.store.fetch(&self.alice.account_id_bytes()).unwrap()
    }

    /// Whether `key` may write the bundle of `id` on this node now.
    pub(super) fn is_active(&self, id: u8, key: &DeviceAuthPublicKey) -> bool {
        self.store
            .active_device(&self.alice.account_id_bytes(), device(id))
            .unwrap()
            .is_some_and(|holder| holder.key() == key)
    }

    /// Puts a bundle row of `writer` under `id` in the fake bundle table.
    pub(super) fn seed_bundle(&self, id: u8, writer: &DeviceAuthPublicKey) {
        raw(&self.path)
            .execute(
                "INSERT INTO fake_bundles (account, device_id, writer) VALUES (?1, ?2, ?3)",
                params![
                    self.alice.account_id_bytes().as_slice(),
                    id,
                    writer.serialize().as_slice()
                ],
            )
            .unwrap();
    }

    /// The device ids that still have a bundle row.
    pub(super) fn bundle_ids(&self) -> Vec<u8> {
        let connection = raw(&self.path);
        let mut statement = connection
            .prepare("SELECT device_id FROM fake_bundles ORDER BY device_id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The stored join of Alice, as bytes.
    pub(super) fn join_state(&self) -> Vec<u8> {
        raw(&self.path)
            .query_row("SELECT join_state FROM device_lists", [], |row| row.get(0))
            .unwrap()
    }

    /// Overwrites the stored join of Alice: damage the row.
    pub(super) fn set_join_state(&self, bytes: &[u8]) {
        raw(&self.path)
            .execute("UPDATE device_lists SET join_state = ?1", [bytes])
            .unwrap();
    }

    /// Overwrites the stored list bytes of Alice: damage the row.
    pub(super) fn set_record(&self, bytes: &[u8]) {
        raw(&self.path)
            .execute("UPDATE device_lists SET record = ?1", [bytes])
            .unwrap();
    }

    /// Raises the ratchet of Alice's row to `format`, as a valid `.v2` list
    /// would.
    pub(super) fn ratchet_to(&self, format: u8) {
        raw(&self.path)
            .execute("UPDATE device_lists SET format = ?1", [format])
            .unwrap();
    }
}

/// Devices: `first` at id 1, K at id 2, J at id 3.
pub(super) struct Devices {
    pub(super) first: DeviceAuthPublicKey,
    pub(super) k: DeviceAuthPublicKey,
    pub(super) j: DeviceAuthPublicKey,
}

impl Devices {
    pub(super) fn new() -> Self {
        Self {
            first: new_key(),
            k: new_key(),
            j: new_key(),
        }
    }

    pub(super) fn all_listed(&self) -> DeviceSet {
        set_of(&[(1, &self.first), (2, &self.k), (3, &self.j)])
    }

    /// v4: revokes K, lists J.
    pub(super) fn v4(&self) -> DeviceSet {
        revoking(self.all_listed(), &self.k)
    }

    /// v6: lists K, revokes J.
    pub(super) fn v6(&self) -> DeviceSet {
        revoking(self.all_listed(), &self.j)
    }
}

/// The node holds v1 with every device and a bundle for K and J.
pub(super) fn node_with_bundles(devices: &Devices) -> Fixture {
    let node = Fixture::new();
    node.accept(&node.alice.device_list(1, &devices.all_listed()));
    node.seed_bundle(2, &devices.k);
    node.seed_bundle(3, &devices.j);
    node
}

/// The two lists a node learns a tombstone from without taking the list:
/// one at or below its floor (`Stale`), one beside it that would bring a
/// revoked key back (`Conflict`).
#[derive(Clone, Copy, Debug)]
pub(super) enum Teacher {
    Stale,
    Conflict,
}

/// A node, the list `Teacher` offers it, and what the node answers.
pub(super) struct Lesson {
    pub(super) node: Fixture,
    /// The signed list on offer: it revokes `revoked` and adds nothing.
    pub(super) list: Vec<u8>,
    pub(super) outcome: PublishOutcome,
    /// The version the node holds.
    pub(super) held: u64,
    /// The id and key the list teaches the node to revoke.
    pub(super) revoked: (u8, DeviceAuthPublicKey),
    /// A key the node holds active, whatever the list says.
    pub(super) kept: (u8, DeviceAuthPublicKey),
    listing: DeviceSet,
    version: u64,
}

impl Lesson {
    /// `Stale`: the node holds v6 with `first` and K active and a bundle of
    /// K; v4 revokes K and leaves `first` out. `Conflict`: the node holds v4
    /// (K revoked) and a bundle of J; v6 lists K and revokes J.
    pub(super) fn of(teacher: Teacher) -> Self {
        match teacher {
            Teacher::Stale => {
                let (first, k) = (new_key(), new_key());
                let node = Fixture::new();
                node.accept(&node.alice.device_list(6, &set_of(&[(1, &first), (2, &k)])));
                node.seed_bundle(2, &k);
                let listing = revoking(set_of(&[(2, &k)]), &k);
                Self {
                    list: node.alice.device_list(4, &listing),
                    node,
                    outcome: PublishOutcome::Stale { current: 6 },
                    held: 6,
                    revoked: (2, k),
                    kept: (1, first),
                    listing,
                    version: 4,
                }
            }
            Teacher::Conflict => {
                let devices = Devices::new();
                let node = node_with_bundles(&devices);
                node.accept(&node.alice.device_list(4, &devices.v4()));
                Self {
                    list: node.alice.device_list(6, &devices.v6()),
                    node,
                    outcome: PublishOutcome::Conflict,
                    held: 4,
                    revoked: (3, devices.j),
                    kept: (1, devices.first),
                    listing: devices.v6(),
                    version: 6,
                }
            }
        }
    }

    /// The offered list with a listed key it has no tombstone for (`added`,
    /// id 9) and a revoked key the node never saw (`unknown`, id 8).
    pub(super) fn with_extras(
        &self,
        added: &DeviceAuthPublicKey,
        unknown: &DeviceAuthPublicKey,
    ) -> Vec<u8> {
        let mut listing = self.listing.clone();
        listing.add(device(9), *added).unwrap();
        listing.add(device(8), *unknown).unwrap();
        listing.revoke(unknown).unwrap();
        self.node.alice.device_list(self.version, &listing)
    }

    /// How many times the purge port was asked to purge the revoked key.
    pub(super) fn purges_of_the_revoked_key(&self) -> usize {
        let (id, key) = &self.revoked;
        let purged = (*id, key.serialize());
        self.node
            .bundles
            .calls()
            .iter()
            .filter(|call| **call == purged)
            .count()
    }
}

/// Stores `account`'s first `IdentityDoc` in the file at `path`, as the node's
/// `IdentityDoc` store does.
fn store_the_identity_doc(path: &std::path::Path, account: &Account) {
    let docs = SqliteIdentityDocStore::open(
        path,
        crate::records::verification_gate::roomy_gate_for_tests(),
    )
    .unwrap();
    let doc = account.signer().identity_doc(1, Vec::new(), None).unwrap();
    assert!(matches!(
        docs.publish(&doc).unwrap(),
        RecordPublishOutcome::Accepted { version: 1 }
    ));
}

fn open(
    path: &std::path::Path,
    keys: &Arc<KeyBook>,
    bundles: &Arc<BundleSpy>,
) -> SqliteDeviceListStore {
    SqliteDeviceListStore::open(
        path,
        keys.clone(),
        bundles.clone(),
        crate::records::verification_gate::roomy_gate_for_tests(),
    )
    .unwrap()
}

fn raw(path: &std::path::Path) -> Connection {
    let connection = Connection::open(path).unwrap();
    connection
        .busy_timeout(std::time::Duration::from_secs(5))
        .unwrap();
    connection
}
