// SPDX-License-Identifier: AGPL-3.0-only
//! The helpers the modules of the contacts tests share: the real profile, the seeds and the contact builders.

use crate::shared;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::local_protection::database_key::{WrappedDatabaseKey, open_database_key};
use pigeon_crypto::seed::Seed;
use pigeon_store::contacts::{ContactRecord, RevokedKey, SignedRecord, load};
use pigeon_store::database::Database;
use std::path::{Path, PathBuf};

pub(crate) const ALICE_SEED: &[u8] =
    b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
pub(crate) const BOB_SEED: &[u8] =
    b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";

/// A profile database on disk with its keys, so it can be reopened.
pub(crate) struct Profile {
    pub(crate) _directory: tempfile::TempDir,
    pub(crate) path: PathBuf,
    pub(crate) root_key: RootKey,
    pub(crate) wrapped: WrappedDatabaseKey,
    pub(crate) database: Database,
}

impl Profile {
    pub(crate) fn new() -> Self {
        let (root_key, database_key, wrapped) = shared::real_keys("contacts test password");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
        Self {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        }
    }

    /// A second handle on the same file, as another process has it.
    pub(crate) fn second_handle(&self) -> Database {
        open(&self.path, &self.root_key, &self.wrapped)
    }

    /// Closes and reopens the database the way a restart does.
    pub(crate) fn restart(&mut self) {
        self.database = open(&self.path, &self.root_key, &self.wrapped);
    }
}

pub(crate) fn open(path: &Path, root_key: &RootKey, wrapped: &WrappedDatabaseKey) -> Database {
    let key = open_database_key(root_key, wrapped).unwrap();
    Database::open(path, &key).unwrap()
}

/// The account of `seed` and the ML-DSA-87 key a contact of it is pinned to,
/// from the product signer over its two keys.
pub(crate) fn account_of(seed: &[u8]) -> (AccountId, IdentityPqPublicKey) {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let keys = signer.keys();
    (*keys.account_id(), keys.identity_pq_public_key().clone())
}

pub(crate) fn signed(version: u64, bytes: &[u8]) -> SignedRecord {
    SignedRecord::new(version, bytes.to_vec()).unwrap()
}

pub(crate) fn contact(
    pin: &IdentityPqPublicKey,
    doc: (u64, &[u8]),
    list: (u64, &[u8]),
) -> ContactRecord {
    ContactRecord::new(pin.clone(), signed(doc.0, doc.1), signed(list.0, list.1))
}

pub(crate) fn stored(database: &Database, account_id: &AccountId) -> ContactRecord {
    load(database, account_id).unwrap().expect("a contact")
}

pub(crate) fn assert_holds(
    database: &Database,
    account_id: &AccountId,
    doc: (u64, &[u8]),
    list: (u64, &[u8]),
) {
    let held = stored(database, account_id);
    assert_eq!(held.identity_doc().version(), doc.0);
    assert_eq!(held.identity_doc().bytes(), doc.1);
    assert_eq!(held.device_list().version(), list.0);
    assert_eq!(held.device_list().bytes(), list.1);
}

/// The name of a contact record, as the store writes it.
pub(crate) fn record_name(account_id: &AccountId) -> String {
    let mut hex = String::new();
    for byte in account_id.as_bytes() {
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        hex.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0F)]));
    }
    format!("contact.v1.{hex}")
}

/// An edit of the bytes of a stored record.
pub(crate) type Edit = fn(&mut Vec<u8>);

pub(crate) fn edited(profile: &Profile, account_id: &AccountId, edit: impl FnOnce(&mut Vec<u8>)) {
    let name = record_name(account_id);
    let mut record = profile.database.get(&name).unwrap().unwrap().to_vec();
    edit(&mut record);
    profile.database.put(&name, &record).unwrap();
}

pub(crate) fn revoked_key(id: u8) -> RevokedKey {
    (
        DeviceId::new(id).unwrap(),
        DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap(),
    )
}

pub(crate) fn with_revoked(record: ContactRecord, keys: &[RevokedKey]) -> ContactRecord {
    checkpointed(record.with_revoked_keys(keys.to_vec()).unwrap())
}

/// `record` with no floor and the `added_at` 1 for every key it holds, the
/// checkpoint every record with a held key needs.
pub(crate) fn checkpointed(record: ContactRecord) -> ContactRecord {
    let guard = record
        .reload_guard()
        .map(|guard| guard.allowed().iter().chain(guard.pinned()));
    let added_at = record
        .revoked_keys()
        .iter()
        .chain(guard.into_iter().flatten())
        .map(|(_, key)| (*key, 1))
        .collect();
    record.with_checkpoint(0, 0, added_at).unwrap()
}

/// The format byte of the stored record.
pub(crate) fn stored_format(profile: &Profile, account_id: &AccountId) -> u8 {
    profile
        .database
        .get(&record_name(account_id))
        .unwrap()
        .unwrap()[0]
}
