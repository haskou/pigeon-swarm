// SPDX-License-Identifier: AGPL-3.0-only
//! The per-account list of seen base keys in a real database (Argon2id at the test cost): the
//! canonical form (`codec`), the room rule applied at the real caps (`room`), the reads it costs
//! (`cost`) and what the user's actions and the eviction of a request do to it (`transitions`).
//! The accounts are real, because the delete and the eviction read the stored contact; the base
//! keys are 33-byte values with the Curve25519 type byte, which this crate cannot make into a
//! `SeenBaseKey`.

use std::ops::RangeInclusive;

use pigeon_core::base_key_list::{AccountBaseKeyCap, BaseKeyListRead, base_key_room};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::seen_base_key::BASE_KEY_BYTES;

use super::{BaseKeyEntry, insert_listed_in, read_list_in};
use crate::contacts::{ContactRecord, SignedRecord};
use crate::database::{Database, RawRecords};
use crate::error::StoreError;

mod codec;
mod cost;
mod room;
mod transitions;

/// The cap of a profile.
const FULL: AccountBaseKeyCap = AccountBaseKeyCap::FULL;

/// One prekey pair of the receiver: signed prekey id, Kyber prekey id.
type Pair = (u32, u32);

/// The pair most entries of the tests name.
const PAIR: Pair = (7, 9);

/// An account with real keys and the contact record a first message of it writes.
struct Holder {
    account: AccountId,
    contact: ContactRecord,
}

impl Holder {
    /// The account of `seed`.
    fn of(seed: &Seed) -> Self {
        let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let keys = signer.keys();
        let document = signer.identity_doc(1, Vec::new(), None).unwrap();
        Self {
            account: *keys.account_id(),
            contact: ContactRecord::new(
                keys.account_id(),
                keys.identity_pq_public_key().clone(),
                SignedRecord::new(1, document).unwrap(),
                SignedRecord::new(1, b"list".to_vec()).unwrap(),
            ),
        }
    }

    /// The account as the bytes a list is named by.
    fn bytes(&self) -> [u8; 32] {
        *self.account.as_bytes()
    }
}

/// The base key of fill `fill` accepted with `pair`.
fn entry(pair: Pair, fill: u8) -> BaseKeyEntry {
    let mut base_key = [fill; BASE_KEY_BYTES];
    base_key[0] = 0x05;
    BaseKeyEntry::new_for_tests(pair.0, pair.1, base_key)
}

/// The entries of `pair` with the fills `fills`, ascending.
fn entries(pair: Pair, fills: RangeInclusive<u8>) -> Vec<BaseKeyEntry> {
    fills.map(|fill| entry(pair, fill)).collect()
}

/// The stored form of a list of `entries` in the order given, written out by hand from the
/// layout of ADR 0014 section 2.6.2: format `0x01`, the count byte, then each entry.
fn layout(entries: &[BaseKeyEntry]) -> Vec<u8> {
    let mut bytes = vec![0x01, u8::try_from(entries.len()).unwrap()];
    for entry in entries {
        bytes.extend_from_slice(&entry.signed_prekey_id().to_be_bytes());
        bytes.extend_from_slice(&entry.kyber_prekey_id().to_be_bytes());
        bytes.extend_from_slice(entry.base_key());
    }
    bytes
}

/// The name of the list of `holder`.
fn list_name(holder: &Holder) -> String {
    format!(
        "seen-base-key.list.v1.{}",
        hex::encode(holder.account.as_bytes())
    )
}

/// The name of the seen-base-key row of `entry`.
fn row_name(entry: &BaseKeyEntry) -> String {
    format!(
        "seen-base-key.v1.{:08x}.{:08x}.{}",
        entry.signed_prekey_id(),
        entry.kyber_prekey_id(),
        hex::encode(entry.base_key())
    )
}

/// Stores `bytes` as the list of `holder`, with no check.
fn plant_list(database: &Database, holder: &Holder, bytes: &[u8]) {
    database
        .transaction(|transaction| RawRecords::put(transaction, &list_name(holder), bytes))
        .unwrap();
}

/// Stores the seen-base-key rows of `entries`.
fn plant_rows(database: &Database, entries: &[BaseKeyEntry]) {
    database
        .transaction(|transaction| {
            entries
                .iter()
                .try_for_each(|entry| RawRecords::put(transaction, &row_name(entry), &[1]))
        })
        .unwrap();
}

/// The list of `holder` as `entries` with every row stored: what the commits of their first
/// messages leave.
fn plant_listed(database: &Database, holder: &Holder, entries: &[BaseKeyEntry]) {
    plant_list(database, holder, &layout(entries));
    plant_rows(database, entries);
}

/// The value stored under `name`, if any.
fn stored(database: &Database, name: &str) -> Option<Vec<u8>> {
    database.get(name).unwrap().map(|value| value.to_vec())
}

/// The read of the list of `holder` under the full cap, in a transaction of its own.
fn read(database: &Database, holder: &Holder) -> Result<BaseKeyListRead, StoreError> {
    database.transaction(|transaction| read_list_in(transaction, &holder.bytes(), FULL))
}

/// The room the rule decides on `decided`, applied with `key` in a transaction of its own.
fn apply(
    database: &Database,
    decided: BaseKeyListRead,
    key: &BaseKeyEntry,
) -> Result<(), StoreError> {
    let room = base_key_room(FULL, decided).expect("the list has room");
    database.transaction(|transaction| insert_listed_in(transaction, room, key))
}
