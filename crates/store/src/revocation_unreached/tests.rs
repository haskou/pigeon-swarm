// SPDX-License-Identifier: AGPL-3.0-only
//! The record of the networks without the newest revocation: its bytes, and its calls on a real
//! `SQLCipher` file.

use std::collections::BTreeSet;

use pigeon_proto::identity_records::{MAX_NETWORK_ID_BYTES, MAX_NETWORKS, NetworkId};

use super::{
    MAX_UNREACHED, RECORD_NAME, UnreachedError, add_in, clear_in, decode, encode, end_in, load,
    load_in,
};
use crate::{database::Database, error::StoreError, test_fixture::real_keys};

/// `[1, 2, 1, "a", 2, "bc"]`: the networks `a` and `bc`.
const TWO_NETWORKS: &[u8] = &[1, 2, 1, b'a', 2, b'b', b'c'];

struct Store {
    database: Database,
    _folder: tempfile::TempDir,
}

impl Store {
    fn new() -> Self {
        let folder = tempfile::tempdir().unwrap();
        let (_, key, _) = real_keys("unreached networks test password");
        let database = Database::create_for_tests(&folder.path().join("profile.db"), &key).unwrap();
        Self {
            database,
            _folder: folder,
        }
    }

    fn holding(record: &[u8]) -> Self {
        let store = Self::new();
        store.database.put(RECORD_NAME, record).unwrap();
        store
    }

    fn add(&self, account: &BTreeSet<NetworkId>) -> Result<(), UnreachedError> {
        self.database
            .transaction(|transaction| add_in(transaction, account))
    }

    fn end(&self, network: &[u8]) -> Result<bool, UnreachedError> {
        let network = NetworkId::new(network.to_vec()).unwrap();
        self.database
            .transaction(|transaction| end_in(transaction, &network))
    }

    fn record(&self) -> Option<Vec<u8>> {
        let stored = self.database.get(RECORD_NAME).unwrap();
        stored.map(|record| record.to_vec())
    }
}

fn networks<Id: AsRef<[u8]>>(ids: impl IntoIterator<Item = Id>) -> BTreeSet<NetworkId> {
    ids.into_iter()
        .map(|id| NetworkId::new(id.as_ref().to_vec()).unwrap())
        .collect()
}

/// `count` ids of two bytes, all above `first`.
fn numbered(first: u8, count: usize) -> BTreeSet<NetworkId> {
    networks((0..count).map(|index| [first, u8::try_from(index).unwrap()]))
}

#[test]
fn the_networks_are_written_ascending_with_their_count_and_lengths() {
    let store = Store::new();
    store.add(&networks([&b"bc"[..], b"a"])).unwrap();

    assert_eq!(store.record().unwrap(), TWO_NETWORKS);
    assert_eq!(load(&store.database).unwrap(), networks([&b"a"[..], b"bc"]));
}

#[test]
fn an_id_of_the_longest_length_is_read_back() {
    let longest = networks([[9; MAX_NETWORK_ID_BYTES]]);
    let record = encode(&longest);
    assert_eq!(record.len(), 3 + MAX_NETWORK_ID_BYTES);
    assert_eq!(decode(&record).unwrap(), longest);
}

#[test]
fn every_other_form_is_refused_and_stays_as_it_is() {
    let mut over = encode(&numbered(1, MAX_UNREACHED));
    over[1] += 1;
    over.extend([2, 2, 0]);
    let malformed: [(&str, &[u8]); 12] = [
        ("no byte", &[]),
        ("another format", &[2, 1, 1, b'a']),
        ("no count", &[1]),
        ("a count of zero", &[1, 0]),
        ("one more than the most", &over),
        ("a count above the entries", &[1, 2, 1, b'a']),
        ("a count below the entries", &[1, 1, 1, b'a', 1, b'b']),
        ("an empty id", &[1, 1, 0]),
        ("an id cut short", &[1, 1, 2, b'a']),
        ("a byte after the last", &[1, 1, 1, b'a', 0]),
        ("descending ids", &[1, 2, 1, b'b', 1, b'a']),
        ("one id twice", &[1, 2, 1, b'a', 1, b'a']),
    ];
    for (name, record) in malformed {
        let store = Store::holding(record);
        assert_eq!(
            load(&store.database),
            Err(UnreachedError::Malformed),
            "{name}"
        );
        let read = store.database.transaction(load_in);
        assert_eq!(read, Err(UnreachedError::Malformed), "{name}");
        let added = store.add(&networks([b"new"]));
        assert_eq!(added, Err(UnreachedError::Malformed), "{name}");
        assert_eq!(store.end(b"a"), Err(UnreachedError::Malformed), "{name}");
        assert_eq!(store.record().unwrap(), record, "{name}");
    }
}

#[test]
fn a_document_with_every_network_and_the_public_one_fits() {
    let mut account = numbered(b'z', MAX_NETWORKS);
    account.extend(networks([b"public"]));
    let store = Store::new();
    store.add(&account).unwrap();

    assert_eq!(account.len(), 65);
    assert_eq!(load(&store.database).unwrap(), account);
}

#[test]
fn a_second_revocation_writes_the_union() {
    let store = Store::holding(TWO_NETWORKS);
    store.add(&networks([b"b", b"a"])).unwrap();
    assert_eq!(
        load(&store.database).unwrap(),
        networks([&b"a"[..], b"b", b"bc"])
    );
}

#[test]
fn a_full_record_keeps_every_network_of_the_account_and_never_fails() {
    let account = numbered(b'z', MAX_UNREACHED - 1);
    let store = Store::holding(TWO_NETWORKS);
    store.add(&account).unwrap();

    let held = load(&store.database).unwrap();
    assert_eq!(held.len(), MAX_UNREACHED);
    assert!(held.is_superset(&account));
}

#[test]
fn a_network_ends_alone_and_the_last_one_takes_the_record_with_it() {
    let store = Store::holding(TWO_NETWORKS);
    assert_eq!(store.end(b"b"), Ok(false), "not in the record");
    assert_eq!(store.record().unwrap(), TWO_NETWORKS);

    assert_eq!(store.end(b"a"), Ok(true));
    assert_eq!(load(&store.database).unwrap(), networks([b"bc"]));
    assert_eq!(store.end(b"bc"), Ok(true));
    assert_eq!(store.record(), None);
    assert!(load(&store.database).unwrap().is_empty());
}

#[test]
fn a_step_that_fails_after_the_write_leaves_the_record_as_it_was() {
    let store = Store::holding(TWO_NETWORKS);
    let outcome: Result<(), UnreachedError> = store.database.transaction(|transaction| {
        add_in(transaction, &networks([b"d"]))?;
        assert_eq!(load_in(transaction)?.len(), 3, "the transaction sees it");
        Err(UnreachedError::Changed)
    });
    assert_eq!(outcome, Err(UnreachedError::Changed));
    assert_eq!(store.record().unwrap(), TWO_NETWORKS);
}

#[test]
fn a_removed_device_deletes_the_record_even_a_malformed_one() {
    for record in [TWO_NETWORKS, &[2]] {
        let store = Store::holding(record);
        let cleared: Result<(), StoreError> = store.database.transaction(clear_in);
        assert_eq!(cleared, Ok(()));
        assert_eq!(store.record(), None);
    }
}
