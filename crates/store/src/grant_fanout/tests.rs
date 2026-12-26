// SPDX-License-Identifier: AGPL-3.0-only
//! The fan-out records of a device on a real `SQLCipher` file with a real
//! key (spec section 3.8.10): the layout byte by byte, the strict read, the
//! compare-and-swap of a mark and the delete that never touches a damaged value.

use pigeon_proto::identity_records::NetworkId;

use super::{
    DoneEntry, FanoutRecord, MAX_DONE_ENTRIES, NAME_PREFIX, add_pending_in, finish, is_stored_in,
    list, load, mark_done_in, rearm_device_in, rearm_in, record_name,
};
use crate::{
    database::Database,
    error::{ContactError, StoreError},
    test_fixture::real_keys,
};

/// A database created with a real key of the chain, on a file that lives as long
/// as the value.
struct Profile {
    _directory: tempfile::TempDir,
    database: Database,
}

impl Profile {
    fn new() -> Self {
        let (_, database_key, _) = real_keys("grant fan-out test password");
        let directory = tempfile::tempdir().unwrap();
        let database =
            Database::create(&directory.path().join("profile.db"), &database_key).unwrap();
        Self {
            _directory: directory,
            database,
        }
    }

    /// Adds the empty record of `account`, in a transaction of its own.
    fn add(&self, account: [u8; 32]) -> Result<(), StoreError> {
        self.database
            .transaction(|transaction| add_pending_in(transaction, &account))
    }

    /// Arms `account` for the network `name`, in a transaction of its own.
    fn rearm(&self, account: [u8; 32], name: &[u8]) -> Result<(), StoreError> {
        self.database
            .transaction(|transaction| rearm_in(transaction, &account, &network(name)))
    }

    /// Arms the device and network of `entry`, in a transaction of its own; `others` are done in a
    /// new record.
    fn rearm_device(&self, entry: &DoneEntry, others: Vec<DoneEntry>) -> Result<(), StoreError> {
        self.database
            .transaction(|transaction| rearm_device_in(transaction, &ACCOUNT, entry, others))
    }

    /// The bytes stored for `account`.
    fn stored(&self, account: [u8; 32]) -> Option<Vec<u8>> {
        self.database
            .get(&record_name(&account))
            .unwrap()
            .map(|bytes| bytes.to_vec())
    }

    /// Stores `value` under the name of `account`, with no check, the way a
    /// damaged file would hold it.
    fn plant(&self, account: [u8; 32], value: &[u8]) {
        self.database.put(&record_name(&account), value).unwrap();
    }

    /// The one record of `account`, which must be listed canonically.
    fn record(&self, account: [u8; 32]) -> FanoutRecord {
        list(&self.database)
            .unwrap()
            .records
            .into_iter()
            .find(|record| *record.account() == account)
            .expect("the record is listed")
    }
}

const ACCOUNT: [u8; 32] = [0x11; 32];

fn network(name: &[u8]) -> NetworkId {
    NetworkId::new(name.to_vec()).unwrap()
}

fn entry(key_byte: u8, name: &[u8]) -> DoneEntry {
    DoneEntry::new([key_byte; 32], network(name))
}

/// [`mark_done_in`] in a transaction of its own.
fn mark_done(
    database: &Database,
    record: &FanoutRecord,
    entry: DoneEntry,
    keep: impl Fn(&DoneEntry) -> bool,
) -> Result<FanoutRecord, StoreError> {
    database.transaction(|transaction| mark_done_in(transaction, record, entry, keep))
}

/// The bytes of a record written by hand: the format, the account, the stated
/// done count and the raw entries.
fn raw(format: u8, account: [u8; 32], count: u16, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![format];
    bytes.extend_from_slice(&account);
    bytes.extend_from_slice(&count.to_be_bytes());
    for encoded in entries {
        bytes.extend_from_slice(encoded);
    }
    bytes
}

/// The encoded bytes of an entry: the key hash, the length byte, the network.
fn encoded(key_byte: u8, name: &[u8]) -> Vec<u8> {
    let mut bytes = vec![key_byte; 32];
    bytes.push(u8::try_from(name.len()).unwrap());
    bytes.extend_from_slice(name);
    bytes
}

fn is_malformed(outcome: &Result<(), StoreError>) -> bool {
    matches!(
        outcome,
        Err(StoreError::Contact(ContactError::FanoutRecordMalformed))
    )
}

// S1, S7, S8: the empty record and the listing.

#[test]
fn a_pending_record_is_the_format_the_account_and_a_zero_done_count() {
    let profile = Profile::new();

    profile.add(ACCOUNT).unwrap();

    let stored = profile.stored(ACCOUNT).unwrap();
    assert_eq!(stored.len(), 35);
    assert_eq!(stored[0], 1);
    assert_eq!(stored[1..33], ACCOUNT);
    assert_eq!(stored[33..], [0, 0]);
    assert_eq!(
        profile.database.names_with_prefix(NAME_PREFIX).unwrap(),
        vec![format!("{NAME_PREFIX}{}", "11".repeat(32))],
        "one record under the lower-case hex name"
    );
}

#[test]
fn adding_a_pending_account_twice_changes_nothing() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let marked = profile.record(ACCOUNT).clone();
    let after_mark = mark_done(&profile.database, &marked, entry(1, b"public"), |_| true).unwrap();
    let stored_before = profile.stored(ACCOUNT).unwrap();

    profile.add(ACCOUNT).unwrap();

    assert_eq!(profile.stored(ACCOUNT).unwrap(), stored_before);
    assert!(after_mark.is_done(&[1; 32], &network(b"public")));
}

#[test]
fn the_listing_is_ascending_by_account_bytes() {
    let profile = Profile::new();
    for account in [[0x30; 32], [0x10; 32], [0x20; 32]] {
        profile.add(account).unwrap();
    }

    let listed = list(&profile.database).unwrap();

    let accounts: Vec<[u8; 32]> = listed
        .records
        .iter()
        .map(|record| *record.account())
        .collect();
    assert_eq!(accounts, vec![[0x10; 32], [0x20; 32], [0x30; 32]]);
    assert_eq!(listed.malformed, 0);
}

// S2: the name and the account.

#[test]
fn a_record_whose_account_is_not_its_name_is_refused_and_counted() {
    let profile = Profile::new();
    profile.plant(ACCOUNT, &raw(1, [0x12; 32], 0, &[]));

    let listed = list(&profile.database).unwrap();

    assert_eq!(listed.records.len(), 0);
    assert_eq!(listed.malformed, 1);
    assert!(is_malformed(&profile.add(ACCOUNT)), "never read as pending");
}

// S3: strictly ascending entries.

#[test]
fn a_repeated_or_unordered_done_entry_is_refused() {
    let profile = Profile::new();
    let low = encoded(1, b"public");
    let high = encoded(2, b"public");
    for entries in [
        vec![low.clone(), low.clone()],
        vec![high.clone(), low.clone()],
    ] {
        profile.plant(ACCOUNT, &raw(1, ACCOUNT, 2, &entries));
        assert_eq!(list(&profile.database).unwrap().malformed, 1);
    }
    // The control: the same two entries in ascending order read.
    profile.plant(ACCOUNT, &raw(1, ACCOUNT, 2, &[low, high]));
    let listed = list(&profile.database).unwrap();
    assert_eq!(listed.malformed, 0);
    assert!(listed.records[0].is_done(&[2; 32], &network(b"public")));
}

#[test]
fn entries_order_by_their_encoded_bytes_the_length_byte_first_after_the_hash() {
    // `b` (length 1) sorts before `aa` (length 2) by encoded bytes, the opposite
    // of the order of the bare network ids.
    let profile = Profile::new();
    let short = encoded(1, b"b");
    let long = encoded(1, b"aa");
    profile.plant(ACCOUNT, &raw(1, ACCOUNT, 2, &[short.clone(), long.clone()]));
    assert_eq!(list(&profile.database).unwrap().malformed, 0);

    profile.plant(ACCOUNT, &raw(1, ACCOUNT, 2, &[long, short]));
    assert_eq!(list(&profile.database).unwrap().malformed, 1);
}

// S4: the shapes of a value.

#[test]
fn a_value_that_is_not_exactly_a_record_is_refused() {
    let profile = Profile::new();
    let good = encoded(1, b"public");
    let mut trailing = raw(1, ACCOUNT, 1, std::slice::from_ref(&good));
    trailing.push(0);
    let cut_short = raw(1, ACCOUNT, 1, std::slice::from_ref(&good))[..60].to_vec();
    let cases = [
        ("trailing byte", trailing),
        ("cut short", cut_short),
        ("format 2", raw(2, ACCOUNT, 0, &[])),
        ("format 0", raw(0, ACCOUNT, 0, &[])),
        ("empty", Vec::new()),
        (
            "count above the entries",
            raw(1, ACCOUNT, 2, std::slice::from_ref(&good)),
        ),
        ("network length 0", raw(1, ACCOUNT, 1, &[encoded(1, b"")])),
    ];
    for (name, value) in cases {
        profile.plant(ACCOUNT, &value);
        assert_eq!(list(&profile.database).unwrap().malformed, 1, "{name}");
    }
}

#[test]
fn the_done_count_is_bounded_at_the_device_ids_times_the_networks() {
    assert_eq!(MAX_DONE_ENTRIES, 127 * 64);
    let profile = Profile::new();
    // Distinct, strictly ascending entries: two key bytes make the hash.
    let entries_of = |count: usize| -> Vec<Vec<u8>> {
        (0..count)
            .map(|index| {
                let mut bytes = vec![0_u8; 32];
                bytes[30..].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
                bytes.extend_from_slice(&[1, b'p']);
                bytes
            })
            .collect()
    };
    let at_bound = entries_of(MAX_DONE_ENTRIES);
    profile.plant(
        ACCOUNT,
        &raw(
            1,
            ACCOUNT,
            u16::try_from(MAX_DONE_ENTRIES).unwrap(),
            &at_bound,
        ),
    );
    assert_eq!(
        list(&profile.database).unwrap().malformed,
        0,
        "at the bound"
    );

    let over = entries_of(MAX_DONE_ENTRIES + 1);
    profile.plant(
        ACCOUNT,
        &raw(
            1,
            ACCOUNT,
            u16::try_from(MAX_DONE_ENTRIES + 1).unwrap(),
            &over,
        ),
    );
    assert_eq!(list(&profile.database).unwrap().malformed, 1, "one above");
}

// S5: the compare-and-swap.

#[test]
fn a_mark_against_a_record_that_moved_is_refused_and_writes_nothing() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let read = profile.record(ACCOUNT);
    // Another handle marks first.
    mark_done(&profile.database, &read, entry(1, b"public"), |_| true).unwrap();
    let after_the_other = profile.stored(ACCOUNT).unwrap();

    let lost = mark_done(&profile.database, &read, entry(2, b"public"), |_| true);

    assert_eq!(lost, Err(StoreError::Contact(ContactError::FanoutChanged)));
    assert_eq!(profile.stored(ACCOUNT).unwrap(), after_the_other);
}

#[test]
fn a_mark_keeps_only_the_entries_the_caller_still_wants() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let first = mark_done(
        &profile.database,
        &profile.record(ACCOUNT),
        entry(1, b"public"),
        |_| true,
    )
    .unwrap();
    let second = mark_done(&profile.database, &first, entry(2, b"public"), |_| true).unwrap();
    assert!(second.is_done(&[1; 32], &network(b"public")));

    // Device 1 left the list: the next mark drops its entry.
    let third = mark_done(&profile.database, &second, entry(3, b"public"), |held| {
        *held.key_hash() != [1; 32]
    })
    .unwrap();

    assert!(!third.is_done(&[1; 32], &network(b"public")));
    assert!(third.is_done(&[2; 32], &network(b"public")));
    assert!(third.is_done(&[3; 32], &network(b"public")));
    assert_eq!(
        profile.record(ACCOUNT),
        third,
        "what is stored is what returned"
    );
}

#[test]
fn marking_the_same_entry_again_leaves_one() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let once = mark_done(
        &profile.database,
        &profile.record(ACCOUNT),
        entry(1, b"public"),
        |_| true,
    )
    .unwrap();

    let twice = mark_done(&profile.database, &once, entry(1, b"public"), |_| true).unwrap();

    assert_eq!(twice, once);
}

// S6: a damaged value is never overwritten and never deleted.

#[test]
fn a_malformed_value_is_never_overwritten_by_a_mark_or_an_add() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let read = profile.record(ACCOUNT);
    profile.plant(ACCOUNT, &[7]);

    let marked = mark_done(&profile.database, &read, entry(1, b"public"), |_| true);
    let added = profile.add(ACCOUNT);

    assert_eq!(
        marked,
        Err(StoreError::Contact(ContactError::FanoutChanged))
    );
    assert!(is_malformed(&added));
    assert_eq!(profile.stored(ACCOUNT).unwrap(), vec![7]);
}

#[test]
fn a_malformed_value_is_never_deleted_and_stays_listed_as_pending() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let read = profile.record(ACCOUNT);
    profile.plant(ACCOUNT, &[7]);

    let finished = finish(&profile.database, &read);

    assert_eq!(
        finished,
        Err(StoreError::Contact(ContactError::FanoutChanged))
    );
    assert_eq!(profile.stored(ACCOUNT).unwrap(), vec![7]);
    assert_eq!(list(&profile.database).unwrap().malformed, 1);
}

#[test]
fn finishing_a_record_deletes_it_and_a_second_finish_is_refused() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let read = profile.record(ACCOUNT);

    finish(&profile.database, &read).unwrap();

    assert!(profile.stored(ACCOUNT).is_none());
    assert_eq!(
        finish(&profile.database, &read),
        Err(StoreError::Contact(ContactError::FanoutChanged))
    );
}

#[test]
fn a_record_that_moved_is_not_deleted() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let read = profile.record(ACCOUNT);
    mark_done(&profile.database, &read, entry(1, b"public"), |_| true).unwrap();

    let finished = finish(&profile.database, &read);

    assert_eq!(
        finished,
        Err(StoreError::Contact(ContactError::FanoutChanged))
    );
    assert!(profile.stored(ACCOUNT).is_some());
}

#[test]
fn a_record_that_would_pass_the_bound_is_not_written() {
    let profile = Profile::new();
    profile.add(ACCOUNT).unwrap();
    let mut record = profile.record(ACCOUNT);
    for index in 0..MAX_DONE_ENTRIES {
        let mut hash = [0_u8; 32];
        hash[30..].copy_from_slice(&u16::try_from(index).unwrap().to_be_bytes());
        record = record.with_done(DoneEntry::new(hash, network(b"p")), |_| true);
    }
    assert_eq!(record.done.len(), MAX_DONE_ENTRIES);

    let over = record.with_done(entry(0xff, b"p"), |_| true);

    assert!(is_malformed(&over.encode().map(drop)));
}

// The record is armed again when the grant of a network changes.

#[test]
fn a_record_is_read_as_it_is_stored_now() {
    let profile = Profile::new();
    let read = || load(&profile.database, &ACCOUNT);
    assert_eq!(read().unwrap(), None);

    profile.plant(ACCOUNT, &raw(1, ACCOUNT, 1, &[encoded(1, b"home")]));
    let listed = list(&profile.database).unwrap().records.remove(0);
    assert_eq!(read().unwrap(), Some(listed));

    profile.plant(ACCOUNT, &raw(9, ACCOUNT, 0, &[]));
    assert!(matches!(
        read(),
        Err(StoreError::Contact(ContactError::FanoutRecordMalformed))
    ));
}

#[test]
fn arming_an_account_with_no_record_writes_the_empty_one() {
    let profile = Profile::new();
    assert_eq!(profile.stored(ACCOUNT), None);

    profile.rearm(ACCOUNT, b"public").unwrap();

    assert_eq!(profile.stored(ACCOUNT), Some(raw(1, ACCOUNT, 0, &[])));
}

#[test]
fn arming_a_record_drops_the_done_entries_of_that_network_only() {
    let profile = Profile::new();
    let done = [
        encoded(1, b"home"),
        encoded(1, b"public"),
        encoded(2, b"public"),
        encoded(3, b"home"),
    ];
    profile.plant(ACCOUNT, &raw(1, ACCOUNT, 4, &done));

    profile.rearm(ACCOUNT, b"public").unwrap();

    let left = [encoded(1, b"home"), encoded(3, b"home")];
    assert_eq!(profile.stored(ACCOUNT), Some(raw(1, ACCOUNT, 2, &left)));
}

#[test]
fn arming_replaces_a_damaged_record() {
    let profile = Profile::new();
    let other_account = raw(1, [0x22; 32], 0, &[]);
    for damaged in [vec![], vec![7], raw(9, ACCOUNT, 0, &[]), other_account] {
        profile.plant(ACCOUNT, &damaged);
        assert_eq!(list(&profile.database).unwrap().malformed, 1, "{damaged:?}");

        profile.rearm(ACCOUNT, b"public").unwrap();

        assert_eq!(profile.stored(ACCOUNT), Some(raw(1, ACCOUNT, 0, &[])));
        assert_eq!(list(&profile.database).unwrap().malformed, 0, "{damaged:?}");
    }
}

#[test]
fn an_account_has_a_stored_record_also_when_its_value_does_not_read() {
    let profile = Profile::new();
    let is_stored = || {
        profile
            .database
            .transaction(|transaction| is_stored_in(transaction, &ACCOUNT))
    };
    profile.add([0x22; 32]).unwrap();
    assert_eq!(is_stored(), Ok(false), "only another account has one");

    profile.plant(ACCOUNT, &[7]);
    assert_eq!(is_stored(), Ok(true), "a damaged one");

    profile.rearm(ACCOUNT, b"public").unwrap();
    assert_eq!(is_stored(), Ok(true));
}

#[test]
fn arming_a_device_drops_its_entry_of_that_network_and_no_other() {
    let profile = Profile::new();
    let entries = [
        encoded(1, b"private"),
        encoded(1, b"public"),
        encoded(2, b"public"),
    ];
    let record = |kept: &[usize]| {
        let kept: Vec<Vec<u8>> = kept.iter().map(|&at| entries[at].clone()).collect();
        raw(1, ACCOUNT, u16::try_from(kept.len()).unwrap(), &kept)
    };
    // Ordered by the hash, then by the length byte: "public" before "private".
    profile.plant(ACCOUNT, &record(&[1, 0, 2]));

    let others = vec![entry(9, b"public")];
    profile.rearm_device(&entry(1, b"public"), others).unwrap();

    assert_eq!(profile.stored(ACCOUNT), Some(record(&[0, 2])));
    // A device that is still to be told stays so.
    profile
        .rearm_device(&entry(1, b"public"), Vec::new())
        .unwrap();
    assert_eq!(profile.stored(ACCOUNT), Some(record(&[0, 2])));
}

#[test]
fn arming_a_device_of_an_account_that_was_told_leaves_its_other_devices_told() {
    let profile = Profile::new();
    let device = entry(2, b"public");
    let others = vec![
        entry(3, b"public"),
        entry(1, b"public"),
        device.clone(),
        entry(1, b"public"),
    ];

    profile.rearm_device(&device, others).unwrap();

    let told = [encoded(1, b"public"), encoded(3, b"public")];
    assert_eq!(profile.stored(ACCOUNT), Some(raw(1, ACCOUNT, 2, &told)));
}

#[test]
fn arming_a_device_replaces_a_damaged_record_by_the_empty_one() {
    let profile = Profile::new();
    profile.plant(ACCOUNT, &[1, 2, 3]);

    let others = vec![entry(3, b"public")];
    profile.rearm_device(&entry(2, b"public"), others).unwrap();

    assert_eq!(profile.stored(ACCOUNT), Some(raw(1, ACCOUNT, 0, &[])));
}

#[test]
fn arming_a_device_beside_more_others_than_a_record_holds_writes_nothing() {
    let profile = Profile::new();
    let others: Vec<DoneEntry> = (0..=MAX_DONE_ENTRIES)
        .map(|number| {
            let mut hash = [0; 32];
            hash[..8].copy_from_slice(&u64::try_from(number).unwrap().to_be_bytes());
            DoneEntry::new(hash, network(b"public"))
        })
        .collect();

    let refused = profile.rearm_device(&entry(9, b"public"), others);

    assert!(is_malformed(&refused), "{refused:?}");
    assert_eq!(profile.stored(ACCOUNT), None);
}
