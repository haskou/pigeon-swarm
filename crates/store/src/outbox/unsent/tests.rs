// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent rows only a unit test can plant, on a real `SQLCipher` profile: the exact layout of
//! a row, and the rows that are not canonical, which a read counts and never deletes.

use pigeon_crypto::hex;

use super::super::test_support::{Profile, account};
use super::*;
use crate::test_fixture::real_keys;

const PRESSED: u64 = 1_800_000_000_123;

const fn row(byte: u8) -> RowId {
    RowId::from_bytes([byte; 16])
}

fn store(database: &Database, byte: u8, text: &[u8]) {
    let new = NewUnsentText {
        id: row(byte),
        time_ms: PRESSED,
        network: b"net",
        text,
    };
    database
        .transaction(|transaction| {
            store_unsent_in(
                transaction,
                &OutboxSettings::default(),
                &account(),
                &new,
                None,
            )
        })
        .unwrap();
}

fn every_row(database: &Database) -> Vec<(String, Vec<u8>)> {
    unsent_names(database)
        .unwrap()
        .into_iter()
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

#[test]
fn a_stored_value_has_the_exact_layout() {
    let profile = Profile::new();
    store(&profile.database, 1, b"first");
    store(&profile.database, 2, "ñu".as_bytes());

    let value = profile
        .database
        .get(&unsent_name(&account(), 1, &row(2)))
        .unwrap()
        .unwrap();

    let mut expected = vec![1];
    expected.extend([2; 16]);
    expected.extend([0, 0, 0, 0, 0, 0, 0, 1]);
    expected.extend(PRESSED.to_be_bytes());
    expected.extend([3, b'n', b'e', b't']);
    expected.extend([0, 0, 0, 3]);
    expected.extend("ñu".as_bytes());
    assert_eq!(*value, expected);
}

/// The longest value is the bound of a read, byte for byte, and its buffer was never regrown, so no
/// second copy of the text was left behind.
#[test]
fn the_longest_text_in_the_longest_network_is_the_longest_value_and_reads_back() {
    let (network, text) = ([7; MAX_NETWORK_ID_BYTES], vec![b'x'; MAX_TEXT_BYTES]);
    let new = NewUnsentText {
        id: row(1),
        time_ms: PRESSED,
        network: &network,
        text: &text,
    };

    let value = encode(&new, 0).unwrap();

    let expected = (1 + 16 + 8 + 8) + (1 + network.len()) + (4 + text.len());
    assert_eq!((value.len(), value.capacity()), (expected, expected));
    assert_eq!(MAX_UNSENT_VALUE_BYTES, expected);
    let (read, sequence) = decode(&value).unwrap();
    assert_eq!(sequence, 0);
    assert_eq!((read.id(), read.time_ms()), (row(1), PRESSED));
    assert_eq!(read.network(), network);
    assert_eq!(*read.into_text(), text);
}

type Damage = fn(&mut Vec<u8>);

/// Where the length of the text starts, in a value whose network id has three bytes.
const TEXT_LENGTH_AT: usize = 1 + 16 + 8 + 8 + 1 + 3;

const DAMAGES: [(&str, Damage); 10] = [
    ("another format byte", |value| value[0] = 2),
    ("a trailing byte", |value| value.push(b'x')),
    ("a text cut short", |value| {
        value.pop();
    }),
    ("an id that differs from the name", |value| value[1] ^= 0xFF),
    ("a sequence that differs from the name", |value| {
        value[24] = 9;
    }),
    ("an empty network id", |value| {
        value[33] = 0;
        value.drain(34..37);
    }),
    ("an empty text", |value| {
        value.truncate(TEXT_LENGTH_AT);
        value.extend([0; 4]);
    }),
    ("a text that is not UTF-8", |value| {
        value[TEXT_LENGTH_AT + 4] = 0xFF;
    }),
    ("a value above the longest one", |value| {
        let length = u32::try_from(MAX_UNSENT_VALUE_BYTES).unwrap();
        value.truncate(TEXT_LENGTH_AT);
        value.extend(length.to_be_bytes());
        value.resize(TEXT_LENGTH_AT + 4 + MAX_UNSENT_VALUE_BYTES, b'x');
    }),
    ("an empty value", Vec::clear),
];

#[test]
fn a_damaged_row_between_two_sound_ones_is_counted_and_refused_to_a_send_and_no_read_changes_it() {
    for (what, damage) in DAMAGES {
        let (_, database_key, _) = real_keys("unsent text test password");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
        for (byte, text) in [(1, "first"), (2, "damaged"), (3, "third")] {
            store(&database, byte, text.as_bytes());
        }
        let name = unsent_name(&account(), 1, &row(2));
        let mut value = database.get(&name).unwrap().unwrap().to_vec();
        damage(&mut value);
        RawRecords::put(&database, &name, &value).unwrap();
        let before = std::fs::read(&path).unwrap();

        let read = unsent_of_account(&database, &account()).unwrap();

        let texts: Vec<_> = read
            .texts
            .into_iter()
            .map(|text| (text.id(), text.time_ms(), text.into_text().to_vec()))
            .collect();
        assert_eq!(
            texts,
            [
                (row(1), PRESSED, b"first".to_vec()),
                (row(3), PRESSED, b"third".to_vec())
            ],
            "{what}"
        );
        assert_eq!(read.unreadable, 1, "{what}");
        let to_send = unsent_of_claim(&database, account().as_bytes(), &row(2));
        assert!(
            matches!(
                to_send,
                Err(StoreError::Outbox(OutboxError::RecordMalformed))
            ),
            "{what}: the send refuses it"
        );
        let after = std::fs::read(&path).unwrap();
        assert!(after == before, "{what}: the file changed");
    }
}

#[test]
fn a_row_with_a_name_that_is_not_canonical_is_counted_and_goes_with_the_conversation() {
    let profile = Profile::new();
    store(&profile.database, 1, b"sound");
    let junk = format!("outbox.u.v1.{}.junk", hex::encode(account().as_bytes()));
    RawRecords::put(&profile.database, &junk, b"junk").unwrap();

    let read = unsent_of_account(&profile.database, &account()).unwrap();
    assert_eq!((read.texts.len(), read.unreadable), (1, 1));

    profile
        .database
        .transaction(|transaction| {
            history::delete_conversation(
                transaction,
                &account(),
                &OutboxSettings::default(),
                PRESSED / 1000,
            )
        })
        .unwrap();
    assert_eq!(every_row(&profile.database), []);
}

#[test]
fn a_text_after_the_largest_sequence_is_refused_and_nothing_is_written() {
    let profile = Profile::new();
    let last = unsent_name(&account(), u64::MAX, &row(1));
    RawRecords::put(&profile.database, &last, b"any").unwrap();
    let before = every_row(&profile.database);
    let new = NewUnsentText {
        id: row(2),
        time_ms: PRESSED,
        network: b"net",
        text: b"one more",
    };

    let refused = profile.database.transaction(|transaction| {
        store_unsent_in(
            transaction,
            &OutboxSettings::default(),
            &account(),
            &new,
            Some(&row(1)),
        )
    });

    assert_eq!(refused, Err(OutboxError::SequenceExhausted.into()));
    assert_eq!(every_row(&profile.database), before);
}
