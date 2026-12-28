// SPDX-License-Identifier: AGPL-3.0-only
//! What the deletion of the rows of revoked keys costs and what it removes. The cost is the number
//! of calls a backend that logs them got between the begin and the commit; the rows are planted by
//! their names, written out here, so a damaged name can stand beside a canonical one.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};

use pigeon_core::outbox::MessageId;
use pigeon_core::outbox::settings::OutboxValues;
use pigeon_core::outbox::state::DeliveryState;
use pigeon_crypto::{hex, mothers};

use super::*;
use crate::database::conformance::recording::{Call, CallLog, Recording};
use crate::database::conformance::{MemoryStore, Planting};
use crate::database::{Database, RawRecords, Tables};
use crate::outbox::state_of_copy;

/// The time of the revocations, in unix seconds.
const NOW: u64 = 1_900_000_000;

/// The most revoked keys a list with one live device holds, and the most entries of a list.
const FULL_LIST: usize = 1_023;

/// The families that hold rows of a device key, in the order they are listed.
const FAMILIES: [&str; 5] = [
    "session.v1.",
    "grant.v1.",
    "outbox.p.v1.",
    "outbox.q.v1.",
    "outbox.s.v1.",
];

/// A database in memory whose backend logs every call, and the log.
fn logged_database() -> (Database, CallLog) {
    let (_, key, _) = crate::test_fixture::real_keys("revoked keys unit test password");
    let log = CallLog::default();
    let backend = Recording {
        inner: MemoryStore::new().handle(Tables::Create).unwrap(),
        log: Arc::clone(&log),
    };
    let database = Database::with_backend(Box::new(backend), &key, Tables::Create).unwrap();
    (database, log)
}

/// Two accounts: the one whose list revokes and another one.
fn accounts() -> (AccountId, AccountId) {
    (
        *mothers::account_keys_a().unwrap().account_id(),
        *mothers::account_keys_b().unwrap().account_id(),
    )
}

fn device_keys(count: usize) -> Vec<DeviceAuthPublicKey> {
    (0..count)
        .map(|_| mothers::device_auth_public_key())
        .collect()
}

/// The account and the key as every family writes them into a name, with no dot after the key.
fn address(account: &AccountId, key: &DeviceAuthPublicKey) -> String {
    format!(
        "{}.{}",
        hex::encode(account.as_bytes()),
        hex::encode(&key.device_address_hash())
    )
}

/// The names of the finished records.
fn finished(database: &Database) -> BTreeSet<String> {
    database
        .names_with_prefix("outbox.t.v1.")
        .unwrap()
        .into_iter()
        .collect()
}

/// Every row that is no finished record.
fn rows(database: &Database) -> BTreeMap<String, Vec<u8>> {
    database
        .names_with_prefix("")
        .unwrap()
        .into_iter()
        .filter(|name| !name.starts_with("outbox.t.v1."))
        .map(|name| {
            let value = database.get(&name).unwrap().unwrap().to_vec();
            (name, value)
        })
        .collect()
}

/// Stores a row under each of `names`, each with a value of its own.
fn plant(database: &Database, names: &[String]) {
    for name in names {
        RawRecords::put(database, name, format!("value of {name}").as_bytes()).unwrap();
    }
}

fn revoke_at(
    database: &Database,
    settings: &OutboxSettings,
    account: &AccountId,
    keys: &[DeviceAuthPublicKey],
) {
    database
        .transaction(|transaction| delete_rows_in(transaction, settings, account, keys, NOW))
        .unwrap();
}

/// The calls that the backend got between the begin and the commit of one revocation.
fn calls_of(
    database: &Database,
    log: &CallLog,
    account: &AccountId,
    keys: &[DeviceAuthPublicKey],
) -> Vec<Call> {
    log.lock().unwrap_or_else(PoisonError::into_inner).clear();
    revoke_at(database, &OutboxSettings::default(), account, keys);
    let calls = log.lock().unwrap_or_else(PoisonError::into_inner);
    let place = |operation| {
        calls
            .iter()
            .position(|(name, _)| *name == operation)
            .unwrap()
    };
    calls[place("begin") + 1..place("commit")].to_vec()
}

#[test]
fn a_list_of_any_length_costs_six_calls_when_the_account_holds_no_row() {
    let (database, log) = logged_database();
    let (account, _) = accounts();
    let keys = device_keys(FULL_LIST + 1);
    let mut expected: Vec<Call> = FAMILIES
        .iter()
        .map(|family| {
            let prefix = format!("{family}{}.", hex::encode(account.as_bytes()));
            ("names_with_prefix", prefix)
        })
        .collect();
    expected.push(("names_with_prefix", "outbox.t.v1.".to_owned()));

    for count in [FULL_LIST, 1, FULL_LIST + 1] {
        let calls = calls_of(&database, &log, &account, &keys[..count]);

        assert_eq!(calls.len(), 6, "{count} revoked keys");
        assert_eq!(calls, expected, "{count} revoked keys");
    }
}

#[test]
fn a_list_that_revokes_nothing_costs_no_call() {
    let (database, log) = logged_database();
    let (account, _) = accounts();
    // A row of the account shows that the answer does not come from an empty profile.
    let key = device_keys(1)[0];
    plant(
        &database,
        &[format!("session.v1.{}.1", address(&account, &key))],
    );

    assert_eq!(calls_of(&database, &log, &account, &[]), Vec::<Call>::new());
}

/// The name of one row of `key` in the family `prefix`, which has a canonical end where the family
/// writes finished records: the number `id` makes the message id of a copy.
fn row_name(prefix: &str, address: &str, id: u8) -> String {
    let id = id_text(id);
    let tail = match prefix {
        "outbox.p.v1." => format!("1.{:016x}.{id}", 7),
        "outbox.q.v1." => format!("1.{:016x}.c.{id}", 7),
        "outbox.s.v1." => format!("1.{id}"),
        _ => "1".to_owned(),
    };
    format!("{prefix}{address}.{tail}")
}

#[test]
fn a_revoked_key_costs_the_deletion_of_the_families_it_holds_a_row_in_and_nothing_else() {
    let (account, other) = accounts();
    let keys = device_keys(FULL_LIST);
    // A range deletion is 4 calls. A copy family lists the names of the key before it, and writes
    // the finished record of the copy in 4 more.
    for (prefix, [one, two]) in
        FAMILIES
            .into_iter()
            .zip([[10, 14], [10, 14], [15, 24], [15, 24], [15, 24]])
    {
        for (holders, expected) in [(1, one), (2, two)] {
            for with_other_rows in [false, true] {
                let (database, log) = logged_database();
                for (key, id) in keys[..holders].iter().zip(1..) {
                    plant(&database, &[row_name(prefix, &address(&account, key), id)]);
                }
                if with_other_rows {
                    for (key, id) in keys[..20].iter().zip(1..) {
                        let named = |family| row_name(family, &address(&other, key), id);
                        plant(&database, &FAMILIES.map(named));
                    }
                }

                let calls = calls_of(&database, &log, &account, &keys);

                assert_eq!(
                    calls.len(),
                    expected,
                    "{holders} keys with a row in {prefix}, rows of another account: \
                     {with_other_rows}"
                );
            }
        }
    }
}

#[test]
fn a_damaged_copy_name_costs_the_deletion_of_its_family_and_writes_no_record() {
    let (account, _) = accounts();
    let keys = device_keys(FULL_LIST);
    for prefix in &FAMILIES[2..] {
        let (database, log) = logged_database();
        let damaged = format!("{prefix}{}.no end", address(&account, &keys[0]));
        plant(&database, &[damaged]);

        let calls = calls_of(&database, &log, &account, &keys);

        assert_eq!(calls.len(), 11, "{prefix}");
        assert!(finished(&database).is_empty());
    }
}

#[test]
fn a_revoked_key_with_a_row_in_every_family_loses_them_all_at_the_sum_of_their_costs() {
    let (database, log) = logged_database();
    let (account, _) = accounts();
    let keys = device_keys(FULL_LIST);
    let before = rows(&database);
    let ids = [0, 0, 1, 2, 3];
    for (prefix, id) in FAMILIES.into_iter().zip(ids) {
        plant(
            &database,
            &[row_name(prefix, &address(&account, &keys[0]), id)],
        );
    }

    let calls = calls_of(&database, &log, &account, &keys);

    // 6, then 4 for the sessions, 4 for the grants and 9 for each family of copies.
    assert_eq!(calls.len(), 41);
    assert!(rows(&database) == before, "no row of the key is left");
    let ended: BTreeSet<String> = [1, 2, 3]
        .map(|id| {
            format!(
                "outbox.t.v1.{}.1.{}",
                address(&account, &keys[0]),
                id_text(id)
            )
        })
        .into();
    assert_eq!(finished(&database), ended);
}

/// What a family test plants: what follows the key in two canonical names, whose message ids, if
/// the family has them, are made of the given byte and the next one, and one tail that no writer
/// makes.
struct Family {
    prefix: &'static str,
    canonical: fn(u8) -> [String; 2],
    damaged: &'static str,
}

/// Plants the rows of `family` for two revoked keys, the second with a damaged name alone, and the
/// neighbours that must stay; revokes both keys and compares every row. Returns the database and
/// the address of the first key.
fn only_the_rows_of_the_revoked_keys_go(family: &Family) -> (Database, String) {
    let (database, _) = logged_database();
    let (account, other) = accounts();
    let [revoked, damaged_only, live]: [DeviceAuthPublicKey; 3] =
        device_keys(3).try_into().ok().unwrap();
    let prefix = family.prefix;
    let named = |account: &AccountId, key: &DeviceAuthPublicKey, tail: &str| {
        format!("{prefix}{}.{tail}", address(account, key))
    };
    let mut gone = vec![
        named(&account, &revoked, family.damaged),
        named(&account, &damaged_only, family.damaged),
    ];
    gone.extend((family.canonical)(1).map(|tail| named(&account, &revoked, &tail)));
    let mut kept = Vec::new();
    kept.extend((family.canonical)(3).map(|tail| named(&account, &live, &tail)));
    kept.extend((family.canonical)(5).map(|tail| named(&other, &revoked, &tail)));
    // `-` is the byte below the dot that ends the key or the account, `/` the one above it.
    let account_text = hex::encode(account.as_bytes());
    for beside in ["-", "/"] {
        kept.push(format!("{prefix}{}{beside}1", address(&account, &revoked)));
        kept.push(format!("{prefix}{account_text}{beside}1"));
    }
    plant(&database, &kept);
    let before = rows(&database);
    plant(&database, &gone);
    assert_eq!(rows(&database).len(), before.len() + gone.len());

    revoke_at(
        &database,
        &OutboxSettings::default(),
        &account,
        &[revoked, damaged_only],
    );

    assert!(
        rows(&database) == before,
        "{prefix}: the rows that are left"
    );
    (database, address(&account, &revoked))
}

/// A message id whose bytes are all `byte`, as the end of a name.
fn id_text(byte: u8) -> String {
    hex::encode(&[byte; 16])
}

/// Each copy of `family` with a canonical name ended as revoked, and no other record was written.
fn each_canonical_copy_ends_as_revoked(family: &Family) {
    let (database, revoked) = only_the_rows_of_the_revoked_keys_go(family);

    let expected: BTreeSet<String> = [("1", 1), ("12", 2)]
        .iter()
        .map(|(device, byte)| format!("outbox.t.v1.{revoked}.{device}.{}", id_text(*byte)))
        .collect();
    assert_eq!(finished(&database), expected);
    for byte in [1, 2] {
        assert_eq!(
            state_of_copy(&database, &MessageId::from_bytes([byte; 16])).unwrap(),
            Some(DeliveryState::Dropped(DropReason::Revoked))
        );
    }
}

#[test]
fn the_sessions_of_a_revoked_key_go_under_every_device_id() {
    let (database, _) = only_the_rows_of_the_revoked_keys_go(&Family {
        prefix: "session.v1.",
        canonical: |_| ["1".to_owned(), "12".to_owned()],
        damaged: "no device id",
    });

    assert!(finished(&database).is_empty(), "a session is no copy");
}

#[test]
fn the_grants_of_a_revoked_key_go_in_every_network() {
    let (database, _) = only_the_rows_of_the_revoked_keys_go(&Family {
        prefix: "grant.v1.",
        canonical: |_| [hex::encode(b"public"), hex::encode(b"private")],
        damaged: "NOT A NETWORK",
    });

    assert!(finished(&database).is_empty(), "a grant is no copy");
}

#[test]
fn the_pending_texts_for_a_revoked_key_end_as_revoked() {
    each_canonical_copy_ends_as_revoked(&Family {
        prefix: "outbox.p.v1.",
        canonical: |id| {
            [
                format!("1.{:016x}.{}", 7, id_text(id)),
                format!("12.{:016x}.{}", 8, id_text(id + 1)),
            ]
        },
        damaged: "1.no sequence",
    });
}

#[test]
fn the_queued_copies_for_a_revoked_key_end_as_revoked() {
    each_canonical_copy_ends_as_revoked(&Family {
        prefix: "outbox.q.v1.",
        canonical: |id| {
            [
                format!("1.{:016x}.c.{}", 7, id_text(id)),
                format!("12.{:016x}.f.{}", 8, id_text(id + 1)),
            ]
        },
        damaged: "1.no sequence",
    });
}

#[test]
fn the_copies_awaiting_an_acknowledgement_of_a_revoked_key_end_as_revoked() {
    each_canonical_copy_ends_as_revoked(&Family {
        prefix: "outbox.s.v1.",
        canonical: |id| {
            [
                format!("1.{}", id_text(id)),
                format!("12.{}", id_text(id + 1)),
            ]
        },
        damaged: "1.no id",
    });
}

/// The least number of finished records that the settings accept as their cap.
const LOWEST_CAP: usize = 256;

fn settings_of_the_lowest_cap() -> OutboxSettings {
    OutboxSettings::new(OutboxValues {
        terminal_total: u32::try_from(LOWEST_CAP).unwrap(),
        ..OutboxValues::default()
    })
    .unwrap()
}

/// Plants `count` copies that await their acknowledgement for `key`, with ids that start at
/// `first`.
fn plant_awaiting(
    database: &Database,
    account: &AccountId,
    key: &DeviceAuthPublicKey,
    first: u128,
    count: u128,
) {
    let names: Vec<String> = (first..first + count)
        .map(|id| format!("outbox.s.v1.{}.1.{id:032x}", address(account, key)))
        .collect();
    plant(database, &names);
}

#[test]
fn a_revocation_that_drops_nothing_prunes_the_finished_records_to_the_cap() {
    let (database, _) = logged_database();
    let (account, _) = accounts();
    let [ended, without_rows]: [DeviceAuthPublicKey; 2] = device_keys(2).try_into().ok().unwrap();
    plant_awaiting(&database, &account, &ended, 0, 260);
    revoke_at(&database, &OutboxSettings::default(), &account, &[ended]);
    let before = finished(&database);
    assert_eq!(before.len(), 260);

    revoke_at(
        &database,
        &settings_of_the_lowest_cap(),
        &account,
        &[without_rows],
    );

    // One time for all, so the names decide: the four lowest go.
    let expected: BTreeSet<String> = before.into_iter().skip(260 - LOWEST_CAP).collect();
    assert_eq!(finished(&database), expected);
}

#[test]
fn one_revocation_of_three_keys_leaves_the_records_that_three_revocations_leave() {
    let (account, _) = accounts();
    let keys = device_keys(3);
    let settings = settings_of_the_lowest_cap();
    let planted = || {
        let (database, _) = logged_database();
        for (key, first) in keys.iter().zip([0, 1_000, 2_000]) {
            plant_awaiting(&database, &account, key, first, 100);
        }
        database
    };
    let (at_once, one_by_one) = (planted(), planted());

    revoke_at(&at_once, &settings, &account, &keys);
    for key in &keys {
        revoke_at(&one_by_one, &settings, &account, &[*key]);
    }

    let left = finished(&at_once);
    assert_eq!(left.len(), LOWEST_CAP);
    assert_eq!(left, finished(&one_by_one));
}
