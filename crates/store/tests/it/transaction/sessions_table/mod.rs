// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table (PS-484, ADR 0011 section 2.6, R1 and R2): one row per
//! device address, written only in a transaction, read back as `None` only when
//! no row is stored. Real `SQLCipher` files (the profile of the `transaction`
//! tests, so these run in its nextest group); the record bytes are opaque to the
//! store, so these tests use bytes that are not a session (the import that
//! checks a record is `pigeon-crypto`'s, and the SDK tests run it end to end on
//! real libsignal sessions).

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::identity_records::device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList};
use pigeon_crypto::seed::Seed;
use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordStore as _};
use pigeon_store::error::{ContactError, SessionError, StoreError};
use pigeon_store::sessions::{SessionRows, SessionTable, delete_in, row_name};

use super::Profile;

mod reserved_names;

const SEED: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";

/// A device of the account of `SEED` with a fresh key, as a contact reads it
/// from the verified `DeviceList`.
fn device(id: u8) -> RemoteDevice {
    let seed = Seed::from_provisioning(SEED).unwrap();
    let identity = seed.identity().unwrap();
    let identity_pq = seed.identity_pq().unwrap();
    let device_id = DeviceId::new(id).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(
            device_id,
            DeviceAuthKey::generate_for_tests()
                .unwrap()
                .public_key()
                .unwrap(),
        )
        .unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let list = signer.device_list(1, &devices).unwrap();
    VerifiedDeviceList::verify(&list, signer.keys(), None)
        .unwrap()
        .active_device(device_id)
        .unwrap()
}

fn address(device: &RemoteDevice) -> SessionRecordAddress {
    SessionRecordAddress::of(device).unwrap()
}

fn stored(profile: &Profile, address: &SessionRecordAddress) -> Option<Vec<u8>> {
    profile
        .database
        .get(&row_name(address))
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

#[test]
fn a_device_with_no_row_reads_as_no_record() {
    let profile = Profile::new();
    let table = SessionTable::new(&profile.database);

    let read = table.read_record(&address(&device(1))).unwrap();

    assert!(read.is_none());
}

#[test]
fn the_row_of_a_device_is_named_after_its_address_in_the_sessions_namespace() {
    let device = device(1);

    let name = row_name(&address(&device));

    assert!(name.starts_with("session.v1."));
    assert!(name.ends_with(&format!(".{}", device.device_id().get())));
}

#[test]
fn a_record_written_in_a_transaction_is_stored_byte_for_byte_and_read_back() {
    let profile = Profile::new();
    let address = address(&device(1));

    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, b"\x02 the opaque record")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert_eq!(
        stored(&profile, &address).as_deref(),
        Some(&b"\x02 the opaque record"[..])
    );
    let table = SessionTable::new(&profile.database);
    assert!(table.read_record(&address).unwrap().is_some());
}

#[test]
fn a_stored_record_survives_closing_and_opening_the_database() {
    let mut profile = Profile::new();
    let address = address(&device(1));
    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&address, b"\x01 kept")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    profile.restart();

    assert_eq!(
        stored(&profile, &address).as_deref(),
        Some(&b"\x01 kept"[..])
    );
}

#[test]
fn a_second_write_replaces_the_row_and_leaves_one() {
    let profile = Profile::new();
    let address = address(&device(1));

    profile
        .database
        .transaction(|transaction| {
            let mut rows = SessionRows::new(transaction);
            rows.write_record(&address, b"\x01 first")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
            rows.write_record(&address, b"\x02 second")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert_eq!(
        stored(&profile, &address).as_deref(),
        Some(&b"\x02 second"[..])
    );
    assert_eq!(
        profile
            .database
            .names_with_prefix("session.v1.")
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn rows_of_two_devices_are_independent() {
    let profile = Profile::new();
    let (first, second) = (address(&device(1)), address(&device(2)));

    profile
        .database
        .transaction(|transaction| {
            SessionRows::new(transaction)
                .write_record(&first, b"\x02 of the first")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    assert!(stored(&profile, &first).is_some());
    assert!(stored(&profile, &second).is_none());
}

#[test]
fn an_empty_record_is_refused_and_nothing_is_stored() {
    let profile = Profile::new();
    let address = address(&device(1));

    let outcome = profile.database.transaction(|transaction| {
        SessionRows::new(transaction)
            .write_record(&address, b"")
            .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
    });

    assert_eq!(
        outcome,
        Err(StoreError::Session(SessionError::SessionRecordNotWritten))
    );
    assert!(stored(&profile, &address).is_none());
}

#[test]
fn a_transaction_that_fails_after_the_write_stores_no_row() {
    let profile = Profile::new();
    let address = address(&device(1));

    let outcome: Result<(), StoreError> = profile.database.transaction(|transaction| {
        SessionRows::new(transaction)
            .write_record(&address, b"\x02 never kept")
            .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
        // A later step of the same transaction loses its compare-and-swap.
        Err(StoreError::Contact(ContactError::ContactChanged))
    });

    assert_eq!(
        outcome,
        Err(StoreError::Contact(ContactError::ContactChanged))
    );
    assert!(stored(&profile, &address).is_none());
}

#[test]
fn a_read_inside_the_transaction_sees_its_own_write() {
    let profile = Profile::new();
    let address = address(&device(1));

    let seen = profile
        .database
        .transaction(|transaction| {
            let mut rows = SessionRows::new(transaction);
            rows.write_record(&address, b"\x02 written")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
            Ok(rows.read_record(&address).unwrap().is_some())
        })
        .unwrap();

    assert!(seen);
}

#[test]
fn the_read_only_table_refuses_every_write_and_stores_nothing() {
    let profile = Profile::new();
    let address = address(&device(1));
    let mut table = SessionTable::new(&profile.database);

    let refused = table.write_record(&address, b"\x02 not through here");

    assert!(refused.is_err());
    assert!(stored(&profile, &address).is_none());
}

#[test]
fn a_deleted_row_reads_as_no_record_and_only_that_row_goes() {
    let profile = Profile::new();
    let (kept, removed) = (address(&device(1)), address(&device(2)));
    profile
        .database
        .transaction(|transaction| {
            let mut rows = SessionRows::new(transaction);
            rows.write_record(&kept, b"\x02 kept")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))?;
            rows.write_record(&removed, b"\x02 removed")
                .map_err(|_| StoreError::Session(SessionError::SessionRecordNotWritten))
        })
        .unwrap();

    let was_there = profile
        .database
        .transaction(|transaction| delete_in(transaction, &removed))
        .unwrap();

    assert!(was_there);
    assert!(stored(&profile, &removed).is_none());
    assert!(stored(&profile, &kept).is_some());
}

/// The rows of one device key under any device id (PS-920, ADR 0011 section 2.6, merge list,
/// point 6.5). Real keys, real verified lists and a real `SQLCipher` file; the row
/// values are opaque to the store.
mod key_rows {
    use pigeon_crypto::account::AccountId;
    use pigeon_crypto::device::DeviceId;
    use pigeon_crypto::device_auth::{DeviceAuthKey, DeviceAuthPublicKey};
    use pigeon_crypto::identity_records::RecordSigner;
    use pigeon_crypto::identity_records::device_list::{
        DeviceSet, RemoteDevice, VerifiedDeviceList,
    };
    use pigeon_crypto::seed::Seed;
    use pigeon_crypto::session::record::{SessionRecordAddress, SessionRecordKeyPrefix};
    use pigeon_store::database::{Database, Transaction};
    use pigeon_store::error::{ContactError, StoreError};
    use pigeon_store::sessions::{delete_key_rows_in, plant_row_for_a_test, row_name};

    use super::{Profile, SEED};

    const OTHER_SEED: &[u8] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
    const VALUE: &[u8] = b"\x02 an opaque record";

    fn fresh_key() -> DeviceAuthPublicKey {
        DeviceAuthKey::generate_for_tests()
            .unwrap()
            .public_key()
            .unwrap()
    }

    /// `key` as the device `id` of the account of `seed`, from a real verified
    /// list. A list holds a key once, so each id has its own list.
    fn device(seed: &[u8], id: u8, key: DeviceAuthPublicKey) -> RemoteDevice {
        let seed = Seed::from_provisioning(seed).unwrap();
        let identity = seed.identity().unwrap();
        let identity_pq = seed.identity_pq().unwrap();
        let device_id = DeviceId::new(id).unwrap();
        let mut devices = DeviceSet::new();
        devices.add(device_id, key).unwrap();
        let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
        let list = signer.device_list(1, &devices).unwrap();
        VerifiedDeviceList::verify(&list, signer.keys(), None)
            .unwrap()
            .active_device(device_id)
            .unwrap()
    }

    fn account() -> AccountId {
        let seed = Seed::from_provisioning(SEED).unwrap();
        let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
        *RecordSigner::new(&identity, &identity_pq)
            .unwrap()
            .keys()
            .account_id()
    }

    fn prefix_of(key: &DeviceAuthPublicKey) -> SessionRecordKeyPrefix {
        SessionRecordKeyPrefix::of(&account(), key)
    }

    /// The row name of `key` as device `id` of the account of `seed`.
    fn row(seed: &[u8], id: u8, key: DeviceAuthPublicKey) -> String {
        row_name(&SessionRecordAddress::of(&device(seed, id, key)).unwrap())
    }

    fn plant(database: &Database, names: &[String]) {
        for name in names {
            #[expect(
                clippy::disallowed_methods,
                reason = "reviewed site (PS-952): the one place the key-row tests plant hand-built session rows, which the generic writers refuse (ADR 0011 section 2.6, SL-PS881 F2)"
            )]
            let planted = plant_row_for_a_test(database, name, VALUE);
            planted.unwrap();
        }
    }

    fn delete(database: &Database, key: &DeviceAuthPublicKey) -> usize {
        let prefix = prefix_of(key);
        database
            .transaction(|transaction| delete_key_rows_in(transaction, &prefix))
            .unwrap()
    }

    fn assert_untouched(database: &Database, names: &[String]) {
        for name in names {
            assert_eq!(
                database.get(name).unwrap().as_deref().map(Vec::as_slice),
                Some(VALUE),
                "{name}"
            );
        }
    }

    fn assert_gone(database: &Database, names: &[String]) {
        for name in names {
            assert!(database.get(name).unwrap().is_none(), "{name}");
        }
    }

    /// The rows of the key under every id a key can be seen with, and one id that
    /// does not start with the digit of the others.
    fn rows_of(key: DeviceAuthPublicKey) -> Vec<String> {
        [1, 2, 12, 127]
            .into_iter()
            .map(|id| row(SEED, id, key))
            .collect()
    }

    #[test]
    fn every_row_of_a_key_under_any_device_id_is_deleted() {
        let profile = Profile::new();
        let key = fresh_key();
        let rows = rows_of(key);
        plant(&profile.database, &rows);

        let removed = delete(&profile.database, &key);

        assert_eq!(removed, rows.len());
        assert_gone(&profile.database, &rows);
    }

    #[test]
    fn a_key_with_no_row_deletes_nothing() {
        let profile = Profile::new();
        assert_eq!(delete(&profile.database, &fresh_key()), 0);
    }

    #[test]
    fn the_rows_of_another_key_of_the_account_stay() {
        let profile = Profile::new();
        let (key, other) = (fresh_key(), fresh_key());
        let (rows, kept) = (rows_of(key), rows_of(other));
        plant(&profile.database, &rows);
        plant(&profile.database, &kept);

        delete(&profile.database, &key);

        assert_gone(&profile.database, &rows);
        assert_untouched(&profile.database, &kept);
    }

    #[test]
    fn the_rows_of_the_same_key_under_another_account_stay() {
        let profile = Profile::new();
        let key = fresh_key();
        let rows = rows_of(key);
        let kept: Vec<String> = [1, 12]
            .into_iter()
            .map(|id| row(OTHER_SEED, id, key))
            .collect();
        plant(&profile.database, &rows);
        plant(&profile.database, &kept);

        delete(&profile.database, &key);

        assert_gone(&profile.database, &rows);
        assert_untouched(&profile.database, &kept);
    }

    /// The same text with its last hex digit one below or one above, the rows
    /// that sort right next to the range.
    fn with_neighbour_digits(stem: &str) -> Vec<String> {
        let (head, last) = stem.split_at(stem.len() - 1);
        let digit = u32::from_str_radix(last, 16).unwrap();
        [digit.checked_sub(1), digit.checked_add(1)]
            .into_iter()
            .flatten()
            .filter_map(|neighbour| char::from_digit(neighbour, 16))
            .map(|neighbour| format!("{head}{neighbour}"))
            .collect()
    }

    /// Names built from the text of the prefix, so each one sorts as close to the
    /// range as a name can: no real row is named like most of these, and a bound
    /// that is one step too wide takes one of them.
    fn names_around_the_range(prefix: &SessionRecordKeyPrefix) -> Vec<String> {
        let text = prefix.as_str();
        let stem = text.strip_suffix('.').unwrap();
        let (account_part, _) = stem.split_once('.').unwrap();
        let mut names = vec![
            // Below the first name of the range.
            format!("session.v1.{stem}"),
            format!("session.v1.{stem}-1"),
            // The end of the range, which is not in it, and what follows.
            format!("session.v1.{stem}/"),
            format!("session.v1.{stem}/1"),
            // The account part alone, and the namespace alone.
            format!("session.v1.{account_part}."),
            "session.v1.".to_owned(),
            // The very same address outside the namespace of the sessions.
            format!("session.v0.{text}1"),
            format!("session.v2.{text}1"),
            format!("{text}1"),
            // Rows of other record modules.
            format!("contact.v1.{account_part}"),
            "own.records.v1".to_owned(),
        ];
        for neighbour in with_neighbour_digits(stem) {
            names.push(format!("session.v1.{neighbour}.1"));
        }
        for neighbour in with_neighbour_digits(account_part) {
            names.push(format!(
                "session.v1.{neighbour}{}1",
                &text[account_part.len()..]
            ));
        }
        names
    }

    #[test]
    fn names_next_to_the_range_and_names_outside_the_sessions_stay() {
        let profile = Profile::new();
        let key = fresh_key();
        let rows = rows_of(key);
        let kept = names_around_the_range(&prefix_of(&key));
        plant(&profile.database, &rows);
        plant(&profile.database, &kept);

        let removed = delete(&profile.database, &key);

        assert_eq!(removed, rows.len());
        assert_gone(&profile.database, &rows);
        assert_untouched(&profile.database, &kept);
    }

    #[test]
    fn a_rolled_back_delete_keeps_every_row() {
        let profile = Profile::new();
        let key = fresh_key();
        let rows = rows_of(key);
        plant(&profile.database, &rows);
        let prefix = prefix_of(&key);

        let refused: Result<(), StoreError> = profile.database.transaction(|transaction| {
            assert_eq!(delete_key_rows_in(transaction, &prefix)?, rows.len());
            Err(StoreError::Contact(ContactError::ContactChanged))
        });

        assert_eq!(
            refused,
            Err(StoreError::Contact(ContactError::ContactChanged))
        );
        assert_untouched(&profile.database, &rows);
    }

    #[test]
    fn a_committed_delete_stays_deleted_after_a_restart() {
        let mut profile = Profile::new();
        let key = fresh_key();
        let rows = rows_of(key);
        plant(&profile.database, &rows);

        delete(&profile.database, &key);
        profile.restart();

        assert_gone(&profile.database, &rows);
    }

    /// The range comes only from the prefix type, which comes only from an
    /// account and a canonical key (`session_record_key_prefix_*` in
    /// `pigeon-crypto`): this function cannot be aimed at any other name.
    #[test]
    fn the_delete_takes_a_transaction_and_only_the_prefix_type() {
        let _: fn(&Transaction<'_>, &SessionRecordKeyPrefix) -> Result<usize, StoreError> =
            delete_key_rows_in;
    }
}
