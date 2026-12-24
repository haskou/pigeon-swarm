// SPDX-License-Identifier: AGPL-3.0-only
//! The sessions table (ADR 0011 section 2.6, R1 and R2): one row per
//! device address, written only in a transaction, read back as `None` only when
//! no row is stored. Real `SQLCipher` files (the profile of the `transaction`
//! tests, so these run in its nextest group); the record bytes are opaque to the
//! store, so these tests use bytes that are not a session (the import that
//! checks a record is `pigeon-crypto`'s, and the SDK tests run it end to end on
//! real libsignal sessions).

use super::Profile;

mod reserved_names;
mod rows;
mod support;

/// The rows of one device key under any device id (ADR 0011 section 2.6, merge list,
/// point 6.5). Real keys, real verified lists and a real `SQLCipher` file; the row
/// values are opaque to the store.
mod key_rows {
    use pigeon_crypto::account::AccountId;
    use pigeon_crypto::device::DeviceId;
    use pigeon_crypto::device_auth::DeviceAuthPublicKey;
    use pigeon_crypto::hex;
    use pigeon_crypto::identity_records::RecordSigner;
    use pigeon_crypto::identity_records::device_list::{
        DeviceSet, RemoteDevice, VerifiedDeviceList,
    };
    use pigeon_crypto::mothers::device_auth_public_key;
    use pigeon_crypto::seed::Seed;
    use pigeon_crypto::session::record::{
        SessionRecordAddress, SessionRecordKeyPrefix, StoredAddressKey,
    };
    use pigeon_store::database::{Database, Transaction};
    use pigeon_store::error::{ContactError, StoreError};
    use pigeon_store::sessions::{
        HeldSessionKeys, delete_key_rows_in, held_session_keys, plant_row_for_a_test, row_name,
        session_key_hashes_of,
    };

    use super::Profile;
    use super::support::SEED;

    const OTHER_SEED: &[u8] = b"zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98";
    const THIRD_SEED: &[u8] = b"0123456789zyxwvutsrqponmlkjihgfedcba0123456789zyxwvutsrqponmlkji";
    const VALUE: &[u8] = b"\x02 an opaque record";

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
        let list = signer.device_list_for_tests(1, &devices).unwrap();
        VerifiedDeviceList::verify(&list, signer.keys(), None)
            .unwrap()
            .active_device(device_id)
            .unwrap()
    }

    fn account() -> AccountId {
        account_of(SEED)
    }

    fn account_of(seed: &[u8]) -> AccountId {
        let seed = Seed::from_provisioning(seed).unwrap();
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
            plant_row_for_a_test(database, name, VALUE).unwrap();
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
        let key = device_auth_public_key();
        let rows = rows_of(key);
        plant(&profile.database, &rows);

        let removed = delete(&profile.database, &key);

        assert_eq!(removed, rows.len());
        assert_gone(&profile.database, &rows);
    }

    #[test]
    fn a_key_with_no_row_deletes_nothing() {
        let profile = Profile::new();
        assert_eq!(delete(&profile.database, &device_auth_public_key()), 0);
    }

    #[test]
    fn the_rows_of_another_key_of_the_account_stay() {
        let profile = Profile::new();
        let (key, other) = (device_auth_public_key(), device_auth_public_key());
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
        let key = device_auth_public_key();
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

    /// Whether `held` names a row of the key of `prefix`.
    fn holds_key(held: &HeldSessionKeys, prefix: &SessionRecordKeyPrefix) -> bool {
        held.by_account().any(|(account, hashes)| {
            hashes
                .iter()
                .any(|hash| prefix.as_str() == format!("{account}.{}.", hex::encode(hash)))
        })
    }

    #[test]
    fn the_key_hashes_of_an_account_are_those_of_the_held_view_and_of_no_other_account() {
        let profile = Profile::new();
        let (key, only_id_12) = (device_auth_public_key(), device_auth_public_key());
        plant(&profile.database, &rows_of(key));
        plant(&profile.database, &[row(SEED, 12, only_id_12)]);
        plant(
            &profile.database,
            &[row(OTHER_SEED, 1, device_auth_public_key())],
        );
        // A name of the account that is no address of a key.
        let own = StoredAddressKey::account_part_of(&account());
        plant(
            &profile.database,
            &[format!("session.v1.{own}.{}.1", "AB".repeat(32))],
        );

        let hashes = session_key_hashes_of(&profile.database, &own).unwrap();

        assert_eq!(
            hashes,
            [key, only_id_12]
                .map(|key| key.device_address_hash())
                .into()
        );
        let none = StoredAddressKey::account_part_of(&account_of(THIRD_SEED));
        assert!(
            session_key_hashes_of(&profile.database, &none)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_held_view_names_the_account_that_has_rows_and_no_other() {
        let profile = Profile::new();
        plant(&profile.database, &rows_of(device_auth_public_key()));

        let held = held_session_keys(&profile.database).unwrap();

        assert!(held.holds_account(&account()));
        assert!(!held.holds_account(&account_of(OTHER_SEED)));
    }

    #[test]
    fn the_held_view_forgets_an_account_and_a_key_whose_rows_are_all_deleted() {
        let profile = Profile::new();
        let key = device_auth_public_key();
        plant(&profile.database, &rows_of(key));
        delete(&profile.database, &key);

        let held = held_session_keys(&profile.database).unwrap();

        assert!(!held.holds_account(&account()));
        assert!(!holds_key(&held, &prefix_of(&key)));
    }

    #[test]
    fn the_held_view_names_a_key_under_any_of_its_ids_and_no_other_key() {
        let profile = Profile::new();
        let (key, other, only_id_12) = (
            device_auth_public_key(),
            device_auth_public_key(),
            device_auth_public_key(),
        );
        plant(&profile.database, &rows_of(key));
        plant(&profile.database, &[row(SEED, 12, only_id_12)]);

        let held = held_session_keys(&profile.database).unwrap();

        assert!(holds_key(&held, &prefix_of(&key)));
        assert!(
            holds_key(&held, &prefix_of(&only_id_12)),
            "one row, under an id that is not the lowest, holds the key"
        );
        assert!(
            !holds_key(&held, &prefix_of(&other)),
            "another key of the same account holds no row"
        );
        assert!(
            !holds_key(
                &held,
                &SessionRecordKeyPrefix::of(&account_of(OTHER_SEED), &key)
            ),
            "the same key under another account holds no row"
        );
    }

    /// The cases of what an address is live at their home, `StoredAddressKey` in
    /// `pigeon-crypto`; this one name proves the view skips what that refuses.
    #[test]
    fn a_name_under_the_table_prefix_that_is_no_address_holds_no_account_and_no_key() {
        let profile = Profile::new();
        let stranger =
            SessionRecordKeyPrefix::of(&account_of(OTHER_SEED), &device_auth_public_key());
        let planted = [format!(
            "session.v1.{}1",
            stranger.as_str().to_ascii_uppercase()
        )];
        plant(&profile.database, &planted);
        let key = device_auth_public_key();
        plant(&profile.database, &rows_of(key));

        let held = held_session_keys(&profile.database).unwrap();

        assert!(
            holds_key(&held, &prefix_of(&key)) && held.holds_account(&account()),
            "a real row next to it is still read"
        );
        assert!(!held.holds_account(&account_of(OTHER_SEED)));
        assert!(!holds_key(&held, &stranger));
        assert_untouched(&profile.database, &planted);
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
        let key = device_auth_public_key();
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
        let key = device_auth_public_key();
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
        let key = device_auth_public_key();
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
