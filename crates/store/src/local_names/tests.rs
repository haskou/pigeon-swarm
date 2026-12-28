// SPDX-License-Identifier: AGPL-3.0-only
//! The local names: the name rule at its bounds, the record layout, the held-contact rule of a set
//! and a clear, the repair of a damaged row, and its removal with the contact; and for the name of
//! an own device, that it stands under the whole key and goes with the key.

use std::fmt::Write;

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_crypto::account::AccountId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::identity_pq::IdentityPqPublicKey;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::mothers;
use pigeon_crypto::seed::Seed;
use pigeon_proto::identity_records::MAX_DISPLAY_NAME_BYTES;

use super::{
    LocalName, LocalNameError, clear_device_in, clear_in, delete_in, device_record_name,
    drop_unlisted_devices_in, load, load_device, load_in, plant_row_for_a_test, record_name,
    set_device_in, set_in, shown,
};
use crate::contact_removal::delete_contact_in;
use crate::contacts::{self, ContactRecord, SignedRecord};
use crate::database::{Database, RawRecords};
use crate::error::{ContactError, StoreError};
use crate::test_fixture::Profile;

const NOW: u64 = 1_800_000_000;

fn refusal(error: ContactError) -> Result<(), StoreError> {
    Err(StoreError::Contact(error))
}

/// A contact with real keys, as a first message of the account stores it: the account, and the
/// record to store.
fn contact_of(number: u8) -> (AccountId, ContactRecord) {
    let mut seed = mothers::provisioning_a().to_vec();
    seed[0] = b'a' + number / 26;
    seed[1] = b'a' + number % 26;
    let parsed = Seed::from_provisioning(&seed).unwrap();
    let (identity, identity_pq) = (parsed.identity().unwrap(), parsed.identity_pq().unwrap());
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let pin: IdentityPqPublicKey = signer.keys().identity_pq_public_key().clone();
    let account = *signer.keys().account_id();
    let document = signer.identity_doc(1, Vec::new(), None).unwrap();
    let record = ContactRecord::new(
        &account,
        pin,
        SignedRecord::new(1, document).unwrap(),
        SignedRecord::new(1, b"list".to_vec()).unwrap(),
    );
    (account, record)
}

/// Stores the contact of `number` and returns its account.
fn hold(database: &Database, number: u8) -> AccountId {
    let (account, record) = contact_of(number);
    contacts::replace(database, &account, None, &record).unwrap();
    account
}

/// An account that has keys but no contact record.
fn stranger(number: u8) -> AccountId {
    contact_of(number).0
}

fn name(text: &str) -> LocalName {
    LocalName::new(text).unwrap()
}

fn set(database: &Database, account: &AccountId, text: &str) -> Result<(), StoreError> {
    let name = name(text);
    database.transaction(|transaction| set_in(transaction, account, &name))
}

fn clear(database: &Database, account: &AccountId) -> Result<(), StoreError> {
    database.transaction(|transaction| clear_in(transaction, account))
}

fn held_name(database: &Database, account: &AccountId) -> Option<String> {
    load(database, account).unwrap().map(LocalName::into_string)
}

fn raw(database: &Database, account: &AccountId) -> Option<Vec<u8>> {
    database
        .get(&record_name(account))
        .unwrap()
        .map(|stored| stored.to_vec())
}

#[test]
fn a_name_of_exactly_the_display_name_cap_is_accepted() {
    let text = "n".repeat(MAX_DISPLAY_NAME_BYTES);
    assert_eq!(MAX_DISPLAY_NAME_BYTES, 128);
    assert_eq!(name(&text).as_str(), text);
}

#[test]
fn a_name_one_byte_over_the_cap_is_too_long() {
    let text = "n".repeat(MAX_DISPLAY_NAME_BYTES + 1);
    assert_eq!(LocalName::new(&text).err(), Some(LocalNameError::TooLong));
}

#[test]
fn the_cap_counts_bytes_and_not_characters() {
    // 64 two-byte characters are 128 bytes; one more is 130.
    assert!(LocalName::new(&"é".repeat(64)).is_ok());
    assert_eq!(
        LocalName::new(&"é".repeat(65)).err(),
        Some(LocalNameError::TooLong)
    );
}

#[test]
fn the_cap_is_checked_before_the_characters() {
    let text = format!("\u{7}{}", "n".repeat(MAX_DISPLAY_NAME_BYTES));
    assert_eq!(LocalName::new(&text).err(), Some(LocalNameError::TooLong));
}

#[test]
fn an_empty_name_is_refused() {
    assert_eq!(LocalName::new("").err(), Some(LocalNameError::Empty));
}

#[test]
fn every_control_character_at_the_edge_of_its_range_is_refused() {
    for control in [
        '\u{0000}', '\u{0009}', '\u{000A}', '\u{001F}', '\u{007F}', '\u{0080}', '\u{009F}',
    ] {
        let text = format!("a{control}b");
        assert_eq!(
            LocalName::new(&text).err(),
            Some(LocalNameError::ControlCharacter),
            "U+{:04X}",
            u32::from(control)
        );
    }
}

#[test]
fn text_next_to_the_control_ranges_is_accepted() {
    // Space, no-break space, a right-to-left mark, an override, an emoji and a combining mark are
    // text: the rule refuses controls only.
    for text in [
        "a b",
        "a\u{a0}b",
        "a\u{200f}b",
        "a\u{202e}b",
        "mamá 🕊",
        "e\u{301}",
    ] {
        assert_eq!(name(text).as_str(), text);
    }
}

#[test]
fn a_set_name_reads_back_after_a_reopen_and_has_the_documented_layout() {
    let mut profile = Profile::new();
    let account = hold(&profile.database, 1);
    set(&profile.database, &account, "Mamá").unwrap();
    profile.restart();

    assert_eq!(
        held_name(&profile.database, &account).as_deref(),
        Some("Mamá")
    );
    let mut expected = vec![1, 5];
    expected.extend_from_slice("Mamá".as_bytes());
    assert_eq!(raw(&profile.database, &account), Some(expected));
}

#[test]
fn the_record_name_is_the_prefix_and_the_account_in_lower_case_hex() {
    let (account, _) = contact_of(1);
    let digits = account
        .as_bytes()
        .iter()
        .fold(String::new(), |mut digits, byte| {
            write!(digits, "{byte:02x}").unwrap();
            digits
        });
    assert_eq!(record_name(&account), format!("local-name.v1.{digits}"));
}

#[test]
fn a_contact_with_no_name_loads_none() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    assert_eq!(held_name(&profile.database, &account), None);
}

#[test]
fn a_second_set_replaces_the_name() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    set(&profile.database, &account, "first").unwrap();
    set(&profile.database, &account, "second").unwrap();
    assert_eq!(
        held_name(&profile.database, &account).as_deref(),
        Some("second")
    );
}

#[test]
fn a_name_belongs_to_its_contact_alone() {
    let profile = Profile::new();
    let (first, second) = (hold(&profile.database, 1), hold(&profile.database, 2));
    set(&profile.database, &first, "one").unwrap();
    assert_eq!(held_name(&profile.database, &first).as_deref(), Some("one"));
    assert_eq!(held_name(&profile.database, &second), None);
}

#[test]
fn a_clear_removes_the_name_and_a_clear_of_no_name_succeeds() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    clear(&profile.database, &account).unwrap();
    set(&profile.database, &account, "name").unwrap();
    clear(&profile.database, &account).unwrap();
    assert_eq!(raw(&profile.database, &account), None);
}

#[test]
fn a_clear_leaves_the_name_of_another_contact() {
    let profile = Profile::new();
    let (first, second) = (hold(&profile.database, 1), hold(&profile.database, 2));
    set(&profile.database, &first, "one").unwrap();
    set(&profile.database, &second, "two").unwrap();
    clear(&profile.database, &first).unwrap();
    assert_eq!(held_name(&profile.database, &first), None);
    assert_eq!(
        held_name(&profile.database, &second).as_deref(),
        Some("two")
    );
}

#[test]
fn a_set_for_an_account_with_no_contact_writes_nothing() {
    let profile = Profile::new();
    let unknown = stranger(3);
    assert_eq!(
        set(&profile.database, &unknown, "name"),
        refusal(ContactError::ContactUnknown)
    );
    assert_eq!(raw(&profile.database, &unknown), None);
}

#[test]
fn a_clear_for_an_account_with_no_contact_changes_nothing() {
    let profile = Profile::new();
    let unknown = stranger(3);
    plant_row_for_a_test(&profile.database, &unknown, &[1, 1, b'x']).unwrap();
    assert_eq!(
        clear(&profile.database, &unknown),
        refusal(ContactError::ContactUnknown)
    );
    assert_eq!(raw(&profile.database, &unknown), Some(vec![1, 1, b'x']));
}

#[test]
fn a_set_in_a_transaction_that_fails_leaves_no_name() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    let name = name("name");
    let failed: Result<(), StoreError> = profile.database.transaction(|transaction| {
        set_in(transaction, &account, &name)?;
        Err(StoreError::Contact(ContactError::ContactChanged))
    });
    assert_eq!(failed, refusal(ContactError::ContactChanged));
    assert_eq!(raw(&profile.database, &account), None);
}

#[test]
fn a_transaction_reads_its_own_name() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    let name = name("inside");
    let seen = profile
        .database
        .transaction(|transaction| {
            set_in(transaction, &account, &name)?;
            load_in(transaction, &account)
        })
        .unwrap();
    assert_eq!(seen.map(LocalName::into_string).as_deref(), Some("inside"));
}

/// The stored forms that the encoder never writes, each with why.
fn damaged_rows() -> Vec<(&'static str, Vec<u8>)> {
    let over_cap = {
        let mut row = vec![1, 129];
        row.extend(std::iter::repeat_n(b'n', 129));
        row
    };
    vec![
        ("an unknown format byte", vec![2, 1, b'a']),
        ("no bytes", vec![]),
        ("a format byte alone", vec![1]),
        ("a length past the end", vec![1, 5, b'a']),
        ("a trailing byte", vec![1, 1, b'a', b'b']),
        ("an empty name", vec![1, 0]),
        ("a name over the cap", over_cap),
        ("a control character", vec![1, 3, b'a', 7, b'b']),
        ("text that is not UTF-8", vec![1, 2, 0xC3, 0x28]),
    ]
}

#[test]
fn a_damaged_row_is_malformed_and_never_read_as_no_name() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    for (case, row) in damaged_rows() {
        plant_row_for_a_test(&profile.database, &account, &row).unwrap();
        assert_eq!(
            load(&profile.database, &account).err(),
            Some(StoreError::Contact(ContactError::LocalNameMalformed)),
            "{case}"
        );
    }
}

#[test]
fn a_set_repairs_a_damaged_row() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    plant_row_for_a_test(&profile.database, &account, &[9, 9, 9]).unwrap();
    set(&profile.database, &account, "repaired").unwrap();
    assert_eq!(
        held_name(&profile.database, &account).as_deref(),
        Some("repaired")
    );
}

#[test]
fn a_clear_removes_a_damaged_row() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    plant_row_for_a_test(&profile.database, &account, &[9, 9, 9]).unwrap();
    clear(&profile.database, &account).unwrap();
    assert_eq!(raw(&profile.database, &account), None);
}

#[test]
fn the_delete_of_a_contact_removes_its_name_and_keeps_the_name_of_another() {
    let profile = Profile::new();
    let (deleted, kept) = (hold(&profile.database, 1), hold(&profile.database, 2));
    set(&profile.database, &deleted, "gone").unwrap();
    set(&profile.database, &kept, "stays").unwrap();

    profile
        .database
        .transaction(|transaction| {
            delete_contact_in(transaction, &OutboxSettings::default(), &deleted, NOW)
        })
        .unwrap();

    assert_eq!(raw(&profile.database, &deleted), None);
    assert_eq!(
        held_name(&profile.database, &kept).as_deref(),
        Some("stays")
    );
}

#[test]
fn a_delete_that_fails_keeps_the_name() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    set(&profile.database, &account, "stays").unwrap();
    let failed: Result<(), StoreError> = profile.database.transaction(|transaction| {
        delete_contact_in(transaction, &OutboxSettings::default(), &account, NOW)?;
        Err(StoreError::Contact(ContactError::ContactChanged))
    });
    assert_eq!(failed, refusal(ContactError::ContactChanged));
    assert_eq!(
        held_name(&profile.database, &account).as_deref(),
        Some("stays")
    );
}

#[test]
fn a_contact_added_again_after_its_delete_has_no_name() {
    let profile = Profile::new();
    let account = hold(&profile.database, 1);
    set(&profile.database, &account, "old").unwrap();
    profile
        .database
        .transaction(|transaction| {
            delete_contact_in(transaction, &OutboxSettings::default(), &account, NOW)
        })
        .unwrap();
    let (_, record) = contact_of(1);
    let tombstone = contacts::load_tombstone(&profile.database, &account).unwrap();
    assert!(tombstone.is_some());
    contacts::replace(&profile.database, &account, None, &record).unwrap();
    assert_eq!(held_name(&profile.database, &account), None);
}

#[test]
fn delete_in_removes_the_row_of_an_account_with_no_contact() {
    let profile = Profile::new();
    let unknown = stranger(3);
    plant_row_for_a_test(&profile.database, &unknown, &[1, 1, b'x']).unwrap();
    profile
        .database
        .transaction(|transaction| delete_in(transaction, &unknown))
        .unwrap();
    assert_eq!(raw(&profile.database, &unknown), None);
}

fn set_device(database: &Database, key: &DeviceAuthPublicKey, text: &str) {
    let name = name(text);
    database
        .transaction::<_, StoreError>(|transaction| set_device_in(transaction, key, &name))
        .unwrap();
}

fn clear_device(database: &Database, key: &DeviceAuthPublicKey) {
    database
        .transaction::<_, StoreError>(|transaction| clear_device_in(transaction, key))
        .unwrap();
}

fn device_name(database: &Database, key: &DeviceAuthPublicKey) -> Option<String> {
    load_device(database, key)
        .unwrap()
        .map(LocalName::into_string)
}

fn device_keys<const N: usize>() -> [DeviceAuthPublicKey; N] {
    std::array::from_fn(|_| mothers::device_auth_public_key())
}

#[test]
fn the_record_name_of_a_device_is_its_own_prefix_and_the_whole_key_in_lower_case_hex() {
    let [key] = device_keys();
    let digits = key
        .serialize()
        .iter()
        .fold(String::new(), |mut digits, byte| {
            write!(digits, "{byte:02x}").unwrap();
            digits
        });
    assert_eq!(digits.len(), 66);
    assert_eq!(
        device_record_name(&key),
        format!("local-name.v1.device.{digits}")
    );
}

#[test]
fn the_name_of_a_device_is_set_replaced_and_cleared_under_its_key_alone() {
    let mut profile = Profile::new();
    let [named, other] = device_keys();
    let account = hold(&profile.database, 1);
    set(&profile.database, &account, "Mum").unwrap();
    set_device(&profile.database, &named, "Laptop");
    set_device(&profile.database, &named, "Phone");
    set_device(&profile.database, &other, "Desk");
    profile.restart();

    assert_eq!(
        device_name(&profile.database, &named).as_deref(),
        Some("Phone")
    );
    assert_eq!(
        profile
            .database
            .get(&device_record_name(&named))
            .unwrap()
            .as_deref()
            .map(Vec::as_slice),
        Some(&b"\x01\x05Phone"[..]),
        "the one layout of a local name"
    );

    clear_device(&profile.database, &named);
    clear_device(&profile.database, &named);

    assert_eq!(device_name(&profile.database, &named), None);
    assert_eq!(
        device_name(&profile.database, &other).as_deref(),
        Some("Desk")
    );
    assert_eq!(
        held_name(&profile.database, &account).as_deref(),
        Some("Mum")
    );
}

#[test]
fn a_damaged_name_of_a_device_is_malformed_until_a_set_or_a_clear() {
    let profile = Profile::new();
    let [key] = device_keys();
    let damage = || {
        RawRecords::put(&profile.database, &device_record_name(&key), &[9, 9, 9]).unwrap();
        assert_eq!(
            load_device(&profile.database, &key).err(),
            Some(StoreError::Contact(ContactError::LocalNameMalformed))
        );
    };
    damage();
    set_device(&profile.database, &key, "Laptop");
    assert_eq!(
        device_name(&profile.database, &key).as_deref(),
        Some("Laptop")
    );
    damage();
    clear_device(&profile.database, &key);
    assert_eq!(device_name(&profile.database, &key), None);
}

#[test]
fn the_names_of_unlisted_devices_go_and_every_other_local_name_stays() {
    let profile = Profile::new();
    let [listed, unlisted, unnamed] = device_keys();
    let account = hold(&profile.database, 1);
    set(&profile.database, &account, "Mum").unwrap();
    set_device(&profile.database, &listed, "Laptop");
    set_device(&profile.database, &unlisted, "Old phone");

    profile
        .database
        .transaction::<_, StoreError>(|transaction| {
            drop_unlisted_devices_in(transaction, &[unnamed, listed])
        })
        .unwrap();

    assert_eq!(
        device_name(&profile.database, &listed).as_deref(),
        Some("Laptop")
    );
    assert_eq!(device_name(&profile.database, &unlisted), None);
    assert_eq!(
        held_name(&profile.database, &account).as_deref(),
        Some("Mum")
    );
}

#[test]
fn a_row_shows_no_name_for_a_malformed_one_and_passes_every_other_answer_on() {
    let text = |read| shown(read).map(|name| name.map(LocalName::into_string));
    assert_eq!(
        text(Err(StoreError::Contact(ContactError::LocalNameMalformed))),
        Ok(None)
    );
    assert_eq!(
        text(Ok(Some(name("Laptop")))),
        Ok(Some("Laptop".to_owned()))
    );
    assert_eq!(text(Ok(None)), Ok(None));
    for other in [
        StoreError::RecordAuthentication,
        StoreError::Contact(ContactError::ContactMalformed),
    ] {
        assert_eq!(text(Err(other)), Err(other));
    }
}
