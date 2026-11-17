// SPDX-License-Identifier: AGPL-3.0-only
//! The trust record of a contact in the `SQLCipher` database (spec section 3.2,
//! "Verification"): every state round trips through its one canonical encoding,
//! a value that is not canonical is refused whole and never written over, and a
//! change is a compare-and-swap that a moved state refuses.
//!
//! The database and the identity keys are real (a `SQLCipher` file, the
//! ML-DSA-87 keys of two seeds); the store only compares their bytes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::mailbox_common;

use mailbox_common::{hex, new_database, real_keys, reopen};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::RecordSigner;
use pigeon_crypto::seed::Seed;
use pigeon_store::correspondents::trust::{PqKeyBytes, TrustRecord};
use pigeon_store::correspondents::{contains, trust};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};

const SEED_ONE: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const SEED_TWO: &[u8] = b"0bcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const PASSWORD: &str = "trust test password";

/// The bytes of a layout: format 1, then the fields in the order of the module
/// documentation.
const FORMAT_ONE: u8 = 1;

/// The account of `seed`, from the product signer over its two keys.
fn account_of(seed: &[u8]) -> AccountId {
    let seed = Seed::from_provisioning(seed).unwrap();
    let (identity, identity_pq) = (seed.identity().unwrap(), seed.identity_pq().unwrap());
    *RecordSigner::new(&identity, &identity_pq)
        .unwrap()
        .keys()
        .account_id()
}

fn pq_key_of(seed: &[u8]) -> PqKeyBytes {
    *Seed::from_provisioning(seed)
        .unwrap()
        .identity_pq()
        .unwrap()
        .public_key()
        .unwrap()
        .as_bytes()
}

fn record_name(account_id: &AccountId) -> String {
    format!("trust.v1.{}", hex(account_id.as_bytes()))
}

fn record(
    verified: bool,
    conflict: Option<&PqKeyBytes>,
    acknowledged: Option<&PqKeyBytes>,
) -> TrustRecord {
    TrustRecord::new(verified, conflict, acknowledged).unwrap()
}

/// A database that is empty, with the account of the tests.
fn fresh() -> (tempfile::TempDir, Database, AccountId) {
    let (_, database_key, _) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (_, database) = new_database(&directory, &database_key);
    (directory, database, account_of(SEED_ONE))
}

fn stored_bytes(database: &Database, account: &AccountId) -> Option<Vec<u8>> {
    database
        .get(&record_name(account))
        .unwrap()
        .map(|bytes| bytes.to_vec())
}

/// The canonical bytes of the state "verified, no conflict, no acknowledged key".
fn verified_bytes() -> Vec<u8> {
    vec![FORMAT_ONE, 1, 0, 0]
}

#[test]
fn a_trust_record_round_trips_every_state() {
    let (one, two) = (pq_key_of(SEED_ONE), pq_key_of(SEED_TWO));
    let keys = [None, Some(&one), Some(&two)];
    let mut valid_states = 0;
    for verified in [false, true] {
        for conflict in keys {
            for acknowledged in keys {
                let Ok(state) = TrustRecord::new(verified, conflict, acknowledged) else {
                    continue;
                };
                let bytes = state.encode();
                assert_eq!(TrustRecord::decode(&bytes).unwrap(), state);
                assert_eq!(TrustRecord::decode(&bytes).unwrap().encode(), bytes);
                valid_states += 1;
            }
        }
    }
    // Unverified: 3 (conflict none, one, two; no acknowledged key) minus the
    // default state = 2. Verified: 3 x 3 minus the two equal pairs = 7.
    assert_eq!(valid_states, 9);
}

#[test]
fn a_trust_record_survives_a_restart_under_its_hex_name() {
    let (root_key, database_key, wrapped) = real_keys(PASSWORD);
    let directory = tempfile::tempdir().unwrap();
    let (path, database) = new_database(&directory, &database_key);
    let account = account_of(SEED_ONE);
    let state = record(true, Some(&pq_key_of(SEED_TWO)), None);

    trust::replace(&database, &account, None, &state).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    assert_eq!(
        trust::load(&database, &account).unwrap(),
        Some(state.clone())
    );
    assert_eq!(stored_bytes(&database, &account), Some(state.encode()));
}

#[test]
fn an_account_without_a_record_has_no_trust_state() {
    let (_directory, database, account) = fresh();
    trust::replace(&database, &account, None, &record(true, None, None)).unwrap();

    assert_eq!(trust::load(&database, &account_of(SEED_TWO)).unwrap(), None);
}

#[test]
fn a_trust_record_is_not_a_correspondent_record() {
    let (_directory, database, account) = fresh();

    trust::replace(&database, &account, None, &record(true, None, None)).unwrap();

    assert!(!contains(&database, &account).unwrap());
    assert_eq!(
        database.names_with_prefix("correspondent.v1.").unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn a_trust_record_with_a_trailing_byte_is_refused() {
    let mut bytes = verified_bytes();
    bytes.push(0);
    assert_eq!(
        TrustRecord::decode(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );

    let mut with_key = record(true, Some(&pq_key_of(SEED_ONE)), None).encode();
    with_key.push(0);
    assert_eq!(
        TrustRecord::decode(&with_key),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_trust_record_with_a_short_key_is_refused() {
    let mut bytes = record(true, Some(&pq_key_of(SEED_ONE)), None).encode();
    bytes.pop();
    assert_eq!(
        TrustRecord::decode(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );

    let mut acknowledged = record(true, None, Some(&pq_key_of(SEED_ONE))).encode();
    acknowledged.pop();
    assert_eq!(
        TrustRecord::decode(&acknowledged),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );

    // A tag that announces a key and no byte after it.
    assert_eq!(
        TrustRecord::decode(&[FORMAT_ONE, 1, 1]),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_trust_record_with_another_format_or_tag_is_refused() {
    for bytes in [
        vec![],
        vec![FORMAT_ONE],
        vec![2, 1, 0, 0],
        vec![FORMAT_ONE, 2, 0, 0],
        vec![FORMAT_ONE, 1, 2],
        vec![FORMAT_ONE, 1, 0, 2],
    ] {
        assert_eq!(
            TrustRecord::decode(&bytes),
            Err(StoreError::Contact(ContactError::TrustMalformed))
        );
    }
}

#[test]
fn a_default_state_record_is_refused() {
    // Unverified, no conflict, no acknowledged key is an absent record.
    assert_eq!(
        TrustRecord::decode(&[FORMAT_ONE, 0, 0, 0]),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
    assert_eq!(
        TrustRecord::new(false, None, None),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn an_acknowledged_key_without_verified_is_refused() {
    let key = pq_key_of(SEED_ONE);
    assert_eq!(
        TrustRecord::new(false, None, Some(&key)),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
    let mut bytes = vec![FORMAT_ONE, 0, 0, 1];
    bytes.extend_from_slice(&key);
    assert_eq!(
        TrustRecord::decode(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_conflict_equal_to_the_acknowledged_key_is_refused() {
    let key = pq_key_of(SEED_ONE);
    assert_eq!(
        TrustRecord::new(true, Some(&key), Some(&key)),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
    let mut bytes = vec![FORMAT_ONE, 1, 1];
    bytes.extend_from_slice(&key);
    bytes.push(1);
    bytes.extend_from_slice(&key);
    assert_eq!(
        TrustRecord::decode(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_trust_replace_refuses_a_moved_state() {
    let (_directory, database, account) = fresh();
    let verified = record(true, None, None);
    let marked = record(true, Some(&pq_key_of(SEED_TWO)), None);
    let reconfirmed = record(true, None, Some(&pq_key_of(SEED_TWO)));
    trust::replace(&database, &account, None, &verified).unwrap();
    // Another writer marks the contact after this writer read `verified`.
    trust::replace(&database, &account, Some(&verified), &marked).unwrap();

    let lost = trust::replace(&database, &account, Some(&verified), &reconfirmed);

    assert_eq!(lost, Err(StoreError::Contact(ContactError::TrustChanged)));
    assert_eq!(stored_bytes(&database, &account), Some(marked.encode()));
}

#[test]
fn a_trust_replace_of_an_absent_state_refuses_a_record_that_appeared() {
    let (_directory, database, account) = fresh();
    let first = record(true, None, None);
    let second = record(false, Some(&pq_key_of(SEED_TWO)), None);
    trust::replace(&database, &account, None, &first).unwrap();

    let lost = trust::replace(&database, &account, None, &second);

    assert_eq!(lost, Err(StoreError::Contact(ContactError::TrustChanged)));
    assert_eq!(stored_bytes(&database, &account), Some(first.encode()));
}

#[test]
fn a_malformed_trust_record_is_never_overwritten() {
    let (_directory, database, account) = fresh();
    let damaged = [FORMAT_ONE, 1, 0, 0, 0];
    database.put(&record_name(&account), &damaged).unwrap();
    let new = record(true, Some(&pq_key_of(SEED_TWO)), None);

    assert_eq!(
        trust::load(&database, &account),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
    assert_eq!(
        trust::replace(&database, &account, None, &new),
        Err(StoreError::Contact(ContactError::TrustChanged))
    );
    assert_eq!(
        trust::replace(&database, &account, Some(&record(true, None, None)), &new),
        Err(StoreError::Contact(ContactError::TrustChanged))
    );
    assert_eq!(stored_bytes(&database, &account), Some(damaged.to_vec()));
}

#[test]
fn a_trust_write_in_a_transaction_is_stored_with_it_or_not_at_all() {
    let (_directory, database, account) = fresh();
    let state = record(true, None, None);
    let marked = record(true, Some(&pq_key_of(SEED_TWO)), None);

    let rolled_back = database.transaction(|transaction| {
        trust::replace_in(transaction, &account, None, &state)?;
        assert_eq!(trust::load_in(transaction, &account)?, Some(state.clone()));
        Err::<(), _>(StoreError::Contact(ContactError::TrustChanged))
    });
    assert_eq!(
        rolled_back,
        Err(StoreError::Contact(ContactError::TrustChanged))
    );
    assert_eq!(trust::load(&database, &account).unwrap(), None);

    database
        .transaction(|transaction| {
            trust::replace_in(transaction, &account, None, &state)?;
            trust::replace_in(transaction, &account, Some(&state), &marked)
        })
        .unwrap();
    assert_eq!(trust::load(&database, &account).unwrap(), Some(marked));
}

#[test]
fn the_debug_of_a_trust_record_holds_no_key_byte() {
    let key = pq_key_of(SEED_ONE);
    let printed = format!("{:?}", record(true, Some(&key), None));

    assert!(printed.contains("verified: true"));
    assert!(printed.len() < 100, "no key is printed: {printed}");
}

/// Every state a writer produces, as `(verified, conflict, acknowledged)`: the
/// default state is an absent record and is checked apart.
fn written_states() -> Vec<(bool, Option<PqKeyBytes>, Option<PqKeyBytes>)> {
    let (one, two) = (pq_key_of(SEED_ONE), pq_key_of(SEED_TWO));
    vec![
        (true, None, None),
        (false, Some(one), None),
        (true, Some(one), None),
        (true, None, Some(two)),
        (true, Some(one), Some(two)),
    ]
}

/// The records that come back from the bytes and from the database for each
/// written state, beside the state they must report.
fn read_back_states() -> Vec<(TrustRecord, bool, Option<PqKeyBytes>, Option<PqKeyBytes>)> {
    let (_directory, database, account) = fresh();
    let mut read_back = Vec::new();
    for (verified, conflict, acknowledged) in written_states() {
        let state = record(verified, conflict.as_ref(), acknowledged.as_ref());
        read_back.push((
            TrustRecord::decode(&state.encode()).unwrap(),
            verified,
            conflict,
            acknowledged,
        ));
        let stored = trust::load(&database, &account).unwrap();
        trust::replace(&database, &account, stored.as_ref(), &state).unwrap();
        read_back.push((
            trust::load(&database, &account).unwrap().unwrap(),
            verified,
            conflict,
            acknowledged,
        ));
    }
    read_back
}

#[test]
fn a_trust_record_reports_the_verified_bit_after_a_decode_and_after_a_replace() {
    for (state, verified, _, _) in read_back_states() {
        assert_eq!(state.verified(), verified);
    }
}

#[test]
fn a_trust_record_reports_its_conflict_key_after_a_decode_and_after_a_replace() {
    for (state, _, conflict, _) in read_back_states() {
        assert_eq!(state.conflict(), conflict.as_ref());
    }
}

#[test]
fn a_trust_record_reports_its_acknowledged_key_after_a_decode_and_after_a_replace() {
    for (state, _, _, acknowledged) in read_back_states() {
        assert_eq!(state.acknowledged(), acknowledged.as_ref());
    }
}
