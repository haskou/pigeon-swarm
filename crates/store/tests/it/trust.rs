// SPDX-License-Identifier: AGPL-3.0-only
//! The trust record of a contact in the `SQLCipher` database (spec section 3.2,
//! "Verification"): every state round trips through its one canonical encoding,
//! a value that is not canonical is refused whole and never written over, and a
//! verdict of the core rules is applied as a compare-and-swap, on the record of
//! its subject only, that a moved state refuses.
//!
//! The database and the identity keys are real (a `SQLCipher` file, the
//! ML-DSA-87 keys of two seeds); the store only compares their bytes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::mailbox_common;

use mailbox_common::{hex, new_database, real_keys, reopen};
use pigeon_core::contacts::trust::{
    NumberCheck, Transition, TrustRead, TrustState, TrustStep, TrustVerdict, decide,
};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::mothers;
use pigeon_crypto::safety_number::SafetyNumber;
use pigeon_store::correspondents::contains;
use pigeon_store::correspondents::trust::{
    PqKeyBytes, apply, apply_in, decode_state, encode_state, load, load_in, plant_row_for_a_test,
};
use pigeon_store::database::Database;
use pigeon_store::error::{ContactError, StoreError};

/// Test accounts A, B and C of the shared mothers.
const SEED_ONE: &[u8; 64] = mothers::provisioning_a();
const SEED_TWO: &[u8; 64] = mothers::provisioning_b();
const SEED_THREE: &[u8; 64] = mothers::provisioning_c();
const PASSWORD: &str = "trust test password";

/// The bytes of a layout: format 1, then the fields in the order of the module
/// documentation.
const FORMAT_ONE: u8 = 1;

/// The account keys of the mother account of `seed`.
fn keys_of(seed: &[u8; 64]) -> AccountKeys {
    mothers::Account::of(seed).keys().clone()
}

fn account_of(seed: &[u8; 64]) -> AccountId {
    *keys_of(seed).account_id()
}

fn pq_key_of(seed: &[u8; 64]) -> PqKeyBytes {
    *mothers::Account::of(seed)
        .identity_pq_public_key()
        .as_bytes()
}

fn record_name(account_id: &AccountId) -> String {
    format!("trust.v1.{}", hex(account_id.as_bytes()))
}

fn state(
    verified: bool,
    conflict: Option<&PqKeyBytes>,
    acknowledged: Option<&PqKeyBytes>,
) -> TrustState {
    TrustState::new(verified, conflict, acknowledged).unwrap()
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

/// Another writer stores `held` as the record of `account`, whatever was there.
fn seed_record(database: &Database, account: &AccountId, held: &TrustState) {
    plant_row_for_a_test(database, account, &encode_state(held)).unwrap();
}

/// The canonical bytes of the state "verified, no conflict, no acknowledged key".
fn verified_bytes() -> Vec<u8> {
    vec![FORMAT_ONE, 1, 0, 0]
}

/// The verdict that marks the contact of `read` with the key of `seed`.
fn mark_with(read: &TrustRead, seed: &[u8; 64]) -> TrustVerdict {
    decide(read, TrustStep::Mark(&pq_key_of(seed))).unwrap()
}

fn typed_number(own: &AccountKeys, contact: &AccountKeys) -> String {
    SafetyNumber::between(own, contact)
        .unwrap()
        .digits()
        .to_owned()
}

fn number_check<'a>(
    own: &'a AccountKeys,
    contact: &'a AccountKeys,
    typed: &'a str,
) -> NumberCheck<'a> {
    NumberCheck {
        own,
        contact,
        typed,
    }
}

#[test]
fn a_trust_record_round_trips_every_state() {
    let (one, two) = (pq_key_of(SEED_ONE), pq_key_of(SEED_TWO));
    let keys = [None, Some(&one), Some(&two)];
    let mut valid_states = 0;
    for verified in [false, true] {
        for conflict in keys {
            for acknowledged in keys {
                let Ok(held) = TrustState::new(verified, conflict, acknowledged) else {
                    continue;
                };
                let bytes = encode_state(&held);
                assert_eq!(decode_state(&bytes).unwrap(), held);
                assert_eq!(encode_state(&decode_state(&bytes).unwrap()), bytes);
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
    let marked = state(false, Some(&pq_key_of(SEED_TWO)), None);

    apply(&database, mark_with(&TrustRead::absent(account), SEED_TWO)).unwrap();
    drop(database);

    let database = reopen(&path, &root_key, &wrapped);
    assert_eq!(load(&database, &account).unwrap().state(), Some(&marked));
    assert_eq!(
        stored_bytes(&database, &account),
        Some(encode_state(&marked))
    );
}

#[test]
fn an_account_without_a_record_has_no_trust_state() {
    let (_directory, database, account) = fresh();
    seed_record(&database, &account, &state(true, None, None));

    let absent = load(&database, &account_of(SEED_TWO)).unwrap();

    assert!(!absent.is_stored());
    assert_eq!(absent.state(), None);
    assert_eq!(absent.subject(), &account_of(SEED_TWO));
}

#[test]
fn a_loaded_read_carries_the_stored_bytes_and_its_subject() {
    let (_directory, database, account) = fresh();
    seed_record(&database, &account, &state(true, None, None));

    let read = load(&database, &account).unwrap();
    let verdict = decide(&read, TrustStep::Mark(&pq_key_of(SEED_TWO))).unwrap();

    assert_eq!(read.subject(), &account);
    assert_eq!(verdict.subject(), &account);
    assert_eq!(verdict.read_bytes(), Some(verified_bytes().as_slice()));
}

#[test]
fn a_trust_record_is_not_a_correspondent_record() {
    let (_directory, database, account) = fresh();

    apply(&database, mark_with(&TrustRead::absent(account), SEED_TWO)).unwrap();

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
        decode_state(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );

    let mut with_key = encode_state(&state(true, Some(&pq_key_of(SEED_ONE)), None));
    with_key.push(0);
    assert_eq!(
        decode_state(&with_key),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_trust_record_with_a_short_key_is_refused() {
    let mut bytes = encode_state(&state(true, Some(&pq_key_of(SEED_ONE)), None));
    bytes.pop();
    assert_eq!(
        decode_state(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );

    let mut acknowledged = encode_state(&state(true, None, Some(&pq_key_of(SEED_ONE))));
    acknowledged.pop();
    assert_eq!(
        decode_state(&acknowledged),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );

    // A tag that announces a key and no byte after it.
    assert_eq!(
        decode_state(&[FORMAT_ONE, 1, 1]),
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
            decode_state(&bytes),
            Err(StoreError::Contact(ContactError::TrustMalformed))
        );
    }
}

#[test]
fn a_default_state_record_is_refused() {
    // Unverified, no conflict, no acknowledged key is an absent record.
    assert_eq!(
        decode_state(&[FORMAT_ONE, 0, 0, 0]),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn an_acknowledged_key_without_verified_is_refused() {
    let key = pq_key_of(SEED_ONE);
    let mut bytes = vec![FORMAT_ONE, 0, 0, 1];
    bytes.extend_from_slice(&key);
    assert_eq!(
        decode_state(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_conflict_equal_to_the_acknowledged_key_is_refused() {
    let key = pq_key_of(SEED_ONE);
    let mut bytes = vec![FORMAT_ONE, 1, 1];
    bytes.extend_from_slice(&key);
    bytes.push(1);
    bytes.extend_from_slice(&key);
    assert_eq!(
        decode_state(&bytes),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
}

#[test]
fn a_verdict_is_refused_when_the_record_moved_since_it_was_read() {
    let (_directory, database, account) = fresh();
    seed_record(&database, &account, &state(true, None, None));
    let read = load(&database, &account).unwrap();
    let stale = mark_with(&read, SEED_TWO);
    // Another writer marks the contact after this writer read the record.
    apply(&database, mark_with(&read, SEED_THREE)).unwrap();
    let moved = stored_bytes(&database, &account);

    let lost = apply(&database, stale);

    assert_eq!(lost, Err(StoreError::Contact(ContactError::TrustChanged)));
    assert_eq!(stored_bytes(&database, &account), moved);
}

#[test]
fn a_verdict_of_an_absent_record_is_refused_when_a_record_appeared() {
    let (_directory, database, account) = fresh();
    let verdict = mark_with(&TrustRead::absent(account), SEED_TWO);
    seed_record(&database, &account, &state(true, None, None));

    let lost = apply(&database, verdict);

    assert_eq!(lost, Err(StoreError::Contact(ContactError::TrustChanged)));
    assert_eq!(stored_bytes(&database, &account), Some(verified_bytes()));
}

#[test]
fn a_verdict_decided_for_one_contact_never_writes_the_record_of_another() {
    // Contact B holds the very bytes the verdict of contact A was decided from. The verdict names
    // A, so only the record of A is compared and written: with A moved the verdict is refused
    // although B matches, and with A unmoved (the control) it writes A and leaves B alone.
    let (_directory, database, a) = fresh();
    let b = account_of(SEED_TWO);
    for account in [a, b] {
        seed_record(&database, &account, &state(true, None, None));
    }
    let verdict_for_a = |database: &Database| mark_with(&load(database, &a).unwrap(), SEED_THREE);

    let stale = verdict_for_a(&database);
    apply(
        &database,
        mark_with(&load(&database, &a).unwrap(), SEED_TWO),
    )
    .unwrap();
    let (a_before, b_before) = (stored_bytes(&database, &a), stored_bytes(&database, &b));
    assert_eq!(b_before, Some(verified_bytes()));
    assert_ne!(a_before, b_before);

    assert_eq!(
        apply(&database, stale),
        Err(StoreError::Contact(ContactError::TrustChanged))
    );
    assert_eq!(stored_bytes(&database, &a), a_before);
    assert_eq!(stored_bytes(&database, &b), b_before);

    // The control: decided from the record A holds now, the same shape of verdict writes A only.
    let fresh_for_a = verdict_for_a(&database);
    apply(&database, fresh_for_a).unwrap();
    let marked = state(true, Some(&pq_key_of(SEED_THREE)), None);
    assert_eq!(stored_bytes(&database, &a), Some(encode_state(&marked)));
    assert_eq!(stored_bytes(&database, &b), b_before);
}

#[test]
fn a_malformed_trust_record_is_never_overwritten() {
    let (_directory, database, account) = fresh();
    let damaged = [FORMAT_ONE, 1, 0, 0, 0];
    plant_row_for_a_test(&database, &account, &damaged).unwrap();

    assert_eq!(
        load(&database, &account).map(|_| ()),
        Err(StoreError::Contact(ContactError::TrustMalformed))
    );
    // A verdict decided as if there were no record meets the damaged one and writes nothing.
    assert_eq!(
        apply(&database, mark_with(&TrustRead::absent(account), SEED_TWO)),
        Err(StoreError::Contact(ContactError::TrustChanged))
    );
    assert_eq!(stored_bytes(&database, &account), Some(damaged.to_vec()));
}

#[test]
fn a_trust_write_in_a_transaction_is_stored_with_it_or_not_at_all() {
    let (_directory, database, account) = fresh();
    let marked = state(false, Some(&pq_key_of(SEED_TWO)), None);

    let rolled_back = database.transaction(|transaction| {
        apply_in(
            transaction,
            mark_with(&TrustRead::absent(account), SEED_TWO),
        )?;
        assert_eq!(load_in(transaction, &account)?.state(), Some(&marked));
        Err::<(), _>(StoreError::Contact(ContactError::TrustChanged))
    });
    assert_eq!(
        rolled_back,
        Err(StoreError::Contact(ContactError::TrustChanged))
    );
    assert!(!load(&database, &account).unwrap().is_stored());

    database
        .transaction(|transaction| {
            apply_in(
                transaction,
                mark_with(&TrustRead::absent(account), SEED_TWO),
            )
        })
        .unwrap();
    assert_eq!(load(&database, &account).unwrap().state(), Some(&marked));
}

#[test]
fn a_verify_and_a_reconfirm_of_real_keys_are_applied_and_a_second_verify_writes_nothing() {
    let (own, contact) = (keys_of(SEED_ONE), keys_of(SEED_TWO));
    let typed = typed_number(&own, &contact);
    let step = |typed| number_check(&own, &contact, typed);
    let (_directory, database, _) = fresh();
    let account = *contact.account_id();

    let verified = decide(
        &load(&database, &account).unwrap(),
        TrustStep::Verify(step(&typed)),
    )
    .unwrap();
    assert_eq!(verified.transition(), Transition::Verify);
    apply(&database, verified).unwrap();
    assert_eq!(
        stored_bytes(&database, &account),
        Some(encode_state(&state(true, None, None)))
    );

    // Marked meanwhile: the second verify was decided before the mark and writes nothing.
    let read = load(&database, &account).unwrap();
    let again = decide(&read, TrustStep::Verify(step(&typed))).unwrap();
    assert_eq!(again.transition(), Transition::Unchanged);
    apply(&database, mark_with(&read, SEED_THREE)).unwrap();
    let marked = stored_bytes(&database, &account);
    apply(&database, again).unwrap();
    assert_eq!(stored_bytes(&database, &account), marked);

    let reconfirm = decide(
        &load(&database, &account).unwrap(),
        TrustStep::Reconfirm(step(&typed)),
    )
    .unwrap();
    apply(&database, reconfirm).unwrap();
    let reconfirmed = state(true, None, Some(&pq_key_of(SEED_THREE)));
    assert_eq!(
        stored_bytes(&database, &account),
        Some(encode_state(&reconfirmed))
    );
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

/// The states that come back from the bytes and from the database for each
/// written state, beside the state they must report.
fn read_back_states() -> Vec<(TrustState, bool, Option<PqKeyBytes>, Option<PqKeyBytes>)> {
    let (_directory, database, account) = fresh();
    let mut read_back = Vec::new();
    for (verified, conflict, acknowledged) in written_states() {
        let written = state(verified, conflict.as_ref(), acknowledged.as_ref());
        read_back.push((
            decode_state(&encode_state(&written)).unwrap(),
            verified,
            conflict,
            acknowledged,
        ));
        seed_record(&database, &account, &written);
        read_back.push((
            load(&database, &account).unwrap().state().unwrap().clone(),
            verified,
            conflict,
            acknowledged,
        ));
    }
    read_back
}

#[test]
fn a_trust_record_reports_the_verified_bit_after_a_decode_and_after_a_load() {
    for (read, verified, _, _) in read_back_states() {
        assert_eq!(read.verified(), verified);
    }
}

#[test]
fn a_trust_record_reports_its_conflict_key_after_a_decode_and_after_a_load() {
    for (read, _, conflict, _) in read_back_states() {
        assert_eq!(read.conflict(), conflict.as_ref());
    }
}

#[test]
fn a_trust_record_reports_its_acknowledged_key_after_a_decode_and_after_a_load() {
    for (read, _, _, acknowledged) in read_back_states() {
        assert_eq!(read.acknowledged(), acknowledged.as_ref());
    }
}
