// SPDX-License-Identifier: AGPL-3.0-only
//! The trust record of a contact: verified or not, marked changed or not, and
//! the changed identity the user last acknowledged (ADR 0025 section 10,
//! "Verification"; flow F09). The rules are `pigeon_core::contacts::trust`;
//! this module keeps the layout, the [`TrustRead`] load and the
//! [`TrustVerdict`] write.
//!
//! Record `trust.v1.<account id>`, beside the correspondent record (a mark is
//! written for a held contact that is not a correspondent; no receive path may
//! write the correspondent record) and never the contact record, so replacing a
//! contact keeps its state. Absent is the default state; public keys only. One
//! state has one encoding: tag 0 or 1, a key only with its tag, exact length. A
//! state no writer produces ([`TrustStateMalformed`]) is
//! [`ContactError::TrustMalformed`], never read as absent, never written over.
//! A verdict is applied by `put_if_absent` or `replace_if` against the bytes it
//! carries, on the record of its subject ([`ContactError::TrustChanged`]).
//! ADR 0011 section 2.6.7.

use pigeon_core::contacts::trust::{TrustRead, TrustState, TrustStateMalformed, TrustVerdict};
use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::hex;
use pigeon_crypto::{account::AccountId, identity_pq::PQ_PUBLIC_KEY_LEN};

use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// A public ML-DSA-87 identity key, as the contact pins it (the type of the
/// core rules).
pub use pigeon_core::contacts::trust::PqKeyBytes;

/// The prefix of a trust record name, closed to the generic writers of the database; the account id
/// in lower-case hex follows.
pub(crate) const NAME_PREFIX: &str = "trust.v1.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The tag of an absent optional key and the trust byte of an unverified
/// contact.
const NO: u8 = 0;

/// The tag of a present optional key and the trust byte of a verified contact.
const YES: u8 = 1;

/// The canonical bytes of `state`.
#[must_use]
pub fn encode_state(state: &TrustState) -> Vec<u8> {
    let mut out = RecordWriter::new(FORMAT);
    out.put_u8(u8::from(state.verified()));
    put_optional_key(&mut out, state.conflict());
    put_optional_key(&mut out, state.acknowledged());
    out.finish()
}

/// The state of canonical bytes.
///
/// # Errors
///
/// [`ContactError::TrustMalformed`] for anything that is not the encoding of a
/// state the store writes.
pub fn decode_state(bytes: &[u8]) -> Result<TrustState, StoreError> {
    let mut reader = RecordReader::open(bytes, FORMAT).map_err(layout)?;
    let verified = read_flag(&mut reader)?;
    let conflict = read_optional_key(&mut reader)?;
    let acknowledged = read_optional_key(&mut reader)?;
    reader.finish().map_err(layout)?;
    TrustState::new(verified, conflict.as_ref(), acknowledged.as_ref())
        .map_err(|TrustStateMalformed| malformed())
}

fn malformed() -> StoreError {
    StoreError::Contact(ContactError::TrustMalformed)
}

/// Every layout refusal of the record is the one malformed error.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// Appends the tag of `key` and, when there is one, the key.
fn put_optional_key(out: &mut RecordWriter, key: Option<&PqKeyBytes>) {
    match key {
        Some(key) => {
            out.put_u8(YES);
            out.put(key);
        }
        None => out.put_u8(NO),
    }
}

/// A byte that is exactly 0 or 1.
fn read_flag(reader: &mut RecordReader<'_>) -> Result<bool, StoreError> {
    match reader.u8().map_err(layout)? {
        NO => Ok(false),
        YES => Ok(true),
        _ => Err(malformed()),
    }
}

/// A tag and, when it is 1, the key after it.
fn read_optional_key(reader: &mut RecordReader<'_>) -> Result<Option<PqKeyBytes>, StoreError> {
    if read_flag(reader)? {
        Ok(Some(reader.array::<PQ_PUBLIC_KEY_LEN>().map_err(layout)?))
    } else {
        Ok(None)
    }
}

/// What the store holds for `account_id`: its record with the state it decodes
/// to, or the absent read (the default state).
///
/// # Errors
///
/// [`ContactError::TrustMalformed`] for a stored value that is not canonical
/// (never read as "absent"); [`StoreError::BackendFault`].
pub fn load(database: &Database, account_id: &AccountId) -> Result<TrustRead, StoreError> {
    load_from(database, account_id)
}

/// As [`load`], inside a [`Transaction`]: the read is of the state the other
/// reads and writes of the transaction see.
///
/// # Errors
///
/// As [`load`].
pub fn load_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<TrustRead, StoreError> {
    load_from(transaction, account_id)
}

fn load_from(writer: &impl RawRecords, account_id: &AccountId) -> Result<TrustRead, StoreError> {
    match writer.get(&record_name(account_id))? {
        None => Ok(TrustRead::absent(*account_id)),
        Some(stored) => TrustRead::stored(*account_id, stored.to_vec(), decode_state),
    }
}

/// Applies `verdict` to the record of its subject, if the stored bytes are
/// still those it was decided from (`None`: no record): a compare-and-swap. A
/// verdict whose transition writes nothing writes nothing.
///
/// # Errors
///
/// [`ContactError::TrustChanged`] when another writer moved the state since it
/// was read (read again and decide again; nothing was written);
/// [`StoreError::BackendFault`].
#[expect(
    clippy::needless_pass_by_value,
    reason = "the verdict is consumed so one decision writes once (tests/trust_verdict_ui)"
)]
pub fn apply(database: &Database, verdict: TrustVerdict) -> Result<(), StoreError> {
    apply_with(database, &verdict)
}

/// As [`apply`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`ContactError::TrustChanged`], which the caller may return from its closure
/// to roll the transaction back.
///
/// # Errors
///
/// As [`apply`].
#[expect(
    clippy::needless_pass_by_value,
    reason = "the verdict is consumed so one decision writes once (tests/trust_verdict_ui)"
)]
pub fn apply_in(transaction: &Transaction<'_>, verdict: TrustVerdict) -> Result<(), StoreError> {
    apply_with(transaction, &verdict)
}

fn apply_with(writer: &impl RawRecords, verdict: &TrustVerdict) -> Result<(), StoreError> {
    let Some(next) = verdict.next_state() else {
        return Ok(());
    };
    let name = record_name(verdict.subject());
    let new = encode_state(next);
    let written = match verdict.read_bytes() {
        None => writer.put_if_absent(&name, &new)?,
        Some(read) => writer.replace_if(&name, read, &new)?,
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::Contact(ContactError::TrustChanged))
    }
}

/// Removes the trust record of `account_id`, inside `transaction`: a deleted contact keeps no
/// verified bit, no changed mark and no acknowledged key. A record that is not canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(transaction: &Transaction<'_>, account_id: &AccountId) -> Result<(), StoreError> {
    RawRecords::delete(transaction, &record_name(account_id))?;
    Ok(())
}

/// The name of the record of `account_id`: one name per account, the lower-case
/// hex of exactly its 32 bytes.
fn record_name(account_id: &AccountId) -> String {
    format!("{NAME_PREFIX}{}", hex::encode(account_id.as_bytes()))
}

/// Stores `value` as the trust record of `account_id` with no check, for a test of a row that the
/// module does not write: the generic writers refuse the name. It exists under the `test-support`
/// feature, which only a dev-dependency turns on.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
#[cfg(any(test, feature = "test-support"))]
#[inline(never)]
pub fn plant_row_for_a_test(
    database: &Database,
    account_id: &AccountId,
    value: &[u8],
) -> Result<(), StoreError> {
    RawRecords::put(database, &record_name(account_id), value)
}
