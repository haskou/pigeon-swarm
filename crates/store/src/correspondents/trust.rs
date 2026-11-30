// SPDX-License-Identifier: AGPL-3.0-only
//! The trust record of a contact: verified or not, marked changed or not, and
//! the changed identity the user last acknowledged (spec section 3.2 and 3.6.6
//! item 3; flow F09). The rules are `pigeon_core::contacts::trust`; this module
//! keeps the layout, the [`TrustRead`] load and the [`TrustVerdict`] write.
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
use pigeon_crypto::{account::AccountId, identity_pq::PQ_PUBLIC_KEY_LEN};

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{ContactError, StoreError};
use crate::mailbox_names::hex;

/// A public ML-DSA-87 identity key, as the contact pins it (the type of the core rules).
pub use pigeon_core::contacts::trust::PqKeyBytes;

/// The prefix of a trust record name; the account id in lower-case hex follows.
const NAME_PREFIX: &str = "trust.v1.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The tag of an absent optional key and the trust byte of an unverified contact.
const NO: u8 = 0;

/// The tag of a present optional key and the trust byte of a verified contact.
const YES: u8 = 1;

/// The canonical bytes of `state`.
#[must_use]
pub fn encode_state(state: &TrustState) -> Vec<u8> {
    let mut bytes = vec![FORMAT, u8::from(state.verified())];
    push_optional_key(&mut bytes, state.conflict());
    push_optional_key(&mut bytes, state.acknowledged());
    bytes
}

/// The state of canonical bytes.
///
/// # Errors
///
/// [`ContactError::TrustMalformed`] for anything that is not the encoding of a state the store
/// writes.
pub fn decode_state(bytes: &[u8]) -> Result<TrustState, StoreError> {
    let mut reader = Reader(bytes);
    if reader.byte()? != FORMAT {
        return Err(malformed());
    }
    let verified = reader.flag()?;
    let conflict = reader.optional_key()?;
    let acknowledged = reader.optional_key()?;
    reader.finish()?;
    TrustState::new(verified, conflict.as_ref(), acknowledged.as_ref())
        .map_err(|TrustStateMalformed| malformed())
}

fn malformed() -> StoreError {
    StoreError::Contact(ContactError::TrustMalformed)
}

/// Appends the tag of `key` and, when there is one, the key.
fn push_optional_key(bytes: &mut Vec<u8>, key: Option<&PqKeyBytes>) {
    match key {
        Some(key) => {
            bytes.push(YES);
            bytes.extend_from_slice(key);
        }
        None => bytes.push(NO),
    }
}

/// A cursor over the bytes of a record; every read is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, StoreError> {
        let (first, rest) = self.0.split_first().ok_or_else(malformed)?;
        self.0 = rest;
        Ok(*first)
    }

    /// A byte that is exactly 0 or 1.
    fn flag(&mut self) -> Result<bool, StoreError> {
        match self.byte()? {
            NO => Ok(false),
            YES => Ok(true),
            _ => Err(malformed()),
        }
    }

    /// A tag and, when it is 1, the key after it.
    fn optional_key(&mut self) -> Result<Option<PqKeyBytes>, StoreError> {
        if !self.flag()? {
            return Ok(None);
        }
        let (key, rest) = self
            .0
            .split_first_chunk::<PQ_PUBLIC_KEY_LEN>()
            .ok_or_else(malformed)?;
        self.0 = rest;
        Ok(Some(*key))
    }

    /// Nothing may follow the last field.
    fn finish(&self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }
}

/// What the store holds for `account_id`: its record with the state it decodes to, or the
/// absent read (the default state).
///
/// # Errors
///
/// [`ContactError::TrustMalformed`] for a stored value that is not canonical (never read as
/// "absent"); [`StoreError::Sqlite`].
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

fn load_from(writer: &impl RecordWriter, account_id: &AccountId) -> Result<TrustRead, StoreError> {
    match writer.get(&record_name(account_id))? {
        None => Ok(TrustRead::absent(*account_id)),
        Some(stored) => TrustRead::stored(*account_id, stored.to_vec(), decode_state),
    }
}

/// Applies `verdict` to the record of its subject, if the stored bytes are still those it was
/// decided from (`None`: no record): a compare-and-swap. A verdict whose transition writes
/// nothing writes nothing.
///
/// # Errors
///
/// [`ContactError::TrustChanged`] when another writer moved the state since it was read (read
/// again and decide again; nothing was written); [`StoreError::Sqlite`].
#[expect(
    clippy::needless_pass_by_value,
    reason = "the verdict is consumed so one decision writes once (tests/trust_verdict_ui)"
)]
pub fn apply(database: &Database, verdict: TrustVerdict) -> Result<(), StoreError> {
    apply_with(database, &verdict)
}

/// As [`apply`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`ContactError::TrustChanged`], which the caller may return from its closure to
/// roll the transaction back.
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

fn apply_with(writer: &impl RecordWriter, verdict: &TrustVerdict) -> Result<(), StoreError> {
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

/// The name of the record of `account_id`: one name per account, the lower-case
/// hex of exactly its 32 bytes.
fn record_name(account_id: &AccountId) -> String {
    format!("{NAME_PREFIX}{}", hex(account_id.as_bytes()))
}
