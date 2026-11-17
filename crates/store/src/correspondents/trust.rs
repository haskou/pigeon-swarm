// SPDX-License-Identifier: AGPL-3.0-only
//! The trust record of a contact: whether the user verified its safety number,
//! whether its identity was marked as changed, and the changed identity the user
//! last acknowledged (spec section 3.2, "Verification", and section 3.6.6 item
//! 3; flow F09).
//!
//! The record lives beside the correspondent record of `super` and is not a new
//! format byte of it: a mark must be written for a held contact that is not a
//! correspondent (a stranger whose first message stored it), no receive path
//! may write the correspondent record, and [`super::contains`] stays exactly
//! format 1, so the authorization reader of grants and of the linking carrier is
//! unchanged. It is also never the contact record (`contacts`): replacing a
//! contact keeps its trust state.
//!
//! # Record name and layout
//!
//! ```text
//! trust.v1.<account id, 64 lower-case hex digits>
//!   format (1) = 1                                                     1 byte
//!   trust (1)        0 unverified, 1 verified                          1 byte
//!   conflict tag (1) 0 none, 1 changed                                 1 byte
//!   conflict key     present only with tag 1, an ML-DSA-87 key         2592 bytes
//!   acknowledged tag (1) 0 none, 1 a key was acknowledged              1 byte
//!   acknowledged key present only with tag 1                           2592 bytes
//! ```
//!
//! One account has one name, computed from the typed `AccountId` and never
//! parsed back. An absent record is the default state: unverified, no conflict,
//! no acknowledged key. The record holds public keys only.
//!
//! # Canonical form
//!
//! One state has one encoding. A tag is exactly 0 or 1, a key is present if and
//! only if its tag is 1, the length is exact and no byte follows. A value that
//! decodes is the encoding of the state it decodes to. Three states are refused
//! as malformed because no writer produces them: the default state (that is an
//! absent record), an acknowledged key without the verified bit (the user
//! acknowledges a changed identity by reconfirming it, which verifies), and a
//! conflict equal to the acknowledged key (an acknowledged key is not marked
//! again). A stored value that is not canonical is [`ContactError::TrustMalformed`]:
//! it is never read as "absent" and never written over, so damage fails closed
//! and stays visible, as for [`ContactError::CorrespondentMalformed`].
//!
//! # Writes
//!
//! A new record is written by `put_if_absent` and a changed one by `replace_if`
//! against the exact bytes the caller read, one statement each: of two writers
//! that read the same state, exactly one wins and the other gets
//! [`ContactError::TrustChanged`] and decides again.

use std::fmt;

use pigeon_crypto::{account::AccountId, identity_pq::PQ_PUBLIC_KEY_LEN};

use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{ContactError, StoreError};
use crate::mailbox_names::hex;

/// The prefix of a trust record name; the account id in lower-case hex follows.
const NAME_PREFIX: &str = "trust.v1.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The tag of an absent optional key and the trust byte of an unverified contact.
const NO: u8 = 0;

/// The tag of a present optional key and the trust byte of a verified contact.
const YES: u8 = 1;

/// A public ML-DSA-87 identity key, as the contact pins it.
pub type PqKeyBytes = [u8; PQ_PUBLIC_KEY_LEN];

/// The trust state of one contact. Public keys only; see the module
/// documentation for the canonical form.
#[derive(Clone, PartialEq, Eq)]
pub struct TrustRecord {
    verified: bool,
    conflict: Option<PqKeyBytes>,
    acknowledged: Option<PqKeyBytes>,
}

impl TrustRecord {
    /// The state of `verified`, `conflict` (the changed identity marked) and
    /// `acknowledged` (the changed identity the user last reconfirmed).
    ///
    /// # Errors
    ///
    /// [`ContactError::TrustMalformed`] for a state the store refuses: the
    /// default one, an acknowledged key without `verified`, a conflict equal to
    /// the acknowledged key.
    pub fn new(
        verified: bool,
        conflict: Option<&PqKeyBytes>,
        acknowledged: Option<&PqKeyBytes>,
    ) -> Result<Self, StoreError> {
        let is_default = !verified && conflict.is_none() && acknowledged.is_none();
        let acknowledged_unverified = !verified && acknowledged.is_some();
        let conflict_is_acknowledged = conflict.is_some() && conflict == acknowledged;
        if is_default || acknowledged_unverified || conflict_is_acknowledged {
            return Err(StoreError::Contact(ContactError::TrustMalformed));
        }
        Ok(Self {
            verified,
            conflict: conflict.copied(),
            acknowledged: acknowledged.copied(),
        })
    }

    /// Whether the user verified the safety number of the contact.
    #[must_use]
    pub const fn verified(&self) -> bool {
        self.verified
    }

    /// The identity key marked as a conflict, if the contact is marked changed.
    #[must_use]
    pub const fn conflict(&self) -> Option<&PqKeyBytes> {
        self.conflict.as_ref()
    }

    /// The changed identity key the user last acknowledged, if any.
    #[must_use]
    pub const fn acknowledged(&self) -> Option<&PqKeyBytes> {
        self.acknowledged.as_ref()
    }

    /// The canonical bytes of the record.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![FORMAT, u8::from(self.verified)];
        push_optional_key(&mut bytes, self.conflict.as_ref());
        push_optional_key(&mut bytes, self.acknowledged.as_ref());
        bytes
    }

    /// The state of canonical bytes.
    ///
    /// # Errors
    ///
    /// [`ContactError::TrustMalformed`] for anything that is not the encoding of
    /// a state the store writes.
    pub fn decode(bytes: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(bytes);
        if reader.byte()? != FORMAT {
            return Err(StoreError::Contact(ContactError::TrustMalformed));
        }
        let verified = reader.flag()?;
        let conflict = reader.optional_key()?;
        let acknowledged = reader.optional_key()?;
        reader.finish()?;
        Self::new(verified, conflict.as_ref(), acknowledged.as_ref())
    }
}

/// No key byte: the keys are public but long, and a log line has no use for them.
impl fmt::Debug for TrustRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TrustRecord")
            .field("verified", &self.verified)
            .field("conflict", &self.conflict.is_some())
            .field("acknowledged", &self.acknowledged.is_some())
            .finish()
    }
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
        let (first, rest) = self
            .0
            .split_first()
            .ok_or(StoreError::Contact(ContactError::TrustMalformed))?;
        self.0 = rest;
        Ok(*first)
    }

    /// A byte that is exactly 0 or 1.
    fn flag(&mut self) -> Result<bool, StoreError> {
        match self.byte()? {
            NO => Ok(false),
            YES => Ok(true),
            _ => Err(StoreError::Contact(ContactError::TrustMalformed)),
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
            .ok_or(StoreError::Contact(ContactError::TrustMalformed))?;
        self.0 = rest;
        Ok(Some(*key))
    }

    /// Nothing may follow the last field.
    fn finish(&self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(StoreError::Contact(ContactError::TrustMalformed))
        }
    }
}

/// The trust record of `account_id`, or `None` for the default state (no
/// record).
///
/// # Errors
///
/// [`ContactError::TrustMalformed`] for a stored value that is not canonical
/// (never read as "absent"); [`StoreError::Sqlite`].
pub fn load(
    database: &Database,
    account_id: &AccountId,
) -> Result<Option<TrustRecord>, StoreError> {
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
) -> Result<Option<TrustRecord>, StoreError> {
    load_from(transaction, account_id)
}

fn load_from(
    writer: &impl RecordWriter,
    account_id: &AccountId,
) -> Result<Option<TrustRecord>, StoreError> {
    writer
        .get(&record_name(account_id))?
        .map(|stored| TrustRecord::decode(&stored))
        .transpose()
}

/// Writes `new` as the trust record of `account_id`, if the stored state is
/// still `expected` (`None`: no record): a compare-and-swap.
///
/// # Errors
///
/// [`ContactError::TrustChanged`] when another writer moved the state since it
/// was read (read again and decide again; nothing was written);
/// [`StoreError::Sqlite`].
pub fn replace(
    database: &Database,
    account_id: &AccountId,
    expected: Option<&TrustRecord>,
    new: &TrustRecord,
) -> Result<(), StoreError> {
    replace_with(database, account_id, expected, new)
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all. A lost compare-and-swap is the same
/// [`ContactError::TrustChanged`], which the caller may return from its closure to
/// roll the transaction back.
///
/// # Errors
///
/// As [`replace`].
pub fn replace_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    expected: Option<&TrustRecord>,
    new: &TrustRecord,
) -> Result<(), StoreError> {
    replace_with(transaction, account_id, expected, new)
}

fn replace_with(
    writer: &impl RecordWriter,
    account_id: &AccountId,
    expected: Option<&TrustRecord>,
    new: &TrustRecord,
) -> Result<(), StoreError> {
    let name = record_name(account_id);
    // The bytes of `expected` are the bytes that were read: a record decodes
    // only from its own canonical encoding.
    let written = match expected {
        None => writer.put_if_absent(&name, &new.encode())?,
        Some(expected) => writer.replace_if(&name, &expected.encode(), &new.encode())?,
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
