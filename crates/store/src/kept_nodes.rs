// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes kept with a contact that was added by its card (ADR 0021 section 2.16.1, item 4;
//! ADR 0011 section 2.6.7).
//!
//! Record `kept-nodes.v1.<account id>`: the format byte `1`, the count, then each address behind a
//! one-byte length. [`KeptNodes`] holds 1 to [`MAX_KEPT_NODES`] addresses of 1 to
//! [`MAX_KEPT_ADDRESS_BYTES`] bytes, checked before any write and again on every read. That an
//! address is a canonical node address, and that no node is named twice, is the check of the caller,
//! which has the address codec. A stored row that is not exactly this is
//! [`ContactError::KeptNodesMalformed`]: never read as "no kept nodes", but the next write or the
//! removal of the account replaces or removes it unread. `contact_removal` removes the row with
//! every other family of the account. The addresses tell which nodes a contact of the user uses, so
//! no type here has `Debug`, `Display` or `Serialize`.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::account::AccountId;
use pigeon_crypto::hex;

use crate::contacts;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{ContactError, StoreError};

/// The prefix of a row of kept nodes, closed to the generic writers of the database; the account
/// id in lower-case hex follows.
pub(crate) const RESERVED_PREFIX: &str = "kept-nodes.v1.";

/// The format byte of the one layout this version writes and reads.
const FORMAT: u8 = 1;

/// The most nodes kept with one contact (ADR 0021 section 2.16.1, item 4).
pub const MAX_KEPT_NODES: usize = 3;

/// The most bytes of one kept address, the cap of an address in a contact card.
pub const MAX_KEPT_ADDRESS_BYTES: usize = 255;

/// The node addresses kept with one contact, in the order of its card, each a multiaddr in binary
/// form.
#[derive(Clone, PartialEq, Eq)]
pub struct KeptNodes(Vec<Vec<u8>>);

impl KeptNodes {
    /// The kept nodes at `addresses`: 1 to [`MAX_KEPT_NODES`] of them, each of 1 to
    /// [`MAX_KEPT_ADDRESS_BYTES`] bytes.
    ///
    /// # Errors
    ///
    /// [`ContactError::KeptNodesMalformed`] for another count or length.
    pub fn new(addresses: Vec<Vec<u8>>) -> Result<Self, StoreError> {
        let lengths_fit = addresses
            .iter()
            .all(|address| (1..=MAX_KEPT_ADDRESS_BYTES).contains(&address.len()));
        if (1..=MAX_KEPT_NODES).contains(&addresses.len()) && lengths_fit {
            Ok(Self(addresses))
        } else {
            Err(malformed())
        }
    }

    /// The addresses, in the order of the card.
    pub fn addresses(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(Vec::as_slice)
    }

    fn encode(&self) -> Result<Vec<u8>, StoreError> {
        let mut out = RecordWriter::new(FORMAT);
        // At most `MAX_KEPT_NODES` addresses, so the count fits its byte.
        out.put_u8(u8::try_from(self.0.len()).map_err(|_| malformed())?);
        for address in &self.0 {
            out.put_prefixed_u8(address).map_err(layout)?;
        }
        Ok(out.finish())
    }

    fn decode(stored: &[u8]) -> Result<Self, StoreError> {
        let mut reader = RecordReader::open(stored, FORMAT).map_err(layout)?;
        let count = reader.u8().map_err(layout)?;
        let addresses = (0..count)
            .map(|_| reader.prefixed_u8().map(<[u8]>::to_vec))
            .collect::<Result<_, _>>()
            .map_err(layout)?;
        reader.finish().map_err(layout)?;
        Self::new(addresses)
    }
}

/// What [`set_in`] did to the row of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeptNodesWrite {
    /// The account had no row.
    Stored,
    /// The account had exactly these nodes, in this order.
    Unchanged,
    /// The account had another row, or one that does not read back.
    Replaced,
}

const fn malformed() -> StoreError {
    StoreError::Contact(ContactError::KeptNodesMalformed)
}

/// Every layout refusal of the record is the one malformed error.
fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The name of the row of `account_id`: one name per account.
fn record_name(account_id: &AccountId) -> String {
    format!("{RESERVED_PREFIX}{}", hex::encode(account_id.as_bytes()))
}

/// The nodes kept with the contact `account_id`, or `None` for one that has none.
///
/// # Errors
///
/// [`ContactError::KeptNodesMalformed`] for a row that is not exactly what this module writes;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn load(database: &Database, account_id: &AccountId) -> Result<Option<KeptNodes>, StoreError> {
    database
        .get(&record_name(account_id))?
        .map(|stored| KeptNodes::decode(&stored))
        .transpose()
}

/// Keeps `nodes` with the held contact `account_id` in place of the ones it had, inside
/// `transaction`, and says what that changed. The stored row is compared as bytes and never read,
/// so a damaged one is replaced too.
///
/// # Errors
///
/// [`ContactError::ContactUnknown`] when the profile holds no contact record for the account
/// (nothing is written); [`ContactError::ContactMalformed`] for a contact record that does not
/// read back; [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn set_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
    nodes: &KeptNodes,
) -> Result<KeptNodesWrite, StoreError> {
    if contacts::account_of_claim_in(transaction, account_id.as_bytes())?.is_none() {
        return Err(StoreError::Contact(ContactError::ContactUnknown));
    }
    let (name, row) = (record_name(account_id), nodes.encode()?);
    let written = match RawRecords::get(transaction, &name)? {
        None => KeptNodesWrite::Stored,
        Some(stored) if stored.as_slice() == row => return Ok(KeptNodesWrite::Unchanged),
        Some(_) => KeptNodesWrite::Replaced,
    };
    RawRecords::put(transaction, &name, &row)?;
    Ok(written)
}

/// Removes the kept nodes of `account_id`, inside `transaction`, whether or not the account holds
/// a contact, and says whether it had any. An account with none changes nothing; a row that is not
/// canonical goes too.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn delete_in(
    transaction: &Transaction<'_>,
    account_id: &AccountId,
) -> Result<bool, StoreError> {
    RawRecords::delete(transaction, &record_name(account_id))
}

/// Stores `row` as the kept nodes of `account_id` with no check, for a test of a damaged row. It
/// exists under the `test-support` feature, which only a dev-dependency turns on.
///
/// # Errors
///
/// [`StoreError::BackendFault`].
#[cfg(feature = "test-support")]
pub fn plant_row_for_a_test(
    database: &Database,
    account_id: &AccountId,
    row: &[u8],
) -> Result<(), StoreError> {
    RawRecords::put(database, &record_name(account_id), row)
}

#[cfg(test)]
mod tests;
