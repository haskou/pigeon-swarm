// SPDX-License-Identifier: AGPL-3.0-only
//! The two records the activation of a linked device writes next to the
//! carried grants, in the same transaction (ADR 0025 sections
//! 2.8.5 and 2.8.6):
//!
//! - `linking.listed.v1`, the version of the `DeviceList` that listed this
//!   device when the linking ended. It is the floor of the listing check of
//!   the publication tail: a node that serves an older list than the one that
//!   listed the device is never taken as proof that the device is still
//!   listed, not even after a restart that dropped the in-memory linking
//!   ([`Profile::listing_seen_at_activation`]).
//! - `linking.overflow.v1`, the count of the write grants that did not fit the
//!   provisioning (ADR 0025 section 2.8.6, "Counting"). It exists only when
//!   the provisioning announced more grants than it carried, and it is what
//!   [`Profile::grants_pending`] reports: the new device never silently
//!   lacks write permissions (requirement R14, "never silent"). This version
//!   neither sends the overflow batches of that section nor reads them, so the
//!   count stays open; the new device reaches each of those contacts by a
//!   first message, whose answer gives the grant again (spec sections 3.2,
//!   step 4, and 3.8.11). The batch reader, once built, counts against this
//!   record and removes it when the set is complete.
//!
//! # Layouts
//!
//! Both are public data inside `SQLCipher`, like the other bookkeeping
//! records, and both are read strictly: any other length or format byte is
//! refused whole, never read as "nothing to wait for".
//!
//! ```text
//! linking.listed.v1    format (1) = 1 | version (8, BE, at least 1)                     9 bytes
//! linking.overflow.v1  format (1) = 1 | initiator (32) | expected (4, BE)
//!                      | received (4, BE)                                              41 bytes
//! ```
//!
//! `initiator` is the sender device key hash (ADR 0025 section 2.8.2) of the
//! device that sent the provisioning; only a batch from that device counts.
//! `expected` is `total_grant_count - grant_count` and is at least 1;
//! `received` is below `expected` while the record exists.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};
use pigeon_crypto::device_auth::DEVICE_ADDRESS_HASH_LEN;
use pigeon_store::{database::Transaction, error::StoreError};

use super::{Profile, ProfileError, StoredRecord};

/// The name of the record of the listing version.
pub(crate) const LISTED_RECORD: &str = "linking.listed.v1";

/// The name of the record of the overflow count (ADR 0025 section 2.8.6).
pub(crate) const OVERFLOW_RECORD: &str = "linking.overflow.v1";

/// The layout version byte of both records.
const FORMAT: u8 = 1;

/// Length of `linking.listed.v1`: the format byte and a `u64`.
const LISTED_LEN: usize = 1 + 8;

/// Length of `linking.overflow.v1`: ADR 0025 section 2.8.6, "exactly 41 bytes".
const OVERFLOW_LEN: usize = 1 + DEVICE_ADDRESS_HASH_LEN + 4 + 4;

/// Whether the provisioning that linked this device left write grants out
/// (ADR 0025 section 2.8.6, "What the user sees"). This version does not send
/// or read the overflow batches, so nothing more arrives from the device that
/// linked this one: each missing grant comes back by the first-message path
/// (spec section 3.8.11). Public data. New variants may be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GrantsPending {
    /// No count is open: the provisioning carried every grant, or the user
    /// dismissed the notice.
    Complete,
    /// The provisioning carried fewer grants than the account holds: the
    /// count of `expected` grants of the overflow is open, with `received`
    /// of them counted. No overflow batch is sent or read in this version, so
    /// `received` stays 0; the contacts of the missing grants are reached by a
    /// first message (spec section 3.8.11).
    Arriving {
        /// Grants of the overflow that arrived and were counted.
        received: u32,
        /// Grants of the overflow the provisioning announced.
        expected: u32,
    },
    /// A count record exists and cannot be read as exactly what the SDK
    /// writes. It is shown as incomplete, never as complete.
    Incomplete,
}

/// The version of the `DeviceList` that listed this device, as
/// `linking.listed.v1` stores it. It has the one encoding and the one strict
/// decoding of the record, like [`OverflowCount`], so the activation, the
/// reader and the tests share one layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListedVersion(u64);

impl ListedVersion {
    fn encode(self) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put_u64(self.0);
        record.finish()
    }

    /// `None` for anything but exactly the layout above, or a version of 0
    /// (no `DeviceList` has version 0, so the SDK never writes it). A
    /// fixed-width layout has one encoding, so the exact length and the format
    /// byte are its canonical gate.
    fn decode(record: &[u8]) -> Option<Self> {
        let version = Self::parse(record).ok()?;
        (version.0 > 0).then_some(version)
    }

    fn parse(record: &[u8]) -> Result<Self, LayoutError> {
        let mut reader = RecordReader::open_exact(record, FORMAT, LISTED_LEN)?;
        let version = Self(reader.u64()?);
        reader.finish()?;
        Ok(version)
    }
}

/// The count of the overflow a provisioning announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OverflowCount {
    initiator: [u8; DEVICE_ADDRESS_HASH_LEN],
    expected: u32,
    received: u32,
}

impl OverflowCount {
    /// A count that waits for `expected` grants from `initiator` and has
    /// received none.
    const fn announced(initiator: [u8; DEVICE_ADDRESS_HASH_LEN], expected: u32) -> Self {
        Self {
            initiator,
            expected,
            received: 0,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut record = RecordWriter::new(FORMAT);
        record.put(&self.initiator);
        record.put_u32(self.expected);
        record.put_u32(self.received);
        record.finish()
    }

    /// `None` for anything but exactly the layout above, a zero `expected`, or
    /// a `received` that is not below `expected` (a record the SDK removes
    /// instead of writing). The exact length and the format byte are the
    /// canonical gate of this fixed-width layout.
    fn decode(record: &[u8]) -> Option<Self> {
        let count = Self::parse(record).ok()?;
        (count.expected > 0 && count.received < count.expected).then_some(count)
    }

    fn parse(record: &[u8]) -> Result<Self, LayoutError> {
        let mut reader = RecordReader::open_exact(record, FORMAT, OVERFLOW_LEN)?;
        let count = Self {
            initiator: reader.array()?,
            expected: reader.u32()?,
            received: reader.u32()?,
        };
        reader.finish()?;
        Ok(count)
    }
}

/// What the activation of a linked device records about the linking, written
/// in the transaction that stores the carried grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActivationRecords {
    listed_version: u64,
    overflow: Option<OverflowCount>,
}

impl ActivationRecords {
    /// The records of a linking whose verified `DeviceList` was at
    /// `listed_version`, whose provisioning was sent by the device with key
    /// hash `initiator`, announced `total_grants` and carried `carried_grants`.
    /// The overflow record exists only when more were announced than carried.
    pub(crate) fn of(
        listed_version: u64,
        initiator: [u8; DEVICE_ADDRESS_HASH_LEN],
        total_grants: u32,
        carried_grants: usize,
    ) -> Self {
        let expected = u32::try_from(carried_grants)
            .ok()
            .and_then(|carried| total_grants.checked_sub(carried))
            .filter(|expected| *expected > 0);
        Self {
            listed_version,
            overflow: expected.map(|expected| OverflowCount::announced(initiator, expected)),
        }
    }

    /// Writes the records inside `transaction`, before the grants, so a
    /// refusal of either rolls both back. The database is the staging
    /// database of this activation: a record that is already there means it is
    /// not, and the write fails.
    pub(crate) fn write(&self, transaction: &Transaction<'_>) -> Result<(), StoreError> {
        insert(
            transaction,
            LISTED_RECORD,
            &ListedVersion(self.listed_version).encode(),
        )?;
        if let Some(overflow) = &self.overflow {
            insert(transaction, OVERFLOW_RECORD, &overflow.encode())?;
        }
        Ok(())
    }
}

fn insert(transaction: &Transaction<'_>, name: &str, value: &[u8]) -> Result<(), StoreError> {
    if transaction.put_if_absent(name, value)? {
        Ok(())
    } else {
        Err(StoreError::DatabaseFile)
    }
}

impl Profile {
    /// The version of the `DeviceList` that listed this device when its
    /// linking ended: the floor of the listing check of
    /// [`resume_new_device_keys`](crate::new_device_draft::resume_new_device_keys).
    /// `None` for a profile that no linking activated.
    ///
    /// # Errors
    /// [`ProfileError::StoredRecordMalformed`] (`ListingVersion`) for a record
    /// that is not exactly what the activation writes; [`ProfileError::Store`]
    /// when it cannot be read.
    pub(crate) fn listing_seen_at_activation(&self) -> Result<Option<u64>, ProfileError> {
        let Some(record) = self.database.get(LISTED_RECORD)? else {
            return Ok(None);
        };
        ListedVersion::decode(&record)
            .map(|listed| Some(listed.0))
            .ok_or_else(|| StoredRecord::ListingVersion.malformed())
    }

    /// Whether the provisioning that linked this device left write grants out
    /// (ADR 0025 section 2.8.6, "What the user sees"): it carried fewer grants
    /// than the account holds and the count is open. A record that cannot be
    /// read is [`GrantsPending::Incomplete`], never [`GrantsPending::Complete`].
    /// This version sends and reads no overflow batch: the missing grants come
    /// back by the first-message path (spec section 3.8.11), never through
    /// this count.
    ///
    /// The time limit of the notice (`LV13` after activation) belongs to the
    /// reader of the batches, which is not built yet; this call reports the
    /// record.
    ///
    /// # Errors
    /// [`ProfileError::Store`] when the record cannot be read.
    pub fn grants_pending(&self) -> Result<GrantsPending, ProfileError> {
        Ok(match self.database.get(OVERFLOW_RECORD)? {
            None => GrantsPending::Complete,
            Some(record) => {
                OverflowCount::decode(&record).map_or(GrantsPending::Incomplete, |count| {
                    GrantsPending::Arriving {
                        received: count.received,
                        expected: count.expected,
                    }
                })
            }
        })
    }

    /// Plants `value` under `name`, as a damaged or foreign record would be.
    #[cfg(test)]
    pub(crate) fn plant_record(&self, name: &str, value: &[u8]) {
        self.database.put(name, value).unwrap();
    }

    /// Plants the listing record of an activation at `version`.
    #[cfg(test)]
    pub(crate) fn plant_listing_seen_at_activation(&self, version: u64) {
        self.plant_record(LISTED_RECORD, &ListedVersion(version).encode());
    }

    /// Removes the listing record, as a profile no linking activated lacks it.
    #[cfg(test)]
    pub(crate) fn forget_listing_seen_at_activation(&self) {
        self.database.delete(LISTED_RECORD).unwrap();
    }

    /// The bytes stored under `name`.
    #[cfg(test)]
    pub(crate) fn stored_record(&self, name: &str) -> Option<Vec<u8>> {
        self.database.get(name).unwrap().map(|bytes| bytes.to_vec())
    }
}

#[cfg(test)]
mod tests;
