// SPDX-License-Identifier: AGPL-3.0-only
//! The records the profile published about itself: the exact signed `IdentityDoc` and
//! `DeviceList` bytes (spec section 3.1, ADR 0014 section 2.4, ADR 0025 section 2.8.4).
//!
//! The bytes are kept because `XEdDSA` and ML-DSA signatures are randomized: signing a version
//! again gives other bytes, which every holder of the first copy reports as a fork. The profile
//! stores the bytes before the first request leaves, hands out those exact bytes and never signs
//! a version twice. The store verifies no signature; the caller derives the versions from verified
//! bytes and verifies what it reads back.
//! One record, `own.records.v1` (format 1 listing confirmed, 2 unconfirmed). [`load`] refuses
//! anything the encoder would not write and checks every length against `MAX_SIGNED_RECORD_BYTES`
//! before it reads with it. The unconfirmed mark is set only in the first write of the records and
//! cleared only with the same bytes; any other format byte is local corruption.
//! [`replace`] is a compare-and-swap on `expected` and refuses lower versions and other bytes at
//! an equal version. Layout and the mark: ADR 0025 section 2.8.7, `own_records.rs`.

use pigeon_core::record::{LayoutError, RecordReader, RecordWriter};

use crate::contacts::{MAX_SIGNED_RECORD_BYTES, SignedRecord};
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{OwnRecordError, StoreError};
use crate::own_device_notices;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

/// The name of the record in the database.
const RECORD_NAME: &str = "own.records.v1";
/// The format byte of records whose listing is confirmed.
const FORMAT_CONFIRMED: u8 = 1;
/// The format byte of records whose listing is unconfirmed (the mark).
const FORMAT_UNCONFIRMED: u8 = 2;

/// The two records the profile published, exactly as signed. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct OwnRecords {
    identity_doc: SignedRecord,
    device_list: SignedRecord,
    /// The mark of the module documentation.
    listing_unconfirmed: bool,
}

impl OwnRecords {
    /// The own `IdentityDoc` and `DeviceList` as published, with the listing
    /// confirmed (no mark).
    #[must_use]
    pub const fn new(identity_doc: SignedRecord, device_list: SignedRecord) -> Self {
        Self {
            identity_doc,
            device_list,
            listing_unconfirmed: false,
        }
    }

    /// The same records with the unconfirmed mark set: the `DeviceList` may
    /// have reached a node and no verified list a node serves has shown the
    /// device listed yet (ADR 0025 section 2.8.4, the recovery paragraph).
    #[must_use]
    pub fn with_unconfirmed_listing(self) -> Self {
        Self {
            listing_unconfirmed: true,
            ..self
        }
    }

    /// The same records with the mark cleared.
    #[must_use]
    pub fn with_confirmed_listing(self) -> Self {
        Self {
            listing_unconfirmed: false,
            ..self
        }
    }

    /// Whether the unconfirmed mark is set.
    #[must_use]
    pub const fn listing_unconfirmed(&self) -> bool {
        self.listing_unconfirmed
    }

    /// The own `IdentityDoc`, with the version the caller verified in it.
    #[must_use]
    pub const fn identity_doc(&self) -> &SignedRecord {
        &self.identity_doc
    }

    /// The own `DeviceList`, with the version the caller verified in it.
    #[must_use]
    pub const fn device_list(&self) -> &SignedRecord {
        &self.device_list
    }

    /// Whether replacing `self` by `newer` goes forward on both records: a
    /// higher version, or the very same bytes. Other bytes at an equal version
    /// would be a second signature of one version. The mark is only ever
    /// cleared by the very same bytes (it never moves with a version), and
    /// never set here: only the first write of the records sets it.
    fn is_followed_by(&self, newer: &Self) -> bool {
        let follows = |old: &SignedRecord, new: &SignedRecord| {
            new.version() > old.version()
                || (new.version() == old.version() && new.bytes() == old.bytes())
        };
        let same_bytes =
            self.identity_doc == newer.identity_doc && self.device_list == newer.device_list;
        let (was_set, is_set) = (self.listing_unconfirmed, newer.listing_unconfirmed);
        // Set only if it was set; cleared only with the same bytes.
        let mark_allowed = (was_set || !is_set) && (!was_set || is_set || same_bytes);
        mark_allowed
            && follows(&self.identity_doc, &newer.identity_doc)
            && follows(&self.device_list, &newer.device_list)
    }

    fn encode(&self) -> Vec<u8> {
        let (doc, list) = (&self.identity_doc, &self.device_list);
        let mut out = RecordWriter::new(if self.listing_unconfirmed {
            FORMAT_UNCONFIRMED
        } else {
            FORMAT_CONFIRMED
        });
        out.put_u64(doc.version());
        out.put_u64(list.version());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.put_u32(u32_length(doc.bytes()));
        out.put_u32(u32_length(list.bytes()));
        out.put(doc.bytes());
        out.put(list.bytes());
        out.finish()
    }

    fn decode(record: &[u8]) -> Result<Self, StoreError> {
        // The first byte is the format and the mark at once: the kit opens one
        // format, so it is picked here first.
        let (format, listing_unconfirmed) = match record.first() {
            Some(&FORMAT_CONFIRMED) => (FORMAT_CONFIRMED, false),
            Some(&FORMAT_UNCONFIRMED) => (FORMAT_UNCONFIRMED, true),
            _ => return Err(malformed()),
        };
        let mut reader = RecordReader::open(record, format).map_err(layout)?;
        let doc_version = reader.u64().map_err(layout)?;
        let list_version = reader.u64().map_err(layout)?;
        // Both lengths come before both bodies, so no prefixed read fits.
        let doc_len = take_length(&mut reader)?;
        let list_len = take_length(&mut reader)?;
        let doc = signed(doc_version, reader.take(doc_len).map_err(layout)?)?;
        let list = signed(list_version, reader.take(list_len).map_err(layout)?)?;
        reader.finish().map_err(layout)?;
        let records = Self::new(doc, list);
        Ok(if listing_unconfirmed {
            records.with_unconfirmed_listing()
        } else {
            records
        })
    }
}

/// A signed record, with the contact error of its constructor made the error
/// of this module.
fn signed(version: u64, bytes: &[u8]) -> Result<SignedRecord, StoreError> {
    SignedRecord::new(version, bytes.to_vec()).map_err(|_| malformed())
}

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// A stored length, checked against the cap before anything is read with it.
fn take_length(reader: &mut RecordReader<'_>) -> Result<usize, StoreError> {
    let len = usize::try_from(reader.u32().map_err(layout)?).map_err(|_| malformed())?;
    if len > MAX_SIGNED_RECORD_BYTES {
        return Err(malformed());
    }
    Ok(len)
}

/// The error of a stored own record that is not exactly what its module writes. Public so that
/// a caller that finds a kept record inconsistent with what it verified reports the same error.
#[must_use]
pub const fn malformed() -> StoreError {
    StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)
}

/// Every layout refusal of the record is the one malformed error.
pub(crate) const fn layout(_: LayoutError) -> StoreError {
    malformed()
}

/// The records the profile published, or `None` when it published none.
///
/// # Errors
///
/// [`OwnRecordError::OwnRecordsMalformed`] for a record that is not exactly what
/// this module writes (nothing is rewritten over it), [`StoreError::BackendFault`].
pub fn load(database: &Database) -> Result<Option<OwnRecords>, StoreError> {
    database
        .get(RECORD_NAME)?
        .map(|record| OwnRecords::decode(&record))
        .transpose()
}

/// What the observation step of ADR 0027 did for the list that a write of the
/// own records stores. **Every writer of the own records takes one**, so a path
/// that writes a list without observing it has nothing to pass (ADR 0027
/// section 2.2, "A path that skips the step does not compile"): there is no
/// constructor from a bare list, and the write checks inside its own
/// transaction that the observation really is committed.
#[derive(Clone, Copy, Debug)]
pub enum Observed<'a> {
    /// The list changes and `transition`, the observation of that list, was
    /// committed in the same transaction ([`crate::own_device_notices::commit_in`]):
    /// the stored observed set and anchor must be the transition's, and the
    /// transition must be of a list at the version of the list written, so a
    /// transition of another list proves nothing.
    List(&'a ObservedTransition),
    /// The profile has no baseline yet (an unconfirmed recovery signs rounds
    /// before its baseline exists, ADR 0027 section 2.6): no anchor may be
    /// stored.
    NoBaseline,
    /// The list bytes do not change, only the mark (the confirmation of a
    /// recovery's listing) or the identity document (one with more networks)
    /// does: the new list must be the stored one.
    SameList,
}

/// Writes `new` as the records of the profile, if the stored ones are still
/// `expected` (`None`: still none), in one statement. `observed` says how the
/// list was observed (see [`Observed`]); the write is refused when the store
/// does not show it.
///
/// # Errors
///
/// [`OwnRecordError::OwnRecordsNotNewer`] when a version of `new` is below the one
/// in `expected`, or equal with other bytes (a second signature of one
/// version, which receivers report as a fork);
/// [`OwnRecordError::OwnRecordsChanged`] when the stored value is no longer
/// `expected` (read again and decide again; nothing was written);
/// [`OwnRecordError::OwnRecordsUnobserved`] when the stored observation does not
/// match `observed`; [`StoreError::BackendFault`].
pub fn replace(
    database: &Database,
    expected: Option<&OwnRecords>,
    new: &OwnRecords,
    observed: Observed<'_>,
) -> Result<(), StoreError> {
    replace_with(database, expected, new, observed)
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all (the keys a `DeviceList`
/// offers are recorded in the same transaction that keeps the list). A lost
/// compare-and-swap is the same [`OwnRecordError::OwnRecordsChanged`], which the
/// caller returns from its closure to roll the transaction back.
///
/// # Errors
///
/// As [`replace`].
pub fn replace_in(
    transaction: &Transaction<'_>,
    expected: Option<&OwnRecords>,
    new: &OwnRecords,
    observed: Observed<'_>,
) -> Result<(), StoreError> {
    replace_with(transaction, expected, new, observed)
}

fn replace_with(
    writer: &impl RawRecords,
    expected: Option<&OwnRecords>,
    new: &OwnRecords,
    observed: Observed<'_>,
) -> Result<(), StoreError> {
    let same_list =
        expected.is_some_and(|held| held.device_list().bytes() == new.device_list().bytes());
    let proven = match observed {
        Observed::List(transition) => {
            transition.list_version() == new.device_list().version()
                && own_device_notices::shows_observed(writer, transition)?
        }
        Observed::NoBaseline => own_device_notices::has_no_anchor(writer)?,
        Observed::SameList => same_list,
    };
    if !proven {
        return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsUnobserved));
    }
    let written = match expected {
        None => writer.put_if_absent(RECORD_NAME, &new.encode())?,
        Some(expected) => {
            if !expected.is_followed_by(new) {
                return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsNotNewer));
            }
            writer.replace_if(RECORD_NAME, &expected.encode(), &new.encode())?
        }
    };
    if written {
        Ok(())
    } else {
        Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsChanged))
    }
}
