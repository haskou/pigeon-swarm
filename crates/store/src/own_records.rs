// SPDX-License-Identifier: AGPL-3.0-only
//! The records the profile published about itself: the exact signed
//! `IdentityDoc` and `DeviceList` bytes (spec section 3.1, ADR 0014 section
//! 2.4, PS-478).
//!
//! **Why the bytes are kept.** `XEdDSA` and ML-DSA signatures are randomized,
//! so signing a record again at the same version yields different bytes, and
//! every receiver that holds the first copy reports the second as an
//! equivocation (a fork of the account). The profile therefore stores the
//! bytes it published, before the first request leaves, and hands those exact
//! bytes out afterwards; it never signs a version twice. A newer version
//! replaces them through [`replace`].
//!
//! The store keeps the bytes and the two versions; it verifies no signature.
//! The caller derives the versions from the **verified** bytes and verifies
//! the bytes it reads back, so an edited record is caught where the keys are
//! known. Both records are public data.
//!
//! One record, `own.records.v1`, holds the two so they are written together
//! or not at all. Layout, all integers big endian:
//!
//! ```text
//! format (1)                = 1 (listing confirmed) or 2 (listing unconfirmed)
//! identity_doc_version (8)
//! device_list_version (8)
//! identity_doc_len (4)      1..=MAX_SIGNED_RECORD_BYTES
//! device_list_len (4)       1..=MAX_SIGNED_RECORD_BYTES
//! identity_doc bytes, device_list bytes
//! ```
//!
//! The value is canonical: [`load`] refuses anything [`OwnRecords`]' encoder
//! would not have written (format byte, lengths, trailing bytes), checking
//! every length against the cap before it reads with it.
//!
//! **The unconfirmed mark** (ADR 0025 section 2.8.4, the recovery paragraph,
//! point 1; card PS-733). A recovery from the seed makes a profile whose
//! `DeviceList` may have reached a node without the device knowing. The mark
//! says so: it is set in the very write that first stores the list, so it is
//! stored with the list and read with it, and a kill of the application at any
//! point leaves both or neither. The format byte carries it, one value for
//! each state (`1` confirmed, which is byte for byte what every record written
//! before the mark holds, `2` unconfirmed), and any other value is local
//! corruption: nothing is rewritten over it. [`replace`] sets the mark only
//! as the first write of the records (`expected` is `None`); it clears it only
//! with the very same bytes, so the mark never moves with a version.
//!
//! **Replacing is a compare-and-swap**, as for contacts ([`crate::contacts`]):
//! [`replace`] writes only if the stored value is still exactly `expected`, in
//! one statement, and refuses on its own a new value whose versions go down or
//! whose bytes differ at an equal version (which would be a fork).

use crate::contacts::{MAX_SIGNED_RECORD_BYTES, SignedRecord};
use crate::database::{Database, RecordWriter, Transaction};
use crate::error::{OwnRecordError, StoreError};
use crate::own_device_notices;
use pigeon_crypto::identity_records::device_list::observation::transition::ObservedTransition;

/// The name of the record in the database.
const RECORD_NAME: &str = "own.records.v1";
/// The format byte of records whose listing is confirmed (the only one written
/// before PS-733).
const FORMAT_CONFIRMED: u8 = 1;
/// The format byte of records whose listing is unconfirmed (the mark).
const FORMAT_UNCONFIRMED: u8 = 2;
/// Width of a stored version.
const VERSION_LEN: usize = 8;
/// Width of a stored length.
const LENGTH_LEN: usize = 4;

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
        let mut out = Vec::with_capacity(
            1 + 2 * VERSION_LEN + 2 * LENGTH_LEN + doc.bytes().len() + list.bytes().len(),
        );
        out.push(if self.listing_unconfirmed {
            FORMAT_UNCONFIRMED
        } else {
            FORMAT_CONFIRMED
        });
        out.extend_from_slice(&doc.version().to_be_bytes());
        out.extend_from_slice(&list.version().to_be_bytes());
        // Both lengths are at most `MAX_SIGNED_RECORD_BYTES` (checked by
        // `SignedRecord::new`), which fits a `u32`.
        out.extend_from_slice(&u32_length(doc.bytes()).to_be_bytes());
        out.extend_from_slice(&u32_length(list.bytes()).to_be_bytes());
        out.extend_from_slice(doc.bytes());
        out.extend_from_slice(list.bytes());
        out
    }

    fn decode(record: &[u8]) -> Result<Self, StoreError> {
        let mut reader = Reader(record);
        let listing_unconfirmed = match reader.take_byte()? {
            FORMAT_CONFIRMED => false,
            FORMAT_UNCONFIRMED => true,
            _ => return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed)),
        };
        let doc_version = reader.take_u64()?;
        let list_version = reader.take_u64()?;
        let doc_len = reader.take_length()?;
        let list_len = reader.take_length()?;
        let doc = signed(doc_version, reader.take(doc_len)?)?;
        let list = signed(list_version, reader.take(list_len)?)?;
        reader.finish()?;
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
    SignedRecord::new(version, bytes.to_vec())
        .map_err(|_| StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
}

/// A length that is at most [`MAX_SIGNED_RECORD_BYTES`].
fn u32_length(bytes: &[u8]) -> u32 {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX)
}

/// Reads the fields of a record front to back; every shortfall is the same
/// error.
struct Reader<'record>(&'record [u8]);

impl<'record> Reader<'record> {
    fn take(&mut self, len: usize) -> Result<&'record [u8], StoreError> {
        let (taken, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))?;
        self.0 = rest;
        Ok(taken)
    }

    fn take_byte(&mut self) -> Result<u8, StoreError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
    }

    fn take_u64(&mut self) -> Result<u64, StoreError> {
        let bytes = <[u8; VERSION_LEN]>::try_from(self.take(VERSION_LEN)?)
            .map_err(|_| StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// A stored length, checked against the cap before anything is read with
    /// it.
    fn take_length(&mut self) -> Result<usize, StoreError> {
        let bytes = <[u8; LENGTH_LEN]>::try_from(self.take(LENGTH_LEN)?)
            .map_err(|_| StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))?;
        let len = usize::try_from(u32::from_be_bytes(bytes))
            .map_err(|_| StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))?;
        if len > MAX_SIGNED_RECORD_BYTES {
            return Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed));
        }
        Ok(len)
    }

    /// Nothing may follow the last field.
    fn finish(self) -> Result<(), StoreError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(StoreError::OwnRecord(OwnRecordError::OwnRecordsMalformed))
        }
    }
}

/// The records the profile published, or `None` when it published none.
///
/// # Errors
///
/// [`OwnRecordError::OwnRecordsMalformed`] for a record that is not exactly what
/// this module writes (nothing is rewritten over it), [`StoreError::Sqlite`].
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
    /// transition of another list proves nothing (review SL-PS804 L1).
    List(&'a ObservedTransition),
    /// The profile has no baseline yet (an unconfirmed recovery signs rounds
    /// before its baseline exists, ADR 0027 section 2.6): no anchor may be
    /// stored.
    NoBaseline,
    /// The list bytes do not change, only the mark does (the confirmation of
    /// a recovery's listing): the new list must be the stored one.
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
/// match `observed`; [`StoreError::Sqlite`].
pub fn replace(
    database: &Database,
    expected: Option<&OwnRecords>,
    new: &OwnRecords,
    observed: Observed<'_>,
) -> Result<(), StoreError> {
    replace_with(database, expected, new, observed)
}

/// As [`replace`], inside a [`Transaction`]: the write is stored with the other
/// writes of the transaction or not at all (PS-710: the keys a `DeviceList`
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
    writer: &impl RecordWriter,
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
