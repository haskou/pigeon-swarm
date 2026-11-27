// SPDX-License-Identifier: AGPL-3.0-only
//! The format record of a profile database.
//!
//! A family of [`StoreError`](super::StoreError): its variants are data-free and
//! carry no key, record content or path.

use thiserror::Error;

/// The format record of a profile database (module `database::profile_format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProfileFormatError {
    /// The database has no format record. A profile written by this code always
    /// has one, so the file is not one of this format: the open is refused and
    /// nothing is written or migrated.
    #[error("the profile database has no format record")]
    Missing,
    /// The format record is not exactly the format this build writes (another
    /// number, another length): the open is refused and nothing is rewritten.
    #[error("the profile database is not in a format this build opens")]
    Unknown,
    /// A generic writer or remover was given the name of the format record.
    /// Nothing was changed; only the creation of the profile writes it.
    #[error("the record name is reserved for the profile format")]
    ReservedRecordName,
}
