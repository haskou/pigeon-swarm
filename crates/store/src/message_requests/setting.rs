// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers (ADR 0021 section 2.7.1): one record of
//! this profile, so it holds for this device alone and no linking carries it.
//!
//! The record is `message-request.v1.refuse-strangers` with the one byte `0x01`; no record is off,
//! which is the default. Its name lies outside `names::HEAD_PREFIX`, so it is no head and never
//! counts as a request. Any other value is damage, and the two readers treat it apart: the receive
//! path reads it as on ([`receive_refuses_strangers`]), so damage lets no stranger in, and the
//! getter reports it ([`refuses_strangers`]), so the user sees it and sets the value again.

use super::names::REFUSE_STRANGERS;
use crate::database::{Database, RawRecords, Transaction};
use crate::error::{MessageRequestError, StoreError};

/// The whole value of the record while the setting is on.
const ON: [u8; 1] = [0x01];

/// The one strict read: on for exactly [`ON`], off for no record.
fn read(reader: &impl RawRecords) -> Result<bool, StoreError> {
    match reader.get(REFUSE_STRANGERS)? {
        None => Ok(false),
        Some(stored) if *stored == ON => Ok(true),
        Some(_) => Err(StoreError::MessageRequest(
            MessageRequestError::StrangerSettingMalformed,
        )),
    }
}

/// [`read`] for the receive path: a malformed value is on.
fn read_closed(reader: &impl RawRecords) -> Result<bool, StoreError> {
    match read(reader) {
        Err(StoreError::MessageRequest(MessageRequestError::StrangerSettingMalformed)) => Ok(true),
        other => other,
    }
}

/// Whether the profile refuses the first messages of strangers.
///
/// # Errors
///
/// [`MessageRequestError::StrangerSettingMalformed`] for a value this module does not write;
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn refuses_strangers(database: &Database) -> Result<bool, StoreError> {
    read(database)
}

/// Whether a receive refuses strangers: as [`refuses_strangers`], and a malformed value is on.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn receive_refuses_strangers(database: &Database) -> Result<bool, StoreError> {
    read_closed(database)
}

/// As [`receive_refuses_strangers`], inside the transaction that would store the request: a
/// setting that another handle turned on since the first read is seen here.
///
/// # Errors
///
/// As [`receive_refuses_strangers`].
pub fn receive_refuses_strangers_in(transaction: &Transaction<'_>) -> Result<bool, StoreError> {
    read_closed(transaction)
}

/// Turns the setting on or off in the caller's transaction; off removes the record. A malformed
/// record is replaced.
///
/// # Errors
///
/// [`StoreError::BackendFault`] and the authentication errors of a row.
pub fn set_refuses_strangers_in(
    transaction: &Transaction<'_>,
    refuse: bool,
) -> Result<(), StoreError> {
    if refuse {
        RawRecords::put(transaction, REFUSE_STRANGERS, &ON)
    } else {
        RawRecords::delete(transaction, REFUSE_STRANGERS).map(drop)
    }
}

/// Writes `value` as the record of the setting, whatever it is, so a test of a caller reads a
/// damaged one. For tests only: it exists under the `test-support` feature, which a dev-dependency
/// turns on (the `tools/guards` rule `store-test-support`).
///
/// # Errors
///
/// [`StoreError::BackendFault`].
#[cfg(any(test, feature = "test-support"))]
pub fn plant_stranger_setting_for_a_test(
    database: &Database,
    value: &[u8],
) -> Result<(), StoreError> {
    RawRecords::put(database, REFUSE_STRANGERS, value)
}
