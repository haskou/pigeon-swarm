// SPDX-License-Identifier: AGPL-3.0-only
//! Plants for the tests of the fan-out state: they write and read the stored
//! fan-out record of an account without the checks of the activation, so a test
//! can have carried correspondents without a linking and can damage a record.

use pigeon_crypto::account::ACCOUNT_ID_LEN;
use pigeon_store::grant_fanout;

use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// Writes the empty fan-out record of `account`, the way the activation of
    /// a linked device does, for the tests that need a profile with carried
    /// correspondents without a linking.
    ///
    /// # Errors
    /// [`SdkError::Store`] as the store's writer.
    pub(crate) fn plant_fanout(&self, account: &[u8; ACCOUNT_ID_LEN]) -> Result<(), SdkError> {
        Ok(self
            .database
            .transaction(|transaction| grant_fanout::add_pending_in(transaction, account))?)
    }

    /// Stores `value` as the fan-out record of `account` without any check, to
    /// plant a damaged record for the tests of the fail-closed reading.
    ///
    /// # Errors
    /// [`SdkError::Store`] as the store's writer.
    pub(crate) fn plant_damaged_fanout(
        &self,
        account: &[u8; ACCOUNT_ID_LEN],
        value: &[u8],
    ) -> Result<(), SdkError> {
        Ok(self
            .database
            .put(&grant_fanout::record_name(account), value)?)
    }

    /// The bytes stored as the fan-out record of `account`, if any.
    ///
    /// # Errors
    /// [`SdkError::Store`] as the store's reader.
    pub(crate) fn stored_fanout(
        &self,
        account: &[u8; ACCOUNT_ID_LEN],
    ) -> Result<Option<Vec<u8>>, SdkError> {
        Ok(self
            .database
            .get(&grant_fanout::record_name(account))?
            .map(|bytes| bytes.to_vec()))
    }
}
