// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers, read and written by the user (ADR
//! 0021 section 2.7.1). The record is `pigeon_store::message_requests`; it belongs to this profile
//! alone, so no provisioning carries it and a linked device starts with it off. What it does to a
//! message is `sessions/first_message/strangers.rs`. Nothing is sent and no row but its own is
//! touched: a request that is open stays open.

use pigeon_store::{error::StoreError, message_requests};

use super::Profile;

impl Profile {
    /// Whether the profile refuses the first messages of strangers; off when it was never set.
    ///
    /// # Errors
    /// `StrangerSettingMalformed` for a damaged record, which a receive reads as on; the failure
    /// of the database.
    pub(crate) fn refuses_strangers(&self) -> Result<bool, StoreError> {
        message_requests::refuses_strangers(&self.database)
    }

    /// Turns the setting on or off, a damaged record included.
    ///
    /// # Errors
    /// The failure of the database; the setting is as before then.
    pub(crate) fn set_refuses_strangers(&self, refuse: bool) -> Result<(), StoreError> {
        self.transact_with(|transaction| {
            message_requests::set_refuses_strangers_in(transaction, refuse)
        })
    }
}

#[cfg(test)]
impl Profile {
    /// Writes a value that is not one of the setting.
    pub(crate) fn damage_stranger_setting_for_a_test(&self) {
        message_requests::plant_stranger_setting_for_a_test(&self.database, &[0x02]).unwrap();
    }
}
