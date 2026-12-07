// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox reads and moves for the copies a node took and no acknowledgement answered
//! (ADR 0021 section 2.6.2, "Re-seal"): the awaiting records of a device, the drop of those under
//! an address the contact no longer holds, and the one read that picks why a copy that nothing
//! answered failed.

use pigeon_core::outbox::state::DropReason;
use pigeon_crypto::{account::AccountId, session::record::SessionRecordAddress};
use pigeon_store::{
    outbox::{self, AwaitingRecord},
    received_grants::{self, SenderAccountId},
};

use crate::{
    error::SdkError,
    profile::{Profile, wall_clock::unix_seconds},
};

impl Profile {
    /// The copies awaiting their acknowledgement under exactly `address`, in name order. A row
    /// that is not canonical is deleted by the read.
    pub(crate) fn awaiting_copies(
        &self,
        address: &SessionRecordAddress,
    ) -> Result<Vec<AwaitingRecord>, SdkError> {
        Ok(outbox::awaiting_of_address(&self.database, address)?.records)
    }

    /// Drops, as `DeviceNotActive`, the copies of `account` that await their acknowledgement
    /// under an address not in `kept` (the active holders the stored contact lists today), in a
    /// transaction of its own: a copy is never sent to a new holder of its device id. Returns how
    /// many were dropped.
    pub(crate) fn drop_awaiting_outside(
        &self,
        account: &AccountId,
        kept: &[SessionRecordAddress],
    ) -> Result<usize, SdkError> {
        let settings = self.outbox_settings();
        let now = unix_seconds(self.wall_clock.as_ref()).unwrap_or(0);
        Ok(self.database.transaction(|transaction| {
            outbox::drop_awaiting_outside_in(
                transaction,
                &settings,
                account,
                kept,
                DropReason::DeviceNotActive,
                now,
            )
        })?)
    }

    /// Whether this device holds a write grant of any device of `account`, in any network: the
    /// one read that picks the reason of a copy no acknowledgement answered. Names only, no key
    /// opened. An error is never "no grant".
    pub(crate) fn holds_grant_of_account(&self, account: &AccountId) -> Result<bool, SdkError> {
        let sender = SenderAccountId(*account.as_bytes());
        Ok(received_grants::holds_any_of_account(
            &self.database,
            &sender,
        )?)
    }
}
