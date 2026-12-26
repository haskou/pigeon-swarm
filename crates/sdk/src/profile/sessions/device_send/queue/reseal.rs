// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox reads and moves for the copies a node took and no acknowledgement answered
//! (ADR 0021 section 2.6.2, "Re-seal"): the awaiting records of a device, the drop of those under
//! an address the contact no longer holds, and the one read that picks why a copy that nothing
//! answered failed.

use pigeon_core::outbox::state::DropReason;
use pigeon_crypto::{account::AccountId, session::record::SessionRecordAddress};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    outbox::{self, AwaitingRecord},
    received_grants::{self, SenderAccountId},
};

use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// The copies awaiting their acknowledgement under exactly `address` that are due at `now`
    /// (unix seconds), in the order their texts were written: the stored names sort by message
    /// id, which is random. A row that is not canonical is deleted by the read.
    pub(crate) fn due_copies(
        &self,
        address: &SessionRecordAddress,
        now: u64,
    ) -> Result<Vec<AwaitingRecord>, SdkError> {
        self.sweep_contact_of(address)?;
        let settings = self.outbox_settings();
        let mut copies =
            outbox::awaiting_of_address(&self.database, address, &settings, now)?.records;
        copies.sort_by_key(|copy| copy.attempt().history_index());
        Ok(copies)
    }

    /// Whether a copy of `network` awaiting its acknowledgement under exactly `address` is due at
    /// `now` (unix seconds).
    pub(crate) fn holds_due_copy(
        &self,
        address: &SessionRecordAddress,
        network: &NetworkId,
        now: u64,
    ) -> Result<bool, SdkError> {
        self.sweep_contact_of(address)?;
        let settings = self.outbox_settings();
        Ok(outbox::holds_due_awaiting(
            &self.database,
            address,
            network.as_bytes(),
            &settings,
            now,
        )?)
    }

    /// Drops, as `DeviceNotActive`, the pending texts and the copies of `account` that await
    /// their acknowledgement under an address not in `kept` (the active holders the stored contact
    /// lists today), in a transaction of its own: a copy is never sent to a new holder of its
    /// device id. Returns how many were dropped.
    pub(crate) fn drop_outside(
        &self,
        account: &AccountId,
        kept: &[SessionRecordAddress],
    ) -> Result<usize, SdkError> {
        self.sweep_contact(account)?;
        let settings = self.outbox_settings();
        let now = self.stamp_seconds();
        Ok(self.database.transaction(|transaction| {
            outbox::drop_outside_in(
                transaction,
                &settings,
                account,
                kept,
                DropReason::DeviceNotActive,
                now,
            )
        })?)
    }

    /// Whether this device holds a write grant of any device of `account`, in any network, after the
    /// sweep of the rows that a revoked key of it left: the one read that picks the reason of a copy
    /// no acknowledgement answered. Names only, no key opened. A grant name that does not read is an
    /// error, which is never "no grant" ([`Profile::holds_a_grant_or_unreadable_name_of`] counts it
    /// as held).
    pub(crate) fn sweep_and_check_grants_of(&self, account: &AccountId) -> Result<bool, SdkError> {
        self.sweep_contact(account)?;
        let sender = SenderAccountId(*account.as_bytes());
        Ok(received_grants::holds_any_of_account(
            &self.database,
            &sender,
        )?)
    }
}
