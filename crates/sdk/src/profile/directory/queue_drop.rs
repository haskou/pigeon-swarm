// SPDX-License-Identifier: AGPL-3.0-only
//! The drop of queued copies that rides on a deletion of rows of the directory domain: the
//! revocation of a device key and the removal of a contact (ADR 0011 section 2.6 point 6.5).
//! It lives here, in the lowest domain that needs it, because the deletion of session rows is
//! called from `directory` and `devices` and must end the copies of the rows it deletes in the
//! same transaction (ADR 0028 section 2.5.8).

use std::collections::BTreeSet;

use pigeon_core::outbox::{settings::OutboxSettings, state::DropReason};
use pigeon_crypto::{account::AccountId, clock::Clock, device_auth::DeviceAuthPublicKey};
use pigeon_store::{
    contact_removal,
    database::Transaction,
    error::StoreError,
    message_requests::{self, DeleteAllError, DeletedRequests, RequestName},
    outbox, revoked_keys,
};

use crate::profile::{Profile, read_setting, wall_clock::seconds_or_zero};

/// What a deletion of session rows needs to drop the queued copies of the
/// keys it deletes: the settings of the outbox and the time of the drop, which
/// is only the `finished_at` of a status record.
#[derive(Clone, Copy)]
pub(in crate::profile) struct QueueDrop {
    settings: OutboxSettings,
    now: u64,
}

impl QueueDrop {
    /// The drop of a profile at `clock`, stamped as [`seconds_or_zero`]: a drop
    /// is never refused for a clock before 1970.
    pub(in crate::profile) fn at(settings: OutboxSettings, clock: &dyn Clock) -> Self {
        Self {
            settings,
            now: seconds_or_zero(clock),
        }
    }

    /// Deletes the contact `account` with every record of it and writes its tombstone, in the
    /// caller's transaction; the queued copies and the copies awaiting their acknowledgement end
    /// as `ContactGone` at the time of this drop (ADR 0011 section 2.6.7, "The tombstone").
    pub(in crate::profile) fn deleted_contact(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
    ) -> Result<(), StoreError> {
        contact_removal::delete_contact_in(transaction, &self.settings, account, self.now)
    }

    /// Deletes the message request of `account` that the user chose, in the caller's transaction:
    /// every record of it as an eviction removes it, the queued and waiting copies ending as
    /// `ContactGone` at the time of this drop (ADR 0021 section 2.7).
    pub(in crate::profile) fn deleted_request(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
    ) -> Result<(), StoreError> {
        message_requests::delete_in(transaction, &self.settings, account.as_bytes(), self.now)
    }

    /// Deletes the message requests `named` that are still there and no other, in the caller's
    /// transaction, as [`QueueDrop::deleted_request`] deletes one. `stops` is asked before each
    /// stored head: a stop is an error, so the caller's transaction rolls back.
    pub(in crate::profile) fn deleted_requests(
        &self,
        transaction: &Transaction<'_>,
        named: &BTreeSet<RequestName>,
        stops: impl FnMut() -> bool,
    ) -> Result<DeletedRequests, DeleteAllError> {
        message_requests::delete_named_in(transaction, &self.settings, named, self.now, stops)
    }

    /// Deletes every session, received grant and unfinished copy of each of
    /// `keys` of `account`, under any device id, in the caller's transaction;
    /// the copies end as `Revoked` at the time of this drop (ADR 0011 section
    /// 2.6 point 6.5). A full outbox never blocks it.
    pub(in crate::profile) fn revoked(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
        keys: &[DeviceAuthPublicKey],
    ) -> Result<(), StoreError> {
        revoked_keys::delete_rows_in(transaction, &self.settings, account, keys, self.now)
    }

    /// Drops every queued copy of every device of `account` for `reason`, in the caller's
    /// transaction. Returns how many copies were dropped.
    pub(in crate::profile) fn dropped_account(
        &self,
        transaction: &Transaction<'_>,
        account: &AccountId,
        reason: DropReason,
    ) -> Result<usize, StoreError> {
        outbox::drop_queued_for_account(transaction, &self.settings, account, reason, self.now)
    }
}

impl Profile {
    /// The drop of the queued copies of a deleted session row, with the settings and the time
    /// of this profile.
    pub(in crate::profile) fn queue_drop(&self) -> QueueDrop {
        QueueDrop::at(
            read_setting(&self.outbox_settings),
            self.wall_clock.as_ref(),
        )
    }
}
