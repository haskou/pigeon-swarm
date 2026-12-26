// SPDX-License-Identifier: AGPL-3.0-only
//! A received `DeviceList` as the write path publishes it
//! ([`write_path`](crate::records::write_path)): the decision of
//! [`decide`](super::decision::decide) outside the locks, the store and the
//! purge of [`SqliteDeviceListStore::apply`] inside one transaction.

use pigeon_crypto::device::DeviceId;
use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use pigeon_crypto::signature_gate::Slot;
use rusqlite::{Connection, Transaction};

use super::decision::{Change, Header, StoredList, decide};
use super::ports::PublishOutcome;
use super::sqlite::{SqliteDeviceListStore, read_row};
use crate::records::RecordStoreError;
use crate::records::identity_doc::{KeyCheck, check_keys};
use crate::records::members::Refresh;
use crate::records::write_path::{Decided, Publication};

/// A decision to store: the answer to give, the change that goes with it, the
/// keys that stop being the active holder of their id by it and the keys it
/// drops from the join.
#[derive(Debug)]
pub(in crate::records) struct Pending {
    outcome: PublishOutcome,
    change: Change,
    /// Purged inside the transaction and announced again after the commit
    /// (`DevicePurge::purged`). Decided on the row the change replaces, so the
    /// two calls name the same keys.
    no_longer_active: Vec<(DeviceId, DeviceAuthPublicKey)>,
    /// The keys the change drops from the join (a checkpoint floor, row
    /// D22): their floor rows are deleted in the same transaction.
    dropped: Vec<DeviceAuthPublicKey>,
}

impl Pending {
    /// The answer that goes with the change: a refused list can have one, too.
    pub(in crate::records) const fn outcome(&self) -> PublishOutcome {
        self.outcome
    }
}

/// One received list, for the account of `keys`.
pub(in crate::records) struct DeviceListPublication<'received> {
    store: &'received SqliteDeviceListStore,
    record: &'received [u8],
    header: Header,
    keys: &'received AccountKeys,
}

impl<'received> DeviceListPublication<'received> {
    pub(in crate::records) const fn new(
        store: &'received SqliteDeviceListStore,
        record: &'received [u8],
        header: Header,
        keys: &'received AccountKeys,
    ) -> Self {
        Self {
            store,
            record,
            header,
            keys,
        }
    }
}

impl Publication for DeviceListPublication<'_> {
    type Row = Option<StoredList>;
    type Change = Pending;
    type Answer = PublishOutcome;

    fn read(&self, connection: &Connection) -> Result<Self::Row, RecordStoreError> {
        read_row(connection, self.keys.account_id().as_bytes())
    }

    fn decide(
        &self,
        row: &Self::Row,
        slot: &mut Slot<'_>,
    ) -> Result<Decided<Pending, PublishOutcome>, RecordStoreError> {
        let verdict = decide(row.as_ref(), self.record, self.header, self.keys, slot)?;
        Ok(match verdict.change {
            None => Decided::Answer(verdict.outcome),
            Some(change) => {
                let no_longer_active = row
                    .as_ref()
                    .map(|previous| change.join.no_longer_active(&previous.join))
                    .unwrap_or_default();
                let dropped = row
                    .as_ref()
                    .map(|previous| change.join.dropped_since(&previous.join))
                    .unwrap_or_default();
                Decided::Write(Pending {
                    outcome: verdict.outcome,
                    change,
                    no_longer_active,
                    dropped,
                })
            }
        })
    }

    fn guard(&self, connection: &Connection) -> Result<Option<PublishOutcome>, RecordStoreError> {
        Ok(match check_keys(connection, self.keys)? {
            KeyCheck::Current => None,
            KeyCheck::AccountRemoved => Some(PublishOutcome::UnknownAccount),
            KeyCheck::KeysReplaced => Some(PublishOutcome::Invalid(RecordError::PinnedKeyChanged)),
        })
    }

    fn store(
        &self,
        transaction: &Transaction<'_>,
        _row: &Self::Row,
        pending: &Pending,
    ) -> Result<PublishOutcome, RecordStoreError> {
        // The pending change was decided on the row being replaced (the write
        // path decides again when it changed), so `no_longer_active` is current.
        self.store.apply(
            transaction,
            self.keys.account_id(),
            &pending.change,
            &pending.no_longer_active,
            &pending.dropped,
        )?;
        Ok(pending.outcome)
    }

    fn member(&self) -> Option<Refresh<'_>> {
        let members = self.store.members.as_ref()?;
        Some(members.refresh(self.keys.account_id().as_bytes()))
    }

    fn committed(&self, pending: &Pending) {
        self.store
            .purged_after_commit(self.keys.account_id(), &pending.no_longer_active);
    }

    fn missing_account(&self) -> Option<PublishOutcome> {
        Some(PublishOutcome::UnknownAccount)
    }
}
