// SPDX-License-Identifier: AGPL-3.0-only
//! A received `DeviceList` as the write path publishes it
//! ([`write_path`](crate::records::write_path)): the decision of
//! [`decide`](super::decision::decide) outside the locks, the store and the
//! purge of [`SqliteDeviceListStore::apply`] inside one transaction.

use pigeon_crypto::error::RecordError;
use pigeon_crypto::identity_records::AccountKeys;
use rusqlite::{Connection, Transaction};

use super::decision::{Change, Header, StoredList, decide};
use super::ports::PublishOutcome;
use super::sqlite::{SqliteDeviceListStore, read_row};
use crate::records::RecordStoreError;
use crate::records::identity_doc::{KeyCheck, check_keys};
use crate::records::write_path::{Decided, Publication};

/// A decision to store: the answer to give and the change that goes with it.
#[derive(Debug)]
pub(super) struct Pending {
    outcome: PublishOutcome,
    change: Change,
}

/// One received list, for the account of `keys`.
pub(super) struct DeviceListPublication<'received> {
    store: &'received SqliteDeviceListStore,
    record: &'received [u8],
    header: Header,
    keys: &'received AccountKeys,
}

impl<'received> DeviceListPublication<'received> {
    pub(super) const fn new(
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
        read_row(connection, self.keys.account_id())
    }

    fn decide(
        &self,
        row: &Self::Row,
    ) -> Result<Decided<Pending, PublishOutcome>, RecordStoreError> {
        let verdict = decide(row.as_ref(), self.record, self.header, self.keys)?;
        Ok(match verdict.change {
            None => Decided::Answer(verdict.outcome),
            Some(change) => Decided::Write(Pending {
                outcome: verdict.outcome,
                change,
            }),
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
        row: &Self::Row,
        pending: &Pending,
    ) -> Result<PublishOutcome, RecordStoreError> {
        self.store.apply(
            transaction,
            self.keys.account_id(),
            row.as_ref(),
            &pending.change,
        )?;
        Ok(pending.outcome)
    }

    fn missing_account(&self) -> Option<PublishOutcome> {
        Some(PublishOutcome::UnknownAccount)
    }
}
