// SPDX-License-Identifier: AGPL-3.0-only
//! The members in memory follow what the commands of the owner write beside the running
//! node (ADR 0039 section 2.3). The node looks for new rows of
//! [`member_changes`](crate::records::member_changes) every second, never for a request.

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;
use rusqlite::Connection;

use super::{Members, reader};
use crate::{
    records::{
        RecordStoreError,
        database::open_reader_without_cache,
        device_list::DevicePurge,
        identity_doc::SqliteIdentityDocStore,
        member_changes::{self, News},
    },
    store::lock,
};

/// The time between two looks: a command is taken within two seconds.
pub(crate) const LOOK_EVERY: Duration = Duration::from_secs(1);

/// The place of the node in the table of changes of one private network.
pub(crate) struct MemberWatch {
    docs: Arc<SqliteIdentityDocStore>,
    members: Arc<Members>,
    /// Deletes the intro queue of a device that is no longer active: the commands of the
    /// owner cannot, because the node counts the queues in memory.
    purge: Arc<dyn DevicePurge>,
    /// Read-only, and used by nothing else: a look waits for no request.
    pub(super) changes: Connection,
    /// The last row whose account was read. It moves only after that read.
    pub(super) place: i64,
}

impl MemberWatch {
    /// Follows the file at `path`, whose documents `docs` holds, from the row that was
    /// the newest when `members` were read.
    ///
    /// # Errors
    /// [`RecordStoreError::Database`] when the file cannot be opened.
    pub(crate) fn open(
        path: &Path,
        docs: Arc<SqliteIdentityDocStore>,
        members: Arc<Members>,
        purge: Arc<dyn DevicePurge>,
    ) -> Result<Self, RecordStoreError> {
        Ok(Self {
            docs,
            purge,
            changes: open_reader_without_cache(path)?,
            place: members.read_up_to,
            members,
        })
    }

    /// Reads every account again that changed since the last look. What cannot be read is
    /// logged and tried again at the next look; a damage closes the network, and then
    /// there is nothing to follow.
    pub(crate) fn look(&mut self) {
        if self.members.health.is_closed() {
            return;
        }
        if let Err(error) = self.follow() {
            self.members.health.unread(&error);
        }
    }

    fn follow(&mut self) -> Result<(), RecordStoreError> {
        if lock(&self.members.held).is_behind() {
            return self.read_every_account();
        }
        match member_changes::after(&self.changes, self.place)? {
            News::Gap => self.read_every_account(),
            News::Rows(rows) => {
                for (place, account_id) in rows {
                    self.read_again(&account_id)?;
                    self.place = place;
                }
                Ok(())
            }
        }
    }

    /// Reads every account that the file or the memory has, also after one that cannot be
    /// read; the first failure is the answer. The place and the count of the losses are
    /// taken before, so a change or a loss meanwhile is not passed over.
    fn read_every_account(&mut self) -> Result<(), RecordStoreError> {
        let (losses, held) = {
            let held = lock(&self.members.held);
            (held.losses(), held.account_ids())
        };
        let (newest, accounts) = {
            let transaction = self.changes.unchecked_transaction()?;
            let newest = member_changes::newest(&transaction)?;
            let accounts = reader::accounts(&transaction, self.members.limits.accounts)?;
            (newest, accounts)
        };
        // Those that left come first: a full table takes nobody in before one goes out.
        let left = held
            .iter()
            .filter(|account_id| accounts.binary_search(account_id).is_err());
        let mut unread = Ok(());
        for account_id in left.chain(&accounts) {
            if let Err(error) = self.read_again(account_id) {
                self.members.health.note(&error);
                if self.members.health.is_closed() {
                    return Err(error);
                }
                unread = unread.and(Err(error));
            }
        }
        unread?;
        self.place = newest;
        lock(&self.members.held).caught_up(losses);
        Ok(())
    }

    /// Its keys are forgotten too: the owner may have removed the account, and brought it
    /// in again with another ML-DSA key.
    fn read_again(&self, account_id: &[u8; ACCOUNT_ID_BYTES]) -> Result<(), RecordStoreError> {
        self.docs.forget(account_id);
        for device_id in self.members.refresh(account_id).read()? {
            self.purge.purged(account_id, device_id);
        }
        Ok(())
    }
}

/// Looks every `every`, forever: spawn it and abort the task at shutdown. A look reads
/// files, so it runs on the blocking pool.
pub(crate) async fn run_member_watch(watch: Arc<Mutex<MemberWatch>>, every: Duration) {
    let mut ticks = tokio::time::interval(every);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let watch = Arc::clone(&watch);
        if let Err(error) = tokio::task::spawn_blocking(move || lock(&watch).look()).await {
            tracing::error!(%error, "a look for changed members failed");
        }
    }
}
