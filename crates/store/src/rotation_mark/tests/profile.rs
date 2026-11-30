// SPDX-License-Identifier: AGPL-3.0-only
//! A profile database on disk with its keys, so it can be reopened, and the four steps of a
//! caller of the record: read, decide with a rule of `pigeon_core::rotation::rounds`, apply, all
//! in one transaction.

use std::{cell::Cell, path::PathBuf};

use pigeon_core::rotation::rounds::{self, DueRound, MailboxSchedule, Round};
use pigeon_crypto::{
    device_auth::DeviceAuthPublicKey,
    local_protection::{
        RootKey,
        database_key::{WrappedDatabaseKey, open_database_key},
    },
};
use pigeon_proto::identity_records::NetworkId;

use crate::{
    database::{Database, Transaction},
    error::StoreError,
    rotation_mark::{apply_in, load, read_in},
    test_fixture::real_keys,
};

/// The maximum of the setting, in whole seconds (spec section 4.5.7).
pub(super) const MAXIMUM: u64 = 172_800;

/// The join of `revoked` into `mailboxes` at `now`, inside `transaction`; `deadline_of` is the
/// draw. Whether a verdict was applied.
pub(super) fn join_in(
    transaction: &Transaction<'_>,
    (revoked, mailboxes): (&[DeviceAuthPublicKey], &[NetworkId]),
    now: u64,
    deadline_of: impl FnMut(&NetworkId) -> Result<u64, StoreError>,
) -> Result<bool, StoreError> {
    let read = read_in(transaction)?;
    let Some(verdict) = rounds::join(&read, (revoked, mailboxes), (now, MAXIMUM), deadline_of)?
    else {
        return Ok(false);
    };
    apply_in(transaction, verdict)?;
    Ok(true)
}

/// The due rounds at `now` for `mailboxes` and the stored clamp and seal, inside `transaction`.
pub(super) fn due_in(
    transaction: &Transaction<'_>,
    mailboxes: &[NetworkId],
    now: u64,
) -> Result<Vec<DueRound>, StoreError> {
    let read = read_in(transaction)?;
    let (verdict, handles) = rounds::due(&read, mailboxes, (now, MAXIMUM))?;
    if let Some(verdict) = verdict {
        apply_in(transaction, verdict)?;
    }
    Ok(handles)
}

/// The link of `round` to `version`, inside `transaction`.
pub(super) fn link_in(
    transaction: &Transaction<'_>,
    round: &DueRound,
    version: u64,
) -> Result<(), StoreError> {
    let verdict = rounds::link(&read_in(transaction)?, round, version)?;
    apply_in(transaction, verdict)
}

/// The completion of `round`, inside `transaction`.
pub(super) fn complete_in(
    transaction: &Transaction<'_>,
    round: DueRound,
) -> Result<(), StoreError> {
    let verdict = rounds::complete(&read_in(transaction)?, round)?;
    apply_in(transaction, verdict)
}

pub(super) struct Profile {
    _directory: tempfile::TempDir,
    path: PathBuf,
    root_key: RootKey,
    wrapped: WrappedDatabaseKey,
    pub(super) database: Database,
}

impl Profile {
    pub(super) fn new() -> Self {
        let (root_key, database_key, wrapped) = real_keys("rotation schedule test password");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profile.db");
        let database = Database::create(&path, &database_key).unwrap();
        Self {
            _directory: directory,
            path,
            root_key,
            wrapped,
            database,
        }
    }

    /// Closes and reopens the database the way a restart does.
    pub(super) fn restart(&mut self) {
        let key = open_database_key(&self.root_key, &self.wrapped).unwrap();
        self.database = Database::open(&self.path, &key).unwrap();
    }

    /// One join in its own transaction; the draw answers `deadline` for every mailbox and counts
    /// its calls. Returns whether a verdict was applied (or the error) and the calls.
    pub(super) fn join(
        &self,
        revoked: &[DeviceAuthPublicKey],
        mailboxes: &[NetworkId],
        (now, deadline): (u64, u64),
    ) -> (Result<bool, StoreError>, usize) {
        let draws = Cell::new(0);
        let outcome = self.database.transaction(|transaction| {
            join_in(transaction, (revoked, mailboxes), now, |_| {
                draws.set(draws.get() + 1);
                Ok(deadline)
            })
        });
        (outcome, draws.get())
    }

    /// One link in its own transaction.
    pub(super) fn link(&self, round: &DueRound, version: u64) -> Result<(), StoreError> {
        self.database
            .transaction(|transaction| link_in(transaction, round, version))
    }

    /// One completion in its own transaction.
    pub(super) fn complete(&self, round: DueRound) -> Result<(), StoreError> {
        self.database
            .transaction(|transaction| complete_in(transaction, round))
    }

    /// The links of the due rounds at `now`, in order.
    pub(super) fn links(&self, mailboxes: &[NetworkId], now: u64) -> Vec<Option<u64>> {
        self.due(mailboxes, now)
            .iter()
            .map(DueRound::rotated_version)
            .collect()
    }

    /// The link of the first round the stored mark holds for `network`.
    pub(super) fn stored_link(&self, network: &NetworkId) -> Option<u64> {
        load(&self.database)
            .unwrap()
            .and_then(|mark| {
                mark.mailbox(network)
                    .and_then(|schedule| schedule.rounds().first().map(Round::rotated_version))
            })
            .flatten()
    }

    pub(super) fn due(&self, mailboxes: &[NetworkId], now: u64) -> Vec<DueRound> {
        self.database
            .transaction(|transaction| due_in(transaction, mailboxes, now))
            .unwrap()
    }

    /// The schedule the stored mark holds for `network`.
    pub(super) fn schedule(&self, network: &NetworkId) -> MailboxSchedule {
        load(&self.database)
            .unwrap()
            .unwrap()
            .mailbox(network)
            .unwrap()
            .clone()
    }

    /// The bytes of the stored record.
    pub(super) fn record_bytes(&self) -> Option<Vec<u8>> {
        self.database
            .get("own.rotation_mark.v1")
            .unwrap()
            .map(|record| record.to_vec())
    }
}
