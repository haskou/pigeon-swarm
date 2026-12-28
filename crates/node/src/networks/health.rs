// SPDX-License-Identifier: AGPL-3.0-only
//! Whether a set of stores may still answer. A store that meets a damaged file
//! while the node runs closes its network for the clients until the next start
//! (ADR 0038 section 2.5): the next start reads the whole file and decides.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use pigeon_platform::error_chain::chain_text;

use crate::{intro::IntroStoreError, records::RecordStoreError, store::StoreError};

/// The state of one set, shared by everything that reads its stores.
#[derive(Clone, Debug)]
pub struct SetHealth {
    /// The name of the set in the log: the folder of its files.
    name: Arc<str>,
    damaged: Arc<AtomicBool>,
}

impl SetHealth {
    /// The state of the set `name`, with no damage.
    #[must_use]
    pub(super) fn of(name: &str) -> Self {
        Self {
            name: name.into(),
            damaged: Arc::default(),
        }
    }

    /// As [`Self::of`], for the stores that are tested without a set.
    #[cfg(test)]
    pub(crate) fn for_tests(name: &str) -> Self {
        Self::of(name)
    }

    /// Whether a damage closed the set.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.damaged.load(Ordering::Acquire)
    }

    /// Logs that the file of the members could not be read, and closes the set for a
    /// damage as [`Self::note`] does. No account is named.
    pub(crate) fn unread(&self, error: &(impl StoreFailure + 'static)) {
        tracing::error!(
            network = %self.name,
            error = %chain_text(error),
            "cannot read a member of a private network"
        );
        self.note(error);
    }

    /// Logs that `count` devices of one member have no place in memory (ADR 0039
    /// section 2.4): the node refuses them. No account is named.
    pub(crate) fn devices_left_out(&self, count: usize) {
        tracing::warn!(
            network = %self.name,
            devices = count,
            "the places for the members of a private network are used up; the devices with the \
             highest ids of an account are refused"
        );
    }

    /// Logs that a member is refused because the memory does not have its state in the
    /// file. No account is named.
    pub(crate) fn members_behind(&self) {
        tracing::error!(
            network = %self.name,
            "a member of a private network is refused for now: it could not be taken into memory \
             after a change, and the node tries again every second"
        );
    }

    /// Closes the set when `error` says that a file is damaged, with one line in
    /// the log. Any other failure (a full disk, a lock timeout) may pass and
    /// changes nothing.
    pub(crate) fn note(&self, error: &(impl StoreFailure + 'static)) {
        if error.is_damage() && !self.damaged.swap(true, Ordering::AcqRel) {
            tracing::error!(
                network = %self.name,
                error = %chain_text(error),
                "a file of these stores is damaged; no client is served from them until the next start"
            );
        }
    }
}

/// A failure of a store that can tell a damaged file from any other cause.
pub(crate) trait StoreFailure: std::error::Error {
    /// Whether the file is damaged.
    fn is_damage(&self) -> bool;
}

impl StoreFailure for rusqlite::Error {
    fn is_damage(&self) -> bool {
        matches!(
            self.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase)
        )
    }
}

impl StoreFailure for StoreError {
    fn is_damage(&self) -> bool {
        match self {
            Self::Corrupt(_) | Self::UnsupportedSchema { .. } => true,
            Self::Database(error) => error.is_damage(),
            Self::Policy(_) | Self::MailboxCap(_) | Self::StandIn(_) => false,
        }
    }
}

impl StoreFailure for RecordStoreError {
    fn is_damage(&self) -> bool {
        match self {
            Self::CorruptJoin(_) | Self::InconsistentRow | Self::CorruptRecord => true,
            Self::Database(error) => error.is_damage(),
            Self::ImpossibleVerdict
            | Self::Collaborator(_)
            | Self::VerificationsBusy
            | Self::DeleteGuardOutsideTransaction => false,
        }
    }
}

impl StoreFailure for IntroStoreError {
    fn is_damage(&self) -> bool {
        match self {
            Self::QueueKeyLength => true,
            Self::Database(error) => error.is_damage(),
            Self::Policy(_) => false,
        }
    }
}

#[cfg(test)]
mod tests;
