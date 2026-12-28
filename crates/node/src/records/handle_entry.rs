// SPDX-License-Identifier: AGPL-3.0-only
//! The handle store (spec 3.6.4, 3.6.5): which `HandleEntry` records a node takes,
//! holds and serves, under two index kinds, per network.
//!
//! **The refusal order** is the one of the spec, cheap before expensive. The
//! entry is checked without any signature (`PendingHandleEntry::check`: steps 1
//! to 8 that need no store). Against what the node holds, still with no
//! signature: a byte-equal record is accepted as held; under a name that is
//! reserved now, only a withdrawal over a held entry goes on; an older version or
//! an older `published_at` is refused; and a record under a key where the account
//! holds nothing yet must be in a served network, of an account that the node
//! admits or that holds a place here, and fit under the slots of the key, the
//! per-account bound, the share and, for an account the node does not know, the
//! identity limit ([`HandlePublishOutcome`]). Only then do both signatures run,
//! behind the node's one verification gate, and only the `VerifiedHandleEntry`
//! they give reaches the write path ([`write`], the one function that changes the
//! table).
//!
//! **Accounts that hold records count as identities.** An account with no
//! `IdentityDoc` and no place yet takes one under `max_identities` when its
//! first record is stored, so fake accounts cannot fill the handle share for
//! free; the place is freed when its last record is deleted. An account that holds
//! a place is not new: a node closed to new identities still takes its records in
//! the networks it serves.
//!
//! A bridge never copies a handle record, and replication and the seal check
//! are not part of this store: a client is the only writer.

#[cfg(test)]
mod fixtures;
mod limits;
mod outcome;
mod publication;
mod rows;
mod schema;
mod sqlite;
mod write;

#[cfg(test)]
mod byte_counter_tests;
#[cfg(test)]
mod gate_tests;
#[cfg(test)]
mod identity_limit_tests;
#[cfg(test)]
mod share_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod work_tests;
#[cfg(test)]
mod write_path_tests;

use std::sync::Arc;

use pigeon_crypto::clock::Clock;
use pigeon_crypto::handle::index_key::IndexKind;
use pigeon_proto::directory::handle_limits::HANDLE_INDEX_KEY_BYTES;
use pigeon_proto::identity_records::{ACCOUNT_ID_BYTES, NetworkId};

use super::RecordStoreError;

pub use limits::{
    DEFAULT_RECORDS_PER_ACCOUNT, DEFAULT_SHARE_PERCENT, HandleConfig, HandleConfigError,
    HandleSettings, HandleStoreLimits, RECORDS_PER_ACCOUNT_RANGE, SHARE_PERCENT_RANGE,
    clock_skew_range, full_handle_key_range, name_key_range,
};
pub use pigeon_proto::directory::{HandlePublishOutcome, HandleRefusedStep};
pub(super) use schema::create_table;
pub use sqlite::SqliteHandleStore;
pub(super) use sqlite::remove_account_records;

/// What the handle store needs besides the file: its validated configuration and
/// the clock that `published_at` and the expiry are read against.
#[derive(Clone)]
pub struct HandleStoreSetup {
    /// The limits and rules of spec 3.6.4.
    pub config: HandleConfig,
    /// The node's clock.
    pub clock: Arc<dyn Clock>,
}

#[cfg(test)]
impl HandleStoreSetup {
    /// The default configuration and a clock a test controls, for the tests of
    /// other modules that wire a whole directory.
    pub(crate) fn for_tests() -> Self {
        Self {
            config: HandleConfig::standard().expect("the defaults are valid"),
            clock: Arc::new(pigeon_platform::clock::ManualClock::at_unix_secs(
                1_800_000_000,
            )),
        }
    }
}

/// What a client publishes: a record, the index it goes under and the key it
/// was sent under.
#[derive(Clone, Copy, Debug)]
pub struct HandlePublish<'received> {
    /// The index the key belongs to.
    pub index_kind: IndexKind,
    /// The network the record is stored in.
    pub network_id: &'received NetworkId,
    /// The key the record is sent under; the node recomputes it.
    pub index_key: [u8; HANDLE_INDEX_KEY_BYTES],
    /// The record bytes.
    pub record: &'received [u8],
}

/// One page of the records under a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlePage {
    /// Whole records as stored, in order of account id.
    pub records: Vec<Vec<u8>>,
    /// The account id to continue after when another page may exist.
    pub next_after: Option<[u8; ACCOUNT_ID_BYTES]>,
    /// The most accounts this node holds under the key that was read.
    pub key_capacity: u32,
}

/// Port: the handle records of the node.
pub trait HandleStore: Send + Sync {
    /// Applies the refusal order of spec 3.6.4 to a published record and stores
    /// it when it passes.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails or the gate is full
    /// ([`RecordStoreError::VerificationsBusy`]). Nothing was changed.
    fn publish(
        &self,
        request: &HandlePublish<'_>,
    ) -> Result<HandlePublishOutcome, RecordStoreError>;

    /// Every live record under a full-handle key: at most the slots of the key,
    /// which one page holds.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails or a stored row is corrupt.
    fn lookup(
        &self,
        network_id: &NetworkId,
        index_key: &[u8; HANDLE_INDEX_KEY_BYTES],
    ) -> Result<HandlePage, RecordStoreError>;

    /// One page of the live records under a name key, after `after_account_id`
    /// when it is given.
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database fails or a stored row is corrupt.
    fn search(
        &self,
        network_id: &NetworkId,
        name_key: &[u8; HANDLE_INDEX_KEY_BYTES],
        after_account_id: Option<&[u8; ACCOUNT_ID_BYTES]>,
    ) -> Result<HandlePage, RecordStoreError>;
}
