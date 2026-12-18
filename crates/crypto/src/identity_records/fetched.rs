// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of the `DeviceList`s that nodes served in the fetch of rule R3:
//! one list ([`FetchedDeviceList`]) and every answer of one rotation
//! ([`FetchedAnswers`]), the inputs of
//! [`crate::session::send_ready::SendReadyConfirmation`] that name where a
//! list came from (ADR 0011 section 2.6.5; ADR 0025 section 9.7).
//!
//! A value is made only by [`FetchedDeviceList::from_node`] or
//! [`FetchedAnswers::from_node`], which take the `DirectoryCharter`, so only
//! `pigeon-directory` (the one fetch of the workspace) and this crate can make
//! one (ADR 0004 section 3). The bytes are unverified: the decision verifies
//! them in full.

use pigeon_directory_charter::DirectoryCharter;

use crate::account::AccountId;
use crate::error::RecordError;

/// The `DeviceList` bytes a node served for `account_id`, not verified yet.
/// Public data.
///
/// The fields are private and the type has no `Clone`, `Copy`, `Default`,
/// `From` or `Serialize`, so a value exists only through [`Self::from_node`]
/// and a decision spends the one list a fetch returned.
pub struct FetchedDeviceList {
    account_id: AccountId,
    bytes: Vec<u8>,
}

impl FetchedDeviceList {
    /// The list `bytes` a node served when asked for the list of `account_id`.
    /// The charter proves that the caller is the R3 fetch.
    #[must_use]
    pub const fn from_node(
        account_id: &AccountId,
        bytes: Vec<u8>,
        _charter: &DirectoryCharter,
    ) -> Self {
        Self {
            account_id: *account_id,
            bytes,
        }
    }

    /// The signed bytes the node served, not verified yet.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The account the fetch asked for.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// The bytes, given up to the set of answers of the same fetch.
    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// A fetched list made without the charter, for the tests of a crate that
    /// may not depend on the charter.
    #[cfg(feature = "test-support")]
    #[must_use]
    pub const fn for_tests(account_id: &AccountId, bytes: Vec<u8>) -> Self {
        Self {
            account_id: *account_id,
            bytes,
        }
    }
}

/// Whether the rotation of the R3 fetch reached every node it meant to ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the two ends of a rotation: a new one has to break every caller that matches it"
)]
pub enum AskedNodes {
    /// Every node of the rotation was asked once, in order; a node that did
    /// not answer is no answer.
    Every,
    /// The caller ended the rotation before its last node (a cancel or a
    /// cut-off): the answers are only a part of what the rotation would give,
    /// so the decision never confirms on them.
    StoppedEarly,
}

/// Every answer one rotation of the R3 fetch returned for one account, in the
/// order the nodes were asked, unverified. Public data.
///
/// A set is made only by [`Self::from_node`], which takes the
/// `DirectoryCharter` and refuses a list fetched for another account. It has
/// private fields, no way to remove or read an answer, and no `Clone`,
/// `Copy`, `Default`, `From`, `Debug`, `Serialize` or iteration, so a fork that
/// one node served reaches the decision whatever the other nodes served
/// (ADR 0025 section 9.7).
pub struct FetchedAnswers {
    account_id: AccountId,
    lists: Vec<Vec<u8>>,
    asked: AskedNodes,
}

impl FetchedAnswers {
    /// The set of the lists `fetched`, every answer of one rotation for
    /// `account_id`, with how the rotation ended. The charter proves that the
    /// caller is the R3 fetch.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when a list was fetched for another
    /// account; nothing is kept.
    pub fn from_node(
        account_id: &AccountId,
        fetched: Vec<FetchedDeviceList>,
        asked: AskedNodes,
        _charter: &DirectoryCharter,
    ) -> Result<Self, RecordError> {
        Self::collect(account_id, fetched, asked)
    }

    /// The account every list was fetched for.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }

    /// How many answers the rotation returned.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.lists.len()
    }

    /// Whether no node answered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }

    /// Whether every node was asked.
    #[must_use]
    pub const fn asked(&self) -> AskedNodes {
        self.asked
    }

    /// The answers in the order asked, for the decision of this crate only.
    pub(crate) fn lists(&self) -> &[Vec<u8>] {
        &self.lists
    }

    /// A set made without the charter, for the tests of a crate that may not
    /// depend on the charter.
    ///
    /// # Errors
    ///
    /// As [`Self::from_node`].
    #[cfg(feature = "test-support")]
    pub fn for_tests(
        account_id: &AccountId,
        fetched: Vec<FetchedDeviceList>,
        asked: AskedNodes,
    ) -> Result<Self, RecordError> {
        Self::collect(account_id, fetched, asked)
    }

    /// The one place that checks the account of every list and keeps the bytes.
    fn collect(
        account_id: &AccountId,
        fetched: Vec<FetchedDeviceList>,
        asked: AskedNodes,
    ) -> Result<Self, RecordError> {
        if fetched.iter().any(|list| list.account_id() != account_id) {
            return Err(RecordError::WrongAccount);
        }
        Ok(Self {
            account_id: *account_id,
            lists: fetched
                .into_iter()
                .map(FetchedDeviceList::into_bytes)
                .collect(),
            asked,
        })
    }
}

#[cfg(test)]
mod tests;
