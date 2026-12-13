// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of a `DeviceList` a node served in the fetch of rule R3: the one
//! input of [`crate::session::send_ready::SendReadyConfirmation::decide`] that
//! names where a list came from (ADR 0011 section 2.6.5).
//!
//! A value is made only by [`FetchedDeviceList::from_node`], which takes the
//! `DirectoryCharter`, so only `pigeon-directory` (the one fetch of the
//! workspace) and this crate can make one (ADR 0004 section 3). The bytes are
//! unverified: the decision verifies them in full.

use pigeon_directory_charter::DirectoryCharter;

use crate::account::AccountId;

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
