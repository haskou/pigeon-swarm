// SPDX-License-Identifier: AGPL-3.0-only
//! The test hook of the local names of a profile. The name rule is held at the store
//! (`pigeon_store::local_names`), the calls through the handle in `handle/tests/local_names.rs` and
//! the delete of the contact beside the other deletes.

use pigeon_crypto::account::AccountId;
use pigeon_store::local_names;

/// A damaged row, as a failing disk or another program would leave it.
const DAMAGED_ROW: [u8; 3] = [9, 9, 9];

impl super::Profile {
    /// Test only: replaces the local name of `account` by bytes the store never writes.
    pub(crate) fn damage_local_name_for_tests(&self, account: &AccountId) {
        self.database
            .put(&local_names::record_name(account), &DAMAGED_ROW)
            .unwrap();
    }
}
