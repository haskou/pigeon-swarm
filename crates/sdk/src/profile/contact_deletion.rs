// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a contact by the user: one store transaction removes the contact record, its
//! sessions, notices, cached profile, correspondent and trust records, received grants, fan-out
//! record, queued copies and local history, and writes the tombstone (ADR 0011 section 2.6.7,
//! "The tombstone"; ADR 0021 section 2.6.1).
//!
//! The rows and their order are `pigeon_store::contact_removal`; this module joins them to the
//! profile: the transaction helper, the outbox settings and the wall clock. A failure in any
//! step leaves every row as it was. After the commit, and only then, the in-memory lists this
//! open fetched for the account and the answers it sent to it are forgotten, so the account
//! added again is a first sight. Nothing is sent: the write grant the contact holds at the node
//! stays until the next rotation of the write key.

use pigeon_crypto::account::AccountId;
use pigeon_store::error::{ContactError, StoreError};

use super::Profile;
use crate::error::SdkError;

impl Profile {
    /// Deletes the contact `account` with everything the profile keeps for it and writes its
    /// tombstone, in one transaction.
    ///
    /// # Errors
    /// [`SdkError::UnknownContact`] when the profile holds no contact for `account`; a store error
    /// for a record of the account that does not read back or a store failure. No row is
    /// changed then.
    pub(crate) fn delete_contact(&self, account: &AccountId) -> Result<(), SdkError> {
        let drop = self.queue_drop();
        self.transact_with::<_, StoreError>(|transaction| {
            drop.deleted_contact(transaction, account)?;
            #[cfg(test)]
            fault_hook::fail_when_armed()?;
            Ok(())
        })
        .map_err(sdk_error_of)?;
        self.forget_deleted(std::slice::from_ref(account));
        Ok(())
    }
}

/// The error of the call for a store error of a write on a held contact: the contact the profile
/// does not hold is [`SdkError::UnknownContact`], the one answer of every such call.
pub(super) fn sdk_error_of(error: StoreError) -> SdkError {
    match error {
        StoreError::Contact(ContactError::ContactUnknown) => SdkError::UnknownContact,
        other => SdkError::from(other),
    }
}

#[cfg(test)]
impl Profile {
    /// The tombstone the profile holds for `account`, if its contact was deleted.
    pub(crate) fn tombstone_for_a_test(
        &self,
        account: &AccountId,
    ) -> Result<Option<pigeon_store::contacts::Tombstone>, StoreError> {
        pigeon_store::contacts::load_tombstone(&self.database, account)
    }
}

#[cfg(test)]
pub(crate) mod fault_hook {
    //! The test hook of a delete of a contact or of message requests: a test arms the failure the
    //! next delete of its thread meets inside its transaction, after every family was removed.

    use super::StoreError;
    use crate::hook_slot::{self, Armed, HookSlot};

    type Fault = Box<dyn FnMut() -> Result<(), StoreError>>;

    thread_local! {
        static AFTER_FAMILIES: HookSlot<Fault> = const { hook_slot::empty() };
    }

    /// Makes every delete of this test thread meet `fault` at the end of its transaction until
    /// the guard drops; an error it returns rolls the delete back.
    pub(crate) fn set(fault: impl FnMut() -> Result<(), StoreError> + 'static) -> Armed<Fault> {
        hook_slot::arm(&AFTER_FAMILIES, Box::new(fault))
    }

    /// The failure the armed hook returns, if one is armed.
    pub(in crate::profile) fn fail_when_armed() -> Result<(), StoreError> {
        hook_slot::run(&AFTER_FAMILIES, |fault| fault()).unwrap_or(Ok(()))
    }
}
