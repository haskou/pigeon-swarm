// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a message request by the user, of one and of all (ADR 0021 section 2.7, ADR 0028
//! section 2.6): one store transaction removes what the profile kept for the request through the
//! body that an eviction uses, and writes a tombstone only where the request had removed one. An
//! accepted account is never deleted, and a request that does not read back is refused or skipped.
//!
//! The rows are `pigeon_store::message_requests`; this module joins them to the profile: the
//! transaction helper, the outbox settings and the wall clock. After the commit, and only then, the
//! in-memory lists this open fetched for each deleted account and the answers it sent to it are
//! forgotten, as for a deleted contact. Nothing is sent: the sender is told nothing, and the write
//! grant it holds at the node stays until the next rotation of the write key.

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    error::{MessageRequestError, StoreError},
    message_requests::{self, DeletedRequests, RequestListing},
};

use super::Profile;
#[cfg(test)]
use super::contact_deletion::fault_hook;
use crate::error::{DeleteRequestError, SdkError};

/// The refusal of a delete as the caller sees it: the three typed refusals, and anything else as the
/// error of the database.
fn delete_error(error: StoreError) -> DeleteRequestError {
    match error {
        StoreError::MessageRequest(MessageRequestError::NotARequest) => {
            DeleteRequestError::NotARequest
        }
        StoreError::MessageRequest(MessageRequestError::RequestAccepted) => {
            DeleteRequestError::Accepted
        }
        StoreError::MessageRequest(MessageRequestError::RequestUnreadable) => {
            DeleteRequestError::Unreadable
        }
        other => DeleteRequestError::Sdk(SdkError::from(other)),
    }
}

impl Profile {
    /// The open message requests, each with its account and the time it was first seen, read in
    /// one transaction: an accepted account is no request and a head that does not read back is
    /// counted (`pigeon_store::message_requests::listing_in`).
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database.
    pub(crate) fn listed_requests(&self) -> Result<RequestListing, SdkError> {
        Ok(self.transact_with::<_, StoreError>(message_requests::listing_in)?)
    }

    /// Deletes the message request of `account` with everything the profile kept for it, in one
    /// transaction; a tombstone is written only where the request had removed one.
    ///
    /// # Errors
    /// [`DeleteRequestError::NotARequest`] for an account with no request head,
    /// [`DeleteRequestError::Accepted`] for an accepted correspondent,
    /// [`DeleteRequestError::Unreadable`] for a request with a record that does not read back, and
    /// [`DeleteRequestError::Sdk`] for a failure of the database. No row is changed then.
    pub(crate) fn delete_message_request(
        &self,
        account: &AccountId,
    ) -> Result<(), DeleteRequestError> {
        let drop = self.queue_drop();
        self.transact_with::<_, StoreError>(|transaction| {
            drop.deleted_request(transaction, account)?;
            #[cfg(test)]
            fault_hook::fail_when_armed()?;
            Ok(())
        })
        .map_err(delete_error)?;
        self.forget_deleted(std::slice::from_ref(account));
        Ok(())
    }

    /// Deletes every message request the profile holds, in one transaction. An accepted account
    /// is skipped, and a request with a record that does not read back is skipped and counted in
    /// the result.
    ///
    /// # Errors
    /// [`SdkError::Store`] for a failure of the database. No request is deleted then.
    pub(crate) fn delete_all_message_requests(&self) -> Result<DeletedRequests, SdkError> {
        let drop = self.queue_drop();
        let deleted = self.transact_with::<_, StoreError>(|transaction| {
            let deleted = drop.deleted_requests(transaction)?;
            #[cfg(test)]
            fault_hook::fail_when_armed()?;
            Ok(deleted)
        })?;
        self.forget_deleted(deleted.removed());
        Ok(deleted)
    }

    /// Forgets the lists fetched in this open and the answers sent in it for the deleted
    /// `accounts`, so one that writes again is a first sight. The one body of the delete of a
    /// contact and of the delete of a request, after their commit.
    pub(in crate::profile) fn forget_deleted(&self, accounts: &[AccountId]) {
        for account in accounts {
            self.lists_fetched.forget_account(account);
        }
        self.intro_answers.forget_senders(|sender| {
            accounts
                .iter()
                .any(|account| sender.account_part().0 == *account.as_bytes())
        });
    }
}

#[cfg(test)]
impl Profile {
    /// Writes the head of a request for `account` first seen at `first_seen`, as a first message
    /// leaves it.
    pub(crate) fn write_request_head_for_a_test(
        &self,
        account: &AccountId,
        first_seen: u64,
    ) -> Result<(), StoreError> {
        self.transact_with::<_, StoreError>(|transaction| {
            message_requests::write_head_in(
                transaction,
                account.as_bytes(),
                &message_requests::RequestHead::new(first_seen, false),
            )
        })
    }

    /// Overwrites the contact record of `account` with bytes that are not a contact, so the
    /// request of the account does not read back.
    pub(crate) fn damage_request_contact_for_a_test(&self, account: &AccountId) {
        let name = format!(
            "contact.v1.{}",
            crate::text_display::lowercase_hex(account.as_bytes())
        );
        pigeon_store::contacts::plant_bytes_for_a_test(&self.database, &name, &[0xFF; 9]).unwrap();
    }

    /// The names of the rows of the profile file that hold `digits`, whatever their family.
    pub(crate) fn row_names_holding_for_a_test(&self, digits: &str) -> Vec<String> {
        self.database
            .names_with_prefix("")
            .unwrap()
            .into_iter()
            .filter(|name| name.contains(digits))
            .collect()
    }
}
