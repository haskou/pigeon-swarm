// SPDX-License-Identifier: AGPL-3.0-only
//! The delete of a message request by the user, of one and of many (ADR 0021 section 2.7, ADR 0028
//! section 2.6): one store transaction removes what the profile kept for the request through the
//! body that an eviction uses, and writes a tombstone only where the request had removed one. An
//! accepted account is never deleted. A request with a damaged head is deleted as a contact is, and
//! one with a damaged list of seen base keys is deleted without the rows the list named; one whose
//! contact does not read back is refused or skipped. A malformed history counter is a fault of the
//! whole profile: every delete that removes another account fails with
//! [`DeleteRequestError::HistoryUnreadable`].
//! The delete of many takes the requests the list named and no other (`RequestName`).
//! A close of the handle ends the delete of many before its next head: the transaction rolls
//! back, so every request stays, and nothing is forgotten.
//!
//! The rows are `pigeon_store::message_requests`; this module joins them to the profile: the
//! transaction helper, the outbox settings and the wall clock. After the commit, and only then, the
//! in-memory lists this open fetched for each deleted account and the answers it sent to it are
//! forgotten, as for a deleted contact. Nothing is sent: the sender is told nothing, and the write
//! grant it holds at the node stays until the next rotation of the write key.

use std::collections::BTreeSet;

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    error::{HistoryError, MessageRequestError, StoreError},
    message_requests::{self, DeleteAllError, DeletedRequests, RequestName, RequestPage},
};

use super::Profile;
#[cfg(test)]
use super::contact_deletion::fault_hook;
use crate::closing::Closing;
use crate::error::{DeleteRequestError, SdkError};
use crate::identifiers::AccountId as SdkAccountId;
use crate::messenger::MessageRequestTexts;

impl DeleteRequestError {
    /// The refusal of a delete as the caller sees it: the typed refusals, and anything else as the
    /// error of the database.
    pub(crate) fn from_store(error: StoreError) -> Self {
        match error {
            StoreError::MessageRequest(MessageRequestError::NotARequest) => Self::NotARequest,
            StoreError::MessageRequest(MessageRequestError::RequestAccepted) => Self::Accepted,
            StoreError::MessageRequest(MessageRequestError::RequestUnreadable) => Self::Unreadable,
            StoreError::History(HistoryError::HistoryMalformed) => Self::HistoryUnreadable,
            other => Self::Sdk(SdkError::from(other)),
        }
    }
}

impl Profile {
    /// The texts of the message request of `account` that wait for the user, oldest first, and
    /// whether one was not kept: everything the profile holds of them, at most 61 texts and 64 KiB.
    /// Nothing is marked as read, and nothing is sent.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `NotARequest` for an account that has no message request, with
    /// `RequestMalformed` for a request whose texts do not read back (deleting the request is the
    /// way out), and for a failure of the database.
    pub fn message_request_texts(
        &self,
        account: &SdkAccountId,
    ) -> Result<MessageRequestTexts, SdkError> {
        let texts = message_requests::texts(&self.database, account.as_crypto().as_bytes())?;
        Ok(MessageRequestTexts::of(texts))
    }

    /// The order of the open message requests, newest first, and who the requests of the page that
    /// starts at position `start` and holds at most `size` are, read in one transaction: an
    /// accepted account is no request, and a record that does not read back is counted.
    ///
    /// # Errors
    /// [`SdkError::Store`]: those of [`message_requests::page_in`].
    pub(crate) fn request_page(&self, start: usize, size: usize) -> Result<RequestPage, SdkError> {
        Ok(self.transact_with::<_, StoreError>(|transaction| {
            message_requests::page_in(transaction, start, size)
        })?)
    }

    /// Deletes the message request of `account` with everything the profile kept for it, in one
    /// transaction; a tombstone is written only where the request had removed one, or where its
    /// damaged head no longer says so.
    ///
    /// # Errors
    /// [`DeleteRequestError::NotARequest`] for an account with no request head,
    /// [`DeleteRequestError::Accepted`] for an accepted correspondent,
    /// [`DeleteRequestError::Unreadable`] for a request whose contact or history counter does not
    /// read back, [`DeleteRequestError::HistoryUnreadable`] for a malformed history counter of
    /// another conversation, and [`DeleteRequestError::Sdk`] for a failure of the database. No row
    /// is changed then.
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
        .map_err(DeleteRequestError::from_store)?;
        self.forget_deleted(std::slice::from_ref(account));
        Ok(())
    }

    /// Deletes the message requests `named` that are still there and no other, in one transaction.
    /// A named one that is gone, accepted ones included, and one that the delete of one refuses as
    /// unreadable are counted in the result. Before each stored head it asks `closing`, with no
    /// await, whether the handle closes; from the last head on, the delete goes to its commit.
    ///
    /// # Errors
    /// [`DeleteAllError::Stopped`] when the handle closes before the last stored head is reached.
    /// [`DeleteAllError::Store`] for a failure of the database, and for a malformed history
    /// counter of any conversation when another request is to be removed (the handle names that one
    /// [`DeleteRequestError::HistoryUnreadable`]). No request is deleted in any of these, and
    /// nothing is forgotten.
    pub(crate) fn delete_message_requests(
        &self,
        named: &BTreeSet<RequestName>,
        closing: &Closing,
    ) -> Result<DeletedRequests, DeleteAllError> {
        let drop = self.queue_drop();
        let deleted = self.transact_with::<_, DeleteAllError>(|transaction| {
            let deleted = drop.deleted_requests(transaction, named, || closing.is_requested())?;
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
    /// This profile with `clock` as its wall clock, which a delete reads before its transaction.
    pub(crate) fn on_wall_clock_for_a_test(
        mut self,
        clock: std::sync::Arc<dyn pigeon_crypto::clock::Clock>,
    ) -> Self {
        self.wall_clock = clock;
        self
    }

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

    /// The names of the requests on the first page of the list.
    pub(crate) fn listed_request_names_for_a_test(&self) -> BTreeSet<RequestName> {
        let page = self
            .request_page(0, message_requests::REQUEST_PAGE_ROWS)
            .unwrap();
        page.rows()
            .iter()
            .map(message_requests::RequestRow::name)
            .collect()
    }

    /// Keeps `text` with the open request of `account` as the receive does: from its first device
    /// as the held contact lists it, or, when not `listed`, under a key that the contact does not
    /// name. Whether the text was kept.
    pub(crate) fn keep_request_text_for_a_test(
        &self,
        account: &AccountId,
        (time_ms, text): (u64, &[u8]),
        listed: bool,
    ) -> bool {
        let device_id = pigeon_crypto::device::DeviceId::new(1).unwrap();
        let contact = self.contact_crypto(account).unwrap().unwrap();
        let mut key_hash = contact
            .holder_of(device_id)
            .unwrap()
            .key()
            .device_address_hash();
        if !listed {
            key_hash[0] ^= 1;
        }
        self.transact_with::<_, StoreError>(|transaction| {
            message_requests::keep_text_in(
                transaction,
                account.as_bytes(),
                &message_requests::ArrivedText {
                    time_ms,
                    device_key_hash: &key_hash,
                    device_id,
                    text,
                },
            )
        })
        .unwrap()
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

    /// Changes one bit of the post-quantum signature of the stored identity document of `account`:
    /// the contact of the request reads back and its document does not verify.
    pub(crate) fn damage_request_doc_signature_for_a_test(&self, account: &AccountId) {
        let held = pigeon_store::contacts::load(&self.database, account)
            .unwrap()
            .unwrap();
        let document = held.identity_doc().bytes();
        let forged = pigeon_crypto::mothers::flipped_identity_doc(
            document,
            pigeon_crypto::mothers::SignatureHalf::PostQuantum,
        );
        let name = format!(
            "contact.v1.{}",
            crate::text_display::lowercase_hex(account.as_bytes())
        );
        let mut record = self.database.get(&name).unwrap().unwrap().to_vec();
        let start = record
            .windows(document.len())
            .position(|window| window == document)
            .expect("the record holds the document");
        record[start..start + document.len()].copy_from_slice(&forged);
        pigeon_store::contacts::plant_bytes_for_a_test(&self.database, &name, &record).unwrap();
    }

    /// Writes bytes that are not a counter as the history counter of `account`.
    pub(crate) fn damage_history_counter_for_a_test(&self, account: &AccountId) {
        let name = format!(
            "history.v1.n.{}",
            crate::text_display::lowercase_hex(account.as_bytes())
        );
        pigeon_store::sessions::plant_row_for_a_test(&self.database, &name, &[0xFF; 3]).unwrap();
    }

    /// Overwrites the head of the request of `account` with bytes that are not a head.
    pub(crate) fn damage_request_head_for_a_test(&self, account: &AccountId) {
        let name = format!(
            "message-request.v1.a.{}",
            crate::text_display::lowercase_hex(account.as_bytes())
        );
        pigeon_store::sessions::plant_row_for_a_test(&self.database, &name, &[0xFF; 9]).unwrap();
    }

    /// Overwrites the first text of the request of `account` with bytes that are not a text.
    pub(crate) fn damage_request_text_for_a_test(&self, account: &AccountId) {
        let name = format!(
            "message-request.v1.t.{}.{:016x}",
            crate::text_display::lowercase_hex(account.as_bytes()),
            0
        );
        pigeon_store::sessions::plant_row_for_a_test(&self.database, &name, &[0xFF; 9]).unwrap();
    }

    /// Every row of the profile file: its name and its value.
    pub(crate) fn rows_for_a_test(&self) -> Vec<(String, Vec<u8>)> {
        let names = self.database.names_with_prefix("").unwrap();
        names
            .into_iter()
            .map(|name| {
                let value = self.database.get(&name).unwrap().unwrap().to_vec();
                (name, value)
            })
            .collect()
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
