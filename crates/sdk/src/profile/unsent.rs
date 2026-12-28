// SPDX-License-Identifier: AGPL-3.0-only
//! The unsent texts of the profile (ADR 0021 section 2.6.2, "Unsent"): a text the person sent is
//! stored here at once, before any node is asked, and nothing sends it by itself. The store asks no
//! node, seals nothing and signs nothing.

use pigeon_core::history::row_id::RowId;
use pigeon_crypto::account::{ACCOUNT_ID_LEN, AccountId};
use pigeon_store::{
    contacts, correspondents,
    outbox::{self, NewUnsentText, UnsentAccounts, UnsentOfAccount, UnsentText},
    own_mailboxes,
};

use super::{Profile, sessions::device_send::outbox_refusal};
use crate::{
    NetworkId,
    error::{NotKept, SdkError},
};

impl Profile {
    /// Stores `text`, to go to `account` in `network`, as the newest unsent text of the account and
    /// gives the id its history row will have. With `replaces` the unsent text of that row goes in
    /// the same step. The contact, its acceptance, the removal of this device and the end of the use
    /// of `network` are read in the transaction that writes; changed keys, no inbox and no active device refuse nothing, because
    /// nothing is promised.
    ///
    /// # Errors
    /// [`SdkError::ProfileNotAContact`]; [`SdkError::NotKept`] for an account that is no accepted
    /// correspondent; [`SdkError::OwnDeviceRemoved`]; [`SdkError::NetworkNotInUse`] when the use
    /// of `network` ended on this device; [`SdkError::UnsentRefused`] for a row
    /// `replaces` may not name; [`SdkError::OutboxFull`]; [`SdkError::Store`] for the rest. Nothing
    /// is changed then.
    pub(crate) fn store_unsent(
        &self,
        account: &AccountId,
        network: &NetworkId,
        text: &[u8],
        replaces: Option<&RowId>,
    ) -> Result<RowId, SdkError> {
        let settings = self.outbox_settings();
        let own_key = self.signer().public_key()?;
        // The row the text will have: its id and the time of the press.
        let row = self.sent_row_now();
        let new = NewUnsentText {
            id: *row.id(),
            time_ms: row.time_ms(),
            network: network.as_bytes(),
            text,
        };
        self.transact(|transaction| {
            if contacts::identity_of_claim_in(transaction, account.as_bytes())?.is_none() {
                return Err(SdkError::ProfileNotAContact);
            }
            if !correspondents::contains_in(transaction, account)? {
                return Err(NotKept::NotAccepted.into());
            }
            if self.own_device_is_removed_in(transaction, &own_key)? {
                return Err(SdkError::OwnDeviceRemoved);
            }
            // A network this device never opened an inbox in is no ended one: the text waits.
            if own_mailboxes::is_resting_in(transaction, network.as_proto())? {
                return Err(SdkError::NetworkNotInUse);
            }
            outbox::store_unsent_in(transaction, &settings, account, &new, replaces)
                .map_err(outbox_refusal)
        })?;
        Ok(new.id)
    }

    /// Deletes the unsent text of `row`.
    ///
    /// # Errors
    /// [`SdkError::UnsentRefused`] when there is none; [`SdkError::Store`] for the rest.
    pub(crate) fn delete_unsent(&self, row: &RowId) -> Result<(), SdkError> {
        self.transact(|transaction| {
            outbox::delete_unsent_in(transaction, row).map_err(outbox_refusal)
        })
    }

    /// The unsent texts of `account`, in the order they were stored. Nothing is written.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the database fails.
    pub(crate) fn unsent_texts(&self, account: &AccountId) -> Result<UnsentOfAccount, SdkError> {
        Ok(outbox::unsent_of_account(&self.database, account)?)
    }

    /// The unsent text of `row`, to send to the account whose bytes are `claim`: the claim of the
    /// target, which the send proves later. Nothing is written.
    ///
    /// # Errors
    /// [`SdkError::UnsentRefused`] when there is none and for one of another account;
    /// [`SdkError::Store`] for the rest, a row that does not read back among them.
    pub(crate) fn unsent_to_send(
        &self,
        claim: &[u8; ACCOUNT_ID_LEN],
        row: &RowId,
    ) -> Result<UnsentText, SdkError> {
        outbox::unsent_of_claim(&self.database, claim, row).map_err(outbox_refusal)
    }

    /// The accounts that have an unsent text. No text is read and nothing is written.
    ///
    /// # Errors
    /// [`SdkError::Store`] when the database fails.
    pub(crate) fn accounts_with_unsent(&self) -> Result<UnsentAccounts, SdkError> {
        Ok(outbox::accounts_with_unsent(&self.database)?)
    }
}
