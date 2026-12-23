// SPDX-License-Identifier: AGPL-3.0-only
//! The setting that refuses the first messages of strangers, on the receive path (ADR 0021
//! section 2.7.1). Who a stranger is and what the setting does to one is the one rule
//! `pigeon_core::message_requests::admit_sender`; this module reads the facts for it, twice:
//!
//! - before a message is read ([`ProfileInbox::refuse_stranger`]): no decryption, no prekey, no
//!   write. The account is the unsigned claim of the envelope. A false claim of a known account
//!   goes on and fails to open or to bind; a false claim of a stranger costs its sender the
//!   message.
//! - in the transaction that would store the request ([`refuse_new_stranger_in`]), because another
//!   handle may turn the setting on while the message is opened: the commit is rolled back whole.

use pigeon_core::{
    inbox::route::Route,
    message_requests::{KnownSender, admit_sender},
};
use pigeon_crypto::account::AccountId;
use pigeon_store::{contacts, database::Transaction, message_requests};

use super::{ProfileInbox, ReceiveError};
use crate::error::SdkError;

impl ProfileInbox<'_> {
    /// Refuses a message that names a stranger while the setting is on. While it is off no record
    /// of the sender is read here.
    ///
    /// # Errors
    ///
    /// [`ReceiveError::StrangerRefused`]; the error of a correspondent or contact record that does
    /// not read back, which is never read as a stranger.
    pub(super) fn refuse_stranger(
        &self,
        branch: Route,
        account: &AccountId,
    ) -> Result<(), ReceiveError> {
        let database = &self.profile.database;
        let refuses = message_requests::receive_refuses_strangers(database)?;
        if !refuses {
            return Ok(());
        }
        let sender = KnownSender {
            own_account: matches!(branch, Route::Own),
            correspondent: self.profile.is_correspondent_crypto(account)?,
            contact: contacts::load(database, account)
                .map_err(SdkError::from)?
                .is_some(),
        };
        Ok(admit_sender(refuses, sender)?)
    }
}

/// Refuses the commit of an account that is no correspondent when the setting is on and the
/// account had no contact row before the message (`contact_held`): the row that this transaction
/// wrote does not count, and the compare-and-swap that wrote it proved that there was none.
///
/// # Errors
///
/// [`ReceiveError::StrangerRefused`]; the error of the store for a failed read.
pub(super) fn refuse_new_stranger_in(
    transaction: &Transaction<'_>,
    contact_held: bool,
) -> Result<(), ReceiveError> {
    let refuses = message_requests::receive_refuses_strangers_in(transaction)?;
    let sender = KnownSender {
        own_account: false,
        correspondent: false,
        contact: contact_held,
    };
    Ok(admit_sender(refuses, sender)?)
}
