// SPDX-License-Identifier: AGPL-3.0-only
//! The nodes of a contact card that are kept with the contact (ADR 0021 section 2.16.1, item 4):
//! written by the add of a card, in the transaction that makes the contact an accepted
//! correspondent, and read back by the one maker of a target. Only a node that served the records
//! that the contact holds after the add is kept. The row and its bounds are
//! `pigeon_store::kept_nodes`; the form of each address and "one node once" are checked here, at
//! the write and at each read, by the constructors of [`ContactCard`]. No other add writes the
//! row: the add by username deletes it, and an account that a linked device or a message brings
//! leaves it as it is.

use std::cell::Cell;

use pigeon_crypto::account::AccountId;
use pigeon_store::{
    database::Transaction,
    error::{ContactError, StoreError},
    kept_nodes::{self, KeptNodes, KeptNodesWrite, MAX_KEPT_ADDRESS_BYTES, MAX_KEPT_NODES},
};

use crate::{
    contact_card::{ContactCard, MAX_CARD_NODES},
    contacts::StoredContact,
    error::SdkError,
    linking_code::MAX_ADDRESS_BYTES,
    profile::Profile,
};

use super::{Accepted, AcceptedFrom};

// The first node of a card with two or more holds the mailbox and is no intro node, and a kept
// address has the cap of a card address.
const _: () = assert!(MAX_KEPT_NODES == MAX_CARD_NODES - 1);
const _: () = assert!(MAX_KEPT_ADDRESS_BYTES == MAX_ADDRESS_BYTES);

impl Profile {
    /// Adds the contact the answers of a card's nodes prove, as
    /// [`Profile::add_contact_from_answers`], and keeps with it, in the transaction that accepts
    /// its account, the nodes that served the records it holds after the add. `answered` are the
    /// addresses the `answers` came from, in the same order. The one entry point of an add by card.
    /// Returns what the add did to the nodes kept before; a refused add, or one with no such node,
    /// leaves them.
    ///
    /// # Errors
    /// As [`Profile::add_contact_from_answers`]; [`SdkError::Contact`] for addresses a card
    /// cannot carry (nothing is written).
    pub(crate) fn add_contact_from_card_answers(
        &self,
        account_id: &AccountId,
        answers: &[(&[u8], &[u8])],
        answered: &[String],
    ) -> Result<(Accepted, KeptNodesWrite), SdkError> {
        let card = ContactCard::new_crypto(account_id, answered)?;
        // Read after the commit only: a transaction that rolls back is the error of the add.
        let written = Cell::new(KeptNodesWrite::Unchanged);
        let keep = |writes: &Transaction<'_>, contact: &StoredContact| {
            let held = (contact.identity_doc_bytes(), contact.device_list_bytes());
            let nodes: Vec<Vec<u8>> = card
                .node_bytes()
                .zip(answers)
                .filter(|(_, served)| **served == held)
                .map(|(node, _)| node.to_vec())
                .collect();
            written.set(if nodes.is_empty() {
                KeptNodesWrite::Unchanged
            } else {
                kept_nodes::set_in(writes, account_id, &KeptNodes::new(nodes)?)?
            });
            Ok(())
        };
        let accepted = self.add_contact_answered(account_id, answers, AcceptedFrom::Card, &keep)?;
        Ok((accepted, written.get()))
    }

    /// The nodes kept with the contact `account_id`, as a card of the account that names them, or
    /// `None` for a contact that has none. Each address is checked again.
    ///
    /// # Errors
    /// [`SdkError::Store`] with `KeptNodesMalformed` for a row that does not read back, holds an
    /// address that is not canonical or names one node twice: never read as "no kept nodes".
    pub(crate) fn kept_nodes_of_contact(
        &self,
        account_id: &AccountId,
    ) -> Result<Option<ContactCard>, SdkError> {
        let Some(kept) = kept_nodes::load(&self.database, account_id)? else {
            return Ok(None);
        };
        let card = ContactCard::at_binary_addresses(account_id, kept.addresses())
            .map_err(|_| StoreError::Contact(ContactError::KeptNodesMalformed))?;
        Ok(Some(card))
    }
}
