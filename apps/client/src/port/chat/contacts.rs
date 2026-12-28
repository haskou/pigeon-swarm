// SPDX-License-Identifier: AGPL-3.0-only
//! The calls on the contacts.

use super::{
    AccountKey, AddAnswer, AddFault, AliasFault, CardFound, ChatPage, ContactPage, ContactsCursor,
    DeleteFault, FindFault, Found, ListFault, LocalNameText, NumberFault, PasteFault, PastedCard,
    PortFuture, SafetyNumber, SearchText, Trust, TypedNumber,
};
use crate::port::profile::{ProfileFault, ProfileView};

/// What the shell asks of the contacts: the list, the chats, the ways to add
/// one, the trust in its keys, its local name, its profile and its deletion.
pub trait ContactsPort {
    /// A page of the contact list the store holds. With `after` set, the page
    /// that starts at that cursor; a cursor that is not the newest one gives
    /// [`ListFault::Changed`]. With `after` unset, the list from its first
    /// row, as many rows as `at_least` asks for when the list has so many and
    /// one page otherwise.
    fn contacts(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ContactPage, ListFault>>;

    /// A page of the chats: the contacts with a history, the one with the
    /// newest message first, each with that message. `after` and `at_least`
    /// are as in [`ContactsPort::contacts`]; the two lists have cursors of
    /// their own. Reads the store only.
    fn chats(
        &self,
        after: Option<ContactsCursor>,
        at_least: usize,
    ) -> PortFuture<Result<ChatPage, ListFault>>;

    /// The accounts that published the username `typed`, or the accounts that
    /// hold the full username `typed`, with the `#`, that the account library
    /// reads as it was typed. Stores nothing; the runtime keeps the list for
    /// [`ContactsPort::add_found`].
    fn search(&self, typed: &SearchText) -> PortFuture<Result<Vec<Found>, FindFault>>;

    /// Adds the account `account` of the last search as a contact.
    ///
    /// The answer of this add and of [`ContactsPort::add_card`] comes as soon as
    /// the contact is stored. The runtime then confirms its senders and asks for
    /// its profile, and says with
    /// [`ChatEvent::ContactsChanged`](super::ChatEvent::ContactsChanged) that
    /// the list is to be read again. When the library fails, the contact can be
    /// stored all the same: the runtime looks in the contact list first, and
    /// [`AddAnswer::Kept`] or [`AddFault::NotKnown`] says so.
    fn add_found(&self, account: AccountKey) -> PortFuture<Result<AddAnswer, AddFault>>;

    /// Reads the pasted text as a contact card. Stores nothing; the runtime
    /// keeps the card for [`ContactsPort::add_card`].
    fn read_card(&self, pasted: &PastedCard) -> PortFuture<Result<CardFound, PasteFault>>;

    /// Adds the account `account` of the last card read as a contact.
    fn add_card(&self, account: AccountKey) -> PortFuture<Result<AddAnswer, AddFault>>;

    /// The add flow ends, or goes back to its form: the account of an add that was
    /// refused with [`AddFault::KeysToCompare`] is kept no longer.
    fn leave_add(&self) -> PortFuture<()>;

    /// The safety number of the own account and the contact `account`, the sender
    /// `account` of a message request, or the account of the last add, when it was
    /// refused with [`AddFault::KeysToCompare`].
    fn safety_number(&self, account: AccountKey) -> PortFuture<Result<SafetyNumber, NumberFault>>;

    /// Compares `typed` with the safety number of the contact `account` and,
    /// when it is that number, records the contact as verified. The answer
    /// is the trust the account library stores after the call, read back. It
    /// takes the same accounts as [`ContactsPort::safety_number`], and adds none
    /// of them.
    fn verify(
        &self,
        account: AccountKey,
        typed: &TypedNumber,
    ) -> PortFuture<Result<Trust, NumberFault>>;

    /// Deletes the contact `account` from this device: the contact, its keys,
    /// its queued messages and the history of the chat with it. The contact
    /// is told nothing, and can still write to this account.
    fn delete_contact(&self, account: AccountKey) -> PortFuture<Result<(), DeleteFault>>;

    /// Gives the contact `account` the name `name`, which only this device
    /// keeps: it is never published or sent, and the contact is told nothing.
    /// The contact list shows it from the next read.
    fn set_alias(
        &self,
        account: AccountKey,
        name: &LocalNameText,
    ) -> PortFuture<Result<(), AliasFault>>;

    /// Removes the name the user gave the contact `account`: the contact is
    /// shown by the name it chose again. A contact with no such name stays as
    /// it is. The contact list shows it from the next read.
    fn clear_alias(&self, account: AccountKey) -> PortFuture<Result<(), AliasFault>>;

    /// The profile held for the contact `account`, verified again, or `None`
    /// when none is held. The nodes of the contact are asked for a newer one
    /// first, once since the account was opened or since the contact was added
    /// or accepted; every later call reads the store only.
    fn contact_profile(
        &self,
        account: AccountKey,
    ) -> PortFuture<Result<Option<ProfileView>, ProfileFault>>;
}
