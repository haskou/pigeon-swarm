// SPDX-License-Identifier: AGPL-3.0-only
//! Accepting a message with the prekeys and the contacts the profile holds. A
//! [`ProfileInbox`] hands the held `PrivatePrekeys` to `pigeon-core`'s
//! `Inbox::with_prekeys`; the device-bound path follows the decrypt-then-bind
//! list (spec section 3.11.3, steps 1 to 6; ADR 0011 section 2.6) and every
//! "step" in this module and its children is a step of it. The order, the
//! transaction of step 6 and what a refusal stores are in ADR 0011 section 2.6,
//! module notes of this file.
//!
//! This file is the dispatcher (`open_once`) and the lifecycle of the inbox.
//! Both paths (a contact and a sibling device of the own account) share the
//! setup of step 3 (`begin.rs`), the open of an established session
//! (`established.rs`, step 2) and the transaction of step 6 (`store.rs`); the
//! claimed account of step 1 is read in `open_once`. The contact branch is
//! `contact.rs` (acceptance of the attached records, `commit.rs`); the own
//! branch is `own_account.rs`. The setting that refuses strangers is asked
//! before any of them (`strangers.rs`).

use std::sync::Arc;

use crate::error::StoreCause;
use crate::profile::devices::grants::gate::{Held, IntroAnswer};
use crate::profile::transaction::SWAP_ROUNDS;
use crate::profile::{AckDue, Profile, UseOfNetwork};
use pigeon_core::{
    account::Account,
    inbox::{
        Inbox,
        route::{self, Route},
    },
    payload::BlobSource,
    seen_messages::SenderTimeRefusal,
};
use pigeon_crypto::{account::AccountId, clock::Clock};
use pigeon_store::{database::Transaction, error::StoreError};

mod begin;
mod commit;
mod contact;
mod error;
mod established;
mod list_due;
mod own_account;
#[cfg(test)]
mod read_for_tests;
mod received;
mod store;
mod strangers;

pub use error::ReceiveError;
use error::contention;
pub(crate) use list_due::ContactListFetch;
#[cfg(test)]
pub(crate) use read_for_tests::Read;
pub(crate) use received::{ContactListLearner, Received, ReceiverDirectory};

/// What an open hands out: the text or control message, and what the receiver
/// does for it ([`Replies`]).
pub(crate) type Opened = (Received, Replies);

/// What an open hands the receiver, each taken out once: the grant held for its
/// gate, and what it sends back to the device it bound: the token of the answer
/// to an accepted correspondent's message from the intro queue
/// (`devices/grants/gate/answer.rs`; the answer itself is
/// `sessions/intro_answer.rs`), the acknowledgement due for an accepted
/// correspondent's text (`sessions/delivery_ack.rs`), and the account of the
/// sender when the message carried a grant, so the receiver can send what is
/// owed that sender once the gate has kept the grant (`sessions/owed_acks.rs`).
/// A message of the own account hands only the grant of a sibling.
#[derive(Default)]
pub(crate) struct Replies {
    /// The grant held for the receive-side confirmation (spec section 3.11.4,
    /// R3) or the keep of a sibling's.
    pub(crate) held: Option<Held>,
    /// The token of the answer to an intro-queue message.
    pub(crate) answer: Option<IntroAnswer>,
    /// The acknowledgement of a text.
    pub(crate) ack: Option<AckDue>,
    /// The account whose device sent a message that carried a write grant.
    pub(crate) granted: Option<AccountId>,
    /// The account whose list the open asked for ([`ReceiveError::ContactListDue`]), the
    /// device that opened the message having authenticated as one of its devices: the receiver
    /// consumes it before it opens the blob once more, so it never leaves the open.
    pub(crate) list_due: Option<AccountId>,
}

/// The receiving side of a profile: the sessions of the senders that wrote to
/// this device, and the profile's held prekeys behind them.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct ProfileInbox<'profile> {
    profile: &'profile Profile,
    clock: Arc<dyn Clock>,
    /// `None` until the first open, and again after a failure that left it
    /// out of step with the store (see the module documentation).
    inbox: Option<Inbox>,
    /// The acknowledgement the last open owed for a text it did not show again,
    /// assigned by every open.
    duplicate_ack: Option<AckDue>,
    /// Whether this inbox is read by a receiver that fetches the list of a held contact
    /// (`list_due.rs`); false for every other reader.
    asks_for_contact_lists: bool,
    /// The account of the device whose message the last open refused with
    /// [`ReceiveError::ContactListDue`], assigned by every open.
    list_due: Option<AccountId>,
    /// The use of the network whose mailbox and intro queue the blobs come from
    /// ([`ProfileInbox::reading`]): the acknowledgement of a text goes out there and nowhere else,
    /// and no message is opened once the use is over. `None` for a reader that does not say, whose
    /// texts are never acknowledged.
    used: Option<UseOfNetwork>,
}

impl Profile {
    /// A receiving side over the private prekeys this profile holds. It reads
    /// the record at the first open, so a profile that holds none is refused
    /// there ([`ReceiveError::NoHeldPrekeys`]). A text it opens is not acknowledged to its sender:
    /// the network the blob came in is not known here, and an acknowledgement never goes out in
    /// another one. A [`Receiver`](crate::Receiver) reads one network and acknowledges.
    #[must_use]
    pub fn inbox(&self, clock: Arc<dyn Clock>) -> ProfileInbox<'_> {
        ProfileInbox {
            profile: self,
            clock,
            inbox: None,
            duplicate_ack: None,
            asks_for_contact_lists: false,
            list_due: None,
            used: None,
        }
    }
}

/// How an open that did not finish leaves the inbox.
enum Failure {
    /// Nothing the inbox holds is out of step with the store: it is kept.
    InboxIntact(ReceiveError),
    /// The inbox's prekeys may differ from the store's: it is dropped and
    /// rebuilt from the stored record at the next open.
    InboxStale(ReceiveError),
    /// The message was opened and stored, its text was shown before: the inbox
    /// is as the commit left it. The acknowledgement the copy is owed, if any.
    AlreadyShown(Option<AckDue>),
    /// The message was opened and stored, its sender time is refused (`seen_verdict.rs`): the
    /// inbox is as the commit left it, and nothing is acknowledged.
    Refused(SenderTimeRefusal),
    /// The message authenticated a device of this account, no list of this open confirms it, and
    /// nothing was stored (`list_due.rs`): the inbox is kept.
    ListDue(AccountId),
}

impl<E: Into<ReceiveError>> From<E> for Failure {
    fn from(error: E) -> Self {
        Self::InboxIntact(error.into())
    }
}

impl<'profile> ProfileInbox<'profile> {
    /// The profile this inbox reads for: the owner of its one linking state.
    pub(in crate::profile) const fn profile(&self) -> &'profile Profile {
        self.profile
    }
}

impl ProfileInbox<'_> {
    /// Opens one mailbox blob and returns its text, or [`Received::Control`]
    /// for a control message, once the records no longer hold anything the blob
    /// spent. The text names its sender only when a list served in this open
    /// confirmed the device, else it is [`Received::Unconfirmed`]: after a lock
    /// the profile has fetched no list yet, so a message of an accepted contact is
    /// unconfirmed here until a send or an accept fetched the contact's list in
    /// this open, or the inbox is read by a receiver that fetches it
    /// ([`ProfileInbox::asking_for_contact_lists`], ADR 0002 section 2.10, R7
    /// receive side). A text of a message request is kept
    /// with it and is never handed out ([`Received::Request`]). A grant goes
    /// to the gate, never out. Crate-private (ADR 0025 section 2.8.4, rule A1).
    pub(crate) fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
    ) -> Result<Received, ReceiveError> {
        // The grant held for the receive-side confirmation (spec section
        // 3.11.4, R3) is dropped: no directory here.
        self.open_from(account, blob, BlobSource::Mailbox)
            .map(|(received, _)| received)
    }

    /// [`ProfileInbox::open`] for a blob read from `source`: the size a plain
    /// ratchet message must have depends on it (spec section 4.5.8, "Padding of
    /// intro blobs"). A first message is read the same from either. A grant held
    /// for the receive-side confirmation (spec section 3.11.4, R3;
    /// `devices/grants/gate.rs`) comes out with the text.
    pub(crate) fn open_from(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<(Received, Option<Held>), ReceiveError> {
        self.open_handing(account, blob, source)
            .map(|(received, replies)| (received, replies.held))
    }

    /// [`ProfileInbox::open_from`] with the replies the open minted, for the
    /// receiver ([`Opened`]). The left-over rows of every contact are swept
    /// before the first one of this open; a sweep that fails is the error of this
    /// receive, which leaves the blob to be read again.
    pub(crate) fn open_handing(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Opened, ReceiveError> {
        self.profile
            .sweep_contacts()
            .map_err(|error| ReceiveError::Store(StoreCause(error)))?;
        for _ in 0..SWAP_ROUNDS {
            match self.open_once(account, blob, source) {
                Err(ReceiveError::Contended) => {}
                result => return result,
            }
        }
        Err(ReceiveError::Contended)
    }

    /// One round of [`ProfileInbox::open`]. A round that fails after the
    /// held set was changed has taken the inbox out of `self`, so it is
    /// dropped.
    fn open_once(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Opened, ReceiveError> {
        self.duplicate_ack = None;
        self.list_due = None;
        let claimed = Inbox::peek_sender(blob)?;
        // Before the ciphertext is read, the inbox built or any record looked
        // up: the own account has its own branch, and a foreign claim under
        // the own key is refused here (spec section 3.11.3 step 1).
        let branch = route::route(account, &claimed)?;
        self.refuse_stranger(branch, &claimed.account_id)?;
        let starts_session = Inbox::starts_session(blob)?;
        // A session-starting blob is opened on the held set as the store has it
        // now (ADR 0014 section 2.6.1): a key another handle added opens, and one
        // it spent or wiped is refused. The cache serves established blobs only.
        let mut inbox = match self.inbox.take() {
            Some(inbox) if !starts_session => inbox,
            Some(_) | None => self.build_inbox()?,
        };
        // A message of the own account hands no reply.
        let unanswered = |(received, held)| {
            (
                received,
                Replies {
                    held,
                    ..Replies::default()
                },
            )
        };
        let opened = match (branch, starts_session) {
            (Route::Own, true) => self
                .open_own_first_message(&mut inbox, account, blob, &claimed)
                .map(unanswered),
            (Route::Own, false) => self
                .open_own_established(&inbox, account, blob, &claimed, source)
                .map(unanswered),
            (Route::Contact, true) => {
                self.open_first_message(&mut inbox, account, blob, &claimed, source)
            }
            (Route::Contact, false) => {
                self.open_established(&inbox, account, blob, &claimed, source)
            }
        };
        match opened {
            Ok(received) => {
                self.inbox = Some(inbox);
                Ok(received)
            }
            Err(Failure::InboxIntact(error)) => {
                // A blob that does not open or bind changes nothing in the
                // inbox (step 3 of spec section 3.11.3: the open writes only
                // copies), so the sessions of other senders are kept.
                self.inbox = Some(inbox);
                Err(error)
            }
            Err(Failure::InboxStale(error)) => Err(error),
            Err(Failure::Refused(refusal)) => {
                self.inbox = Some(inbox);
                Err(refusal.into())
            }
            Err(Failure::ListDue(account)) => {
                self.inbox = Some(inbox);
                self.list_due = Some(account);
                Err(ReceiveError::ContactListDue)
            }
            Err(Failure::AlreadyShown(due)) => {
                // The commit of the message went through, so what the inbox holds is
                // what the store holds.
                self.inbox = Some(inbox);
                self.duplicate_ack = due;
                Err(ReceiveError::AlreadyShown)
            }
        }
    }

    /// The acknowledgement the last open owed for a copy it did not show again
    /// ([`ReceiveError::AlreadyShown`]), taken out: `None` when it owed none.
    pub(crate) fn take_duplicate_ack(&mut self) -> Option<AckDue> {
        self.duplicate_ack.take()
    }

    /// The account whose list the last open asked for ([`ReceiveError::ContactListDue`]),
    /// taken out: `None` when it asked for none.
    pub(crate) fn take_list_due(&mut self) -> Option<AccountId> {
        self.list_due.take()
    }

    /// This inbox, read by a receiver that fetches the list of a held contact: a message of
    /// an accepted correspondent that no list of this open confirms is then refused with
    /// [`ReceiveError::ContactListDue`] while its list is due or it is held (`list_due.rs`).
    #[must_use]
    pub(crate) const fn asking_for_contact_lists(mut self) -> Self {
        self.asks_for_contact_lists = true;
        self
    }

    /// This inbox, for the blobs of the mailbox and the intro queue of the network of `used`.
    #[must_use]
    pub(crate) fn reading(mut self, used: &UseOfNetwork) -> Self {
        self.used = Some(used.clone());
        self
    }

    /// Refuses the open of a message whose network this device stopped using since the reader
    /// began, inside the transaction of the open: the ratchet step rolls back and the blob stays at
    /// the node, unconfirmed, for a later use.
    ///
    /// # Errors
    /// As [`Profile::in_use_in`].
    fn use_lasts_in(&self, transaction: &Transaction<'_>) -> Result<(), StoreError> {
        match &self.used {
            Some(used) => self.profile.in_use_in(transaction, used),
            None => Ok(()),
        }
    }

    /// An inbox over the record as it is now.
    fn build_inbox(&self) -> Result<Inbox, ReceiveError> {
        let held = self
            .profile
            .vault
            .private_prekeys(
                &self.profile.database,
                self.profile.signer.registration_id(),
                self.profile.device_id,
            )?
            .ok_or(ReceiveError::NoHeldPrekeys)?;
        Ok(Inbox::with_prekeys(held, Arc::clone(&self.clock)))
    }
}

/// Runs between reading the record and replacing it, so a test can make another
/// handle write in that gap. Nothing in a release build.
#[cfg(test)]
fn before_swap() {
    tests::run_before_swap_hook();
}

/// Nothing happens between the read and the swap outside tests.
#[cfg(not(test))]
const fn before_swap() {}

/// Runs between reading the contact and storing the one the records make, so a
/// test can make another handle write the contact in that gap. Nothing in a
/// release build.
#[cfg(test)]
fn before_contact_store() {
    tests::run_before_contact_store_hook();
}

/// Nothing happens between the read and the store outside tests.
#[cfg(not(test))]
const fn before_contact_store() {}

#[cfg(test)]
mod tests;
