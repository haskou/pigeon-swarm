// SPDX-License-Identifier: AGPL-3.0-only
//! Accepting a message with the prekeys and the contacts the profile holds.
//!
//! A [`ProfileInbox`] hands the held `PrivatePrekeys` to `pigeon-core`'s
//! `Inbox::with_prekeys` and opens blobs with it. The device-bound path follows
//! the decrypt-then-bind list (spec section 3.11.3, steps 1 to 6; ADR 0011
//! section 2.6). Every "step" in this module and its children is a step of that
//! list:
//!
//! - a message that is not session-starting is opened on the stored record a
//!   bound first message made (read, decrypted on, and written back with the
//!   advanced ratchet in one transaction before the plaintext is returned);
//! - **every** `PreKeySignalMessage`, also one from a contact the profile
//!   holds, is opened on copies, its frame is unpadded, and the sender's
//!   `IdentityDoc` and `DeviceList` it carries are verified by the contact
//!   rules (`contacts::accept_from`, the code behind
//!   [`Profile::accept_contact`](crate::profile::Profile::accept_contact)) with no
//!   lookup on a node. `active_device` of the result is the device the message
//!   is bound to; a message that does not bind spends nothing and stores
//!   nothing but the revocations its attached list taught (a list below the held
//!   one, or a fork: `commit.rs`, `keep_what_was_learned`), and the same holds
//!   for a bound message whose commit is refused (its one-time prekey already
//!   spent, a store error, a swap lost to another handle). The contact it
//!   writes is the acceptance's, so a newer attached `IdentityDoc` that
//!   verified is stored with it. An attached `IdentityDoc` that proves an
//!   identity change of a held contact marks it before the refusal returns
//!   (`commit.rs`; spec section 3.2).
//!
//! **Order, and why.** For a first message that binds (steps 3 to 6):
//!
//! - steps 3 to 5: open and bind the blob (nothing is written; a blob that
//!   does not open or bind leaves the held set whole, so garbage cannot burn a
//!   prekey);
//! - step 6, in this order:
//!   - take the spent one-time prekey from the bound message, never from the
//!     wire: the id in a message-2 wrapper is not authenticated;
//!   - read the prekey record again with its exact sealed bytes and remove the
//!     id from that copy (`false` means another handle already spent it: no
//!     plaintext);
//!   - in **one database transaction** (`Database::transaction`), replace the
//!     contact (a compare-and-swap of the record read at the start), replace
//!     the prekey record (a compare-and-swap of the sealed bytes read just
//!     before) and write the session record with its provenance byte (a
//!     compare-and-swap against the record the message was opened on,
//!     `Session::commit_record`; spec section 3.11.4, R1 and R2), and store the
//!     base key of the state the message started (`seen_base_keys::insert_in`,
//!     refused when it is already stored). A lost swap in any of them rolls
//!     back the others: the contact is not stored when the prekey was not
//!     spent, the prekey is not spent when the session was not stored, no
//!     session is stored for a contact that was not, and no session is stored
//!     without its base key;
//!   - remove the prekey from the inbox's held set and only then hand out the
//!     plaintext (store, then hand out).
//!
//! **Where the steps live.** This file is the dispatcher (`open_once`) and the
//! lifecycle of the inbox. Both paths (a contact and a sibling device of the
//! own account) share the setup and the open of step 3 (`begin.rs`), the open
//! of a message that is not session-starting (`established.rs`, step 2) and the
//! transaction of step 6 with its one prekey spend (`store.rs`); the claimed
//! account of step 1 is read in `open_once` (`peek_sender`, then
//! `inbox::route::route`). The contact branch is `contact.rs` (with the
//! acceptance of the attached records, the bind to the holder they name and the
//! keep of what a refused message taught in `commit.rs`); the own branch is
//! `own_account.rs`.
//!
//! A crash before the transaction of step 6 leaves the prekey held and
//! nothing delivered: the mailbox blob was never acknowledged, so it is read
//! again and opens again. Spending first would let a garbled first message
//! burn a real prekey, and a crash after it would lose the message and the
//! prekey together.
//!
//! **The held set is read again for every session-starting blob**, so a one-time
//! prekey that another handle refilled (or spent, or wiped) is seen as the store
//! has it; the cached inbox serves the blobs that start no session.
//!
//! **A failure once the prekey record is involved discards the whole
//! inbox**, because its held set may no longer agree with the store. The next
//! open builds a new inbox from the record as it is then. A lost
//! compare-and-swap does that and retries the same blob a bounded number of
//! times; the other errors are returned. The inbox holds no session: the
//! sessions table is the only copy, so dropping the inbox loses none (spec
//! section 3.11.5, "Session persistence").
//!
//! **Who sent it.** A message names its sender only through the confirmation of
//! this open (`pigeon_core::send::fetched_lists`, the receive side): the device it
//! opened on must be in the set of addresses whose list a node served since the
//! profile opened, else the text is returned with no sender. A sibling device
//! of the own account follows the same rule (fail closed): the check of the own
//! list adds no address, so its messages stay unconfirmed until a send of this
//! open fetched a list that names it.
//!
//! **The own account.** A blob that names the own account takes the branch of
//! `own_account.rs` (a sibling device: no contact row, the holder from the own
//! lists), and one that carries the own identity key under another claim is
//! refused before anything is read ([`ReceiveError::OwnKeyForeignClaim`]).
//!
//! **Replays** are refused at the open, before anything is verified or stored
//! (ADR 0011 section 2.6, "Replay and delivery order"): by libsignal while the
//! sender's row holds the state, else by the seen-base-key table.

use std::sync::Arc;

use crate::profile::Profile;
use crate::profile::devices::grants::{
    gate::{Held, IntroAnswer},
    receive::Received,
};
use pigeon_core::{
    account::Account,
    inbox::{
        Inbox,
        route::{self, Route},
    },
    payload::BlobSource,
};
use pigeon_crypto::clock::Clock;
use pigeon_store::private_prekeys;

mod begin;
mod commit;
mod contact;
mod error;
mod established;
mod own_account;
mod store;

pub use error::ReceiveError;
use error::contention;

/// What an open hands out: the text or control message, the grant held for the
/// receiver's gate, and the token of the answer to an accepted correspondent's
/// message from the intro queue (`devices/grants/gate/answer.rs`; the answer itself
/// is `sessions/intro_answer.rs`).
pub(crate) type Opened = (Received, Option<Held>, Option<IntroAnswer>);

/// How many times a blob is opened again after another handle or process
/// replaced the held record between the read and the write. Each round starts
/// from the record that won, so a second round loses only to yet another
/// writer; three rounds are far more than two handles of one profile need.
const OPEN_ATTEMPTS: usize = 3;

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
}

impl Profile {
    /// A receiving side over the private prekeys this profile holds. It reads
    /// the record at the first open, so a profile that holds none is refused
    /// there ([`ReceiveError::NoHeldPrekeys`]).
    #[must_use]
    pub fn inbox(&self, clock: Arc<dyn Clock>) -> ProfileInbox<'_> {
        ProfileInbox {
            profile: self,
            clock,
            inbox: None,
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
    /// for a control message, once the profile's records no longer hold
    /// anything the blob spent and the sender is stored as a contact. The text
    /// names its sender ([`Received::Message`]) only when a list served in this
    /// open confirmed the device, else it is [`Received::Unconfirmed`]. A write
    /// grant it carried is stored or dropped by the grant gate (`devices/grants/gate.rs`) and never
    /// returned.
    ///
    /// # Errors
    /// [`ReceiveError::Core`] when the blob does not open or bind (the held
    /// prekeys are untouched, and so are the sessions, except the rows of keys
    /// a learned revocation newly revoked); [`ReceiveError::Records`] and
    /// [`ReceiveError::NoActiveHolder`] when the sender's records do not give
    /// a device to bind to; [`ReceiveError::NoHeldPrekeys`];
    /// [`ReceiveError::PrekeyAlreadySpent`]; [`ReceiveError::Contended`];
    /// [`ReceiveError::Store`] when a record cannot be read, sealed or
    /// replaced (the plaintext is dropped and the blob can be read again);
    /// [`ReceiveError::OwnKeyForeignClaim`] for the own key under another claim.
    ///
    /// Crate-private on purpose (rule A1 of ADR 0025 section 2.8.4, review
    /// SL-PS697 F1): the one public way to read the own mailbox is
    /// [`ProfileInbox::open_or_link`], which asks the linking state first, so no
    /// caller can hand a blob that names the pending identity to this handler.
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
            .map(|(received, held, _answer)| (received, held))
    }

    /// [`ProfileInbox::open_from`] with the token of the answer the open
    /// minted, for the receiver ([`Opened`]).
    pub(crate) fn open_handing(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Opened, ReceiveError> {
        for _ in 0..OPEN_ATTEMPTS {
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
        let claimed = Inbox::peek_sender(blob)?;
        // Before the ciphertext is read, the inbox built or any record looked
        // up: the own account has its own branch, and a foreign claim under
        // the own key is refused here (spec section 3.11.3 step 1).
        let branch = route::route(account, &claimed)?;
        let starts_session = Inbox::starts_session(blob)?;
        // A session-starting blob is opened on the held set as the store has it
        // now (ADR 0014 section 2.6.1): a key another handle added opens, and one
        // it spent or wiped is refused. The cache serves established blobs only.
        let mut inbox = match self.inbox.take() {
            Some(inbox) if !starts_session => inbox,
            Some(_) | None => self.build_inbox()?,
        };
        // A message of the own account hands no answer token.
        let unanswered = |(received, held)| (received, held, None);
        let opened = match (branch, starts_session) {
            (Route::Own, true) => self
                .open_own_first_message(&mut inbox, account, blob, &claimed)
                .map(unanswered),
            (Route::Own, false) => self
                .open_own_established(&inbox, account, blob, (&claimed, source))
                .map(unanswered),
            (Route::Contact, true) => {
                self.open_first_message(&mut inbox, account, blob, (&claimed, source))
            }
            (Route::Contact, false) => {
                self.open_established(&inbox, account, blob, (&claimed, source))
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
        }
    }

    /// An inbox over the record as it is now.
    fn build_inbox(&self) -> Result<Inbox, ReceiveError> {
        let held = private_prekeys::load(
            &self.profile.database,
            &self.profile.root_key,
            self.profile.device.registration_id(),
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
