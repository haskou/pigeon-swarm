// SPDX-License-Identifier: AGPL-3.0-only
//! Accepting a message with the prekeys and the contacts the profile holds
//! (PS-433, PS-482).
//!
//! A [`ProfileInbox`] hands the held `PrivatePrekeys` to `pigeon-core`'s
//! `Inbox::with_prekeys` and opens blobs with it. The device-bound path follows
//! ADR 0011 section 2.6, "Decrypt-then-bind":
//!
//! - a message that is not session-starting is opened on the session a bound
//!   first message made;
//! - **every** `PreKeySignalMessage`, also one from a contact the profile
//!   holds, is opened on copies, its frame is unpadded, and the sender's
//!   `IdentityDoc` and `DeviceList` it carries are verified by the contact
//!   rules (`contacts::accept_from`, the code behind
//!   [`Profile::accept_contact`](super::Profile::accept_contact)) with no
//!   lookup on a node. `active_device` of the result is the device the message
//!   is bound to; a message that does not bind stores and spends nothing.
//!
//! **Order, and why.** For a first message that binds (step 6):
//!
//! 1. open and bind the blob (nothing is written; a blob that does not open or
//!    bind leaves the held set whole, so garbage cannot burn a prekey);
//! 2. take the spent one-time prekey from the bound message, never from the
//!    wire: the id in a message-2 wrapper is not authenticated (R1, R4);
//! 3. read the prekey record again with its exact sealed bytes and remove the
//!    id from that copy (`false` means another handle already spent it: no
//!    plaintext, R2);
//! 4. in **one database transaction** (`Database::transaction`), replace the
//!    contact (a compare-and-swap of the record read at the start) and replace
//!    the prekey record (a compare-and-swap of the sealed bytes read in 3). A
//!    lost swap in either rolls back the other: the contact is not stored when
//!    the prekey was not spent, and the prekey is not spent when the contact was
//!    not stored. The session is the inbox's, in memory, until PS-484 stores it
//!    in the same transaction;
//! 5. remove the prekey from the inbox's held set, keep the session in the inbox
//!    and only then hand out the plaintext.
//!
//! A crash before 4 leaves the prekey held and nothing delivered: the
//! mailbox blob was never acknowledged, so it is read again and opens again.
//! Spending first would let a garbled first message burn a real prekey, and a
//! crash after it would lose the message and the prekey together.
//!
//! **A step that fails once the prekey record is involved discards the whole
//! inbox**, because its held set may no longer agree with the store. The next
//! open builds a new inbox from the record as it is then (R6). A lost
//! compare-and-swap does that and retries the same blob a bounded number of
//! times; the other errors are returned. Sessions of other senders live only in
//! the inbox, so they are lost with it; nothing persists sessions yet (PS-484).

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{ClaimedSender, Inbox},
};
use pigeon_crypto::{account::AccountId, clock::Clock};
use pigeon_store::{error::StoreError, private_prekeys};
use zeroize::Zeroizing;

use super::{Profile, stored_contacts::ReadContact};
use crate::{
    contacts::{Source, StoredContact, accept_from},
    error::SdkError,
};

/// How many times a blob is opened again after another handle or process
/// replaced the held record between the read and the write. Each round starts
/// from the record that won, so a second round loses only to yet another
/// writer; three rounds are far more than two handles of one profile need.
const OPEN_ATTEMPTS: usize = 3;

/// Why a blob could not be opened with the profile's held prekeys. No variant
/// carries a key, a plaintext or a blob.
#[derive(Debug, thiserror::Error)]
pub enum ReceiveError {
    /// The profile holds no private prekeys: nothing was published, so no
    /// first message can be accepted.
    #[error("the profile holds no private prekeys")]
    NoHeldPrekeys,
    /// The one-time prekey the first message spent was already spent (another
    /// handle or process accepted a first message with it). The plaintext is
    /// not handed out.
    #[error("the one-time prekey of this first message was already spent")]
    PrekeyAlreadySpent,
    /// Another handle or process kept replacing the held record or the
    /// contact; the blob was not accepted. It is safe to read it again.
    #[error("the held prekeys or the contact kept changing while the message was accepted")]
    Contended,
    /// The records the sender attached, or the contact stored for it, were
    /// refused by the contact rules: a signature, the account, a pinned key, a
    /// fork of the held `DeviceList`. Nothing was stored.
    #[error(transparent)]
    Records(#[from] SdkError),
    /// The device list in effect, the held one joined with the attached one,
    /// names no active holder of the device id the message claims, so there is
    /// no device key to bind it to. Nothing was stored.
    #[error("no active device of the sender holds the claimed device id")]
    NoActiveHolder,
    /// The held record could not be read or replaced.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The blob did not open.
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// The receiving side of a profile: the sessions of the senders that wrote to
/// this device, and the profile's held prekeys behind them.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct ProfileInbox<'profile> {
    profile: &'profile Profile,
    clock: Arc<dyn Clock>,
    /// `None` until the first open, and again after a step failed that left it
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

/// A compare-and-swap lost to another handle is contention, to be retried from
/// the records that won; every other error is returned as it is.
fn contention(error: impl Into<ReceiveError>) -> ReceiveError {
    match error.into() {
        ReceiveError::Records(SdkError::Store(
            StoreError::ContactChanged | StoreError::PrivatePrekeysChanged,
        ))
        | ReceiveError::Store(StoreError::ContactChanged | StoreError::PrivatePrekeysChanged) => {
            ReceiveError::Contended
        }
        other => other,
    }
}

impl<'profile> ProfileInbox<'profile> {
    /// The profile this inbox reads for: the owner of its one linking state.
    pub(super) const fn profile(&self) -> &'profile Profile {
        self.profile
    }
}

impl ProfileInbox<'_> {
    /// Opens one mailbox blob and returns the plaintext once the profile's
    /// records no longer hold anything the blob spent and the sender is stored
    /// as a contact.
    ///
    /// # Errors
    /// [`ReceiveError::Core`] when the blob does not open or bind (the held
    /// prekeys and the sessions are untouched); [`ReceiveError::Records`] and
    /// [`ReceiveError::NoActiveHolder`] when the sender's records do not give
    /// a device to bind to; [`ReceiveError::NoHeldPrekeys`];
    /// [`ReceiveError::PrekeyAlreadySpent`]; [`ReceiveError::Contended`];
    /// [`ReceiveError::Store`] when a record cannot be read, sealed or
    /// replaced (the plaintext is dropped and the blob can be read again).
    ///
    /// Crate-private on purpose (rule A1 of ADR 0025 section 2.8.4, review
    /// SL-PS697 F1): the one public way to read the own mailbox is
    /// [`ProfileInbox::open_or_link`], which asks the linking state first, so no
    /// caller can hand a blob that names the pending identity to this handler.
    pub(crate) fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ReceiveError> {
        for _ in 0..OPEN_ATTEMPTS {
            match self.open_once(account, blob) {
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
    ) -> Result<Zeroizing<Vec<u8>>, ReceiveError> {
        let claimed = Inbox::peek_sender(blob)?;
        let starts_session = Inbox::starts_session(blob)?;
        let mut inbox = match self.inbox.take() {
            Some(inbox) => inbox,
            None => self.build_inbox()?,
        };
        let opened = if starts_session {
            self.open_first_message(&mut inbox, account, blob, &claimed)
        } else {
            self.open_established(&mut inbox, blob, &claimed)
        };
        match opened {
            Ok(plaintext) => {
                self.inbox = Some(inbox);
                Ok(plaintext)
            }
            Err(Failure::InboxIntact(error)) => {
                // A blob that does not open or bind changes nothing in the
                // inbox (PS-163), so the sessions of other senders are kept.
                self.inbox = Some(inbox);
                Err(error)
            }
            Err(Failure::InboxStale(error)) => Err(error),
        }
    }

    /// A message that is not session-starting, on the session of a sender whose
    /// device list the profile holds. No record is written.
    fn open_established(
        &self,
        inbox: &mut Inbox,
        blob: &[u8],
        claimed: &ClaimedSender,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let holder = self
            .profile
            .read_contact(&claimed.account_id)?
            .and_then(|read| read.contact.device_list().active_device(claimed.device_id))
            .ok_or(ReceiveError::NoActiveHolder)?;
        Ok(inbox.open_established(blob, &holder)?.plaintext)
    }

    /// A session-starting message: ADR 0011 section 2.6, steps 1 to 6.
    fn open_first_message(
        &self,
        inbox: &mut Inbox,
        account: &Account,
        blob: &[u8],
        claimed: &ClaimedSender,
    ) -> Result<Zeroizing<Vec<u8>>, Failure> {
        let read = self.profile.read_contact(&claimed.account_id)?;
        let held = read.as_ref().map(|read| &read.contact);
        let provisional =
            held.and_then(|contact| contact.device_list().active_device(claimed.device_id));
        let identity = account.identity().map_err(CoreError::from)?;
        let device_key = self
            .profile
            .device()
            .auth_key()
            .public_key()
            .map_err(CoreError::from)?;
        let pending =
            inbox.begin_first_message(&identity, device_key, blob, provisional.as_ref())?;
        let acceptance = accept_from(
            Source::Attached,
            held,
            &claimed.account_id,
            pending.identity_doc(),
            pending.device_list(),
        )?;
        if let Some(kind) = acceptance.equivocation {
            // The sender attached a list that forks the held one. The message is
            // refused; what the fork taught is learned when a node serves it.
            return Err(SdkError::PeerEquivocation { kind }.into());
        }
        let remote = acceptance
            .contact
            .device_list()
            .active_device(claimed.device_id)
            .ok_or(ReceiveError::NoActiveHolder)?;
        let bound = pending.bind(&remote)?;
        self.commit(
            inbox,
            &claimed.account_id,
            read.as_ref(),
            &acceptance.contact,
            bound.spent_one_time_prekey(),
        )?;
        Ok(inbox.commit_first_message(bound).plaintext)
    }

    /// Step 6: in one database transaction, stores the contact the records make
    /// and replaces the stored prekey record by the set without the spent
    /// one-time prekey; then removes that prekey from the held set of the
    /// inbox. Either both records are stored or neither is (a lost
    /// compare-and-swap in one rolls the other back). The plaintext is handed
    /// out only after this returns.
    fn commit(
        &self,
        inbox: &mut Inbox,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        spent: Option<u32>,
    ) -> Result<(), Failure> {
        let Some(id) = spent else {
            before_contact_store();
            return self
                .profile
                .store_contact(account_id, read, contact)
                .map_err(|error| Failure::InboxIntact(contention(error)));
        };
        // The held set of this inbox may have gone stale (another handle spent
        // the prekey): the open is refused and the inbox is rebuilt.
        if !inbox.held_prekeys().one_time_prekey_ids().contains(&id) {
            return Err(Failure::InboxStale(ReceiveError::PrekeyAlreadySpent));
        }
        self.store_with_spent_prekey(account_id, read, contact, id)
            .map_err(Failure::InboxStale)?;
        inbox.remove_spent_one_time_prekey(id);
        Ok(())
    }

    /// The transaction of step 6: the contact and the prekey record, read again
    /// with its exact sealed bytes and changed here, so the set written is the
    /// set of the bytes it is compared with: never a copy that went stale in the
    /// inbox.
    fn store_with_spent_prekey(
        &self,
        account_id: &AccountId,
        read: Option<&ReadContact>,
        contact: &StoredContact,
        id: u32,
    ) -> Result<(), ReceiveError> {
        let profile = self.profile;
        let registration_id = profile.device.registration_id();
        let device_id = profile.device_id;
        let mut held = private_prekeys::load_with_seal(
            &profile.database,
            &profile.root_key,
            registration_id,
            device_id,
        )?
        .ok_or(ReceiveError::NoHeldPrekeys)?;
        if !held.prekeys.remove_one_time_prekey(id) {
            return Err(ReceiveError::PrekeyAlreadySpent);
        }
        before_contact_store();
        before_swap();
        profile
            .store_contact_with(account_id, read, contact, |writes| {
                private_prekeys::replace_in(
                    writes,
                    &profile.root_key,
                    registration_id,
                    device_id,
                    &held.sealed,
                    &held.prekeys,
                )
            })
            .map_err(contention)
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
