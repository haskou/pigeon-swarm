// SPDX-License-Identifier: AGPL-3.0-only
//! Accepting a message with the prekeys and the contacts the profile holds
//! (PS-433, PS-482).
//!
//! A [`ProfileInbox`] hands the held `PrivatePrekeys` to `pigeon-core`'s
//! `Inbox::with_prekeys` and opens blobs with it. The device-bound path follows
//! ADR 0011 section 2.6, "Decrypt-then-bind":
//!
//! - a message that is not session-starting is opened on the stored record a
//!   bound first message made (read, decrypted on, and written back with the
//!   advanced ratchet in one transaction before the plaintext is returned);
//! - **every** `PreKeySignalMessage`, also one from a contact the profile
//!   holds, is opened on copies, its frame is unpadded, and the sender's
//!   `IdentityDoc` and `DeviceList` it carries are verified by the contact
//!   rules (`contacts::accept_from`, the code behind
//!   [`Profile::accept_contact`](super::Profile::accept_contact)) with no
//!   lookup on a node. `active_device` of the result is the device the message
//!   is bound to; a message that does not bind spends nothing and stores
//!   nothing but the revocations its attached list taught (a list below the held
//!   one, or a fork: `commit.rs`, `keep_what_was_learned`), and the same holds
//!   for a bound message whose commit is refused (its one-time prekey already
//!   spent, a store error, a swap lost to another handle). The contact it writes is the acceptance's, so a
//!   newer attached `IdentityDoc` that verified is stored with it.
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
//!    contact (a compare-and-swap of the record read at the start), replace
//!    the prekey record (a compare-and-swap of the sealed bytes read in 3) and
//!    write the session record with its provenance byte (a compare-and-swap
//!    against the record the message was opened on, `Session::commit_record`,
//!    PS-484). A lost swap in any of them rolls back the others: the contact
//!    is not stored when the prekey was not spent, the prekey is not spent when
//!    the session was not stored, and no session is stored for a contact that
//!    was not;
//! 5. remove the prekey from the inbox's held set and only then hand out the
//!    plaintext.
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
//! times; the other errors are returned. The inbox holds no session: the
//! sessions table is the only copy, so dropping the inbox loses none (PS-484).
//!
//! A replay of a first message after a restart is not detected beyond what
//! libsignal refuses (PS-457 persists the seen set; ADR 0011 section 2.6,
//! "Replay after the record is lost").

use std::sync::Arc;

use super::{
    Profile,
    grant_receive::{GrantSource, Received},
};
use crate::{
    contacts::{Source, accept_from},
    error::SdkError,
};
use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{ClaimedSender, Inbox},
};
use pigeon_crypto::{
    clock::Clock,
    session::{record::SessionRecordError, stored::StoredSessions},
};
use pigeon_store::{
    error::StoreError,
    private_prekeys,
    sessions::{SessionRows, SessionTable},
};

mod commit;

use commit::AttachedRecords;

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
    /// not handed out and the prekey record is unchanged. When the stale step
    /// learned a revocation, that revocation is stored and the session rows of
    /// the keys it newly revoked are deleted, unless the swap of that write was
    /// lost on every attempt; nothing else of the message is stored.
    #[error("the one-time prekey of this first message was already spent")]
    PrekeyAlreadySpent,
    /// Another handle or process kept replacing the held record or the
    /// contact; the blob was not accepted. It is safe to read it again.
    #[error("the held prekeys or the contact kept changing while the message was accepted")]
    Contended,
    /// The records the sender attached, or the contact stored for it, were
    /// refused by the contact rules: a signature, the account, a pinned key, a
    /// fork of the held `DeviceList`. No prekey was spent and no session was
    /// stored; when the stale step learned a revocation, that revocation is
    /// stored and the session rows of the keys it newly revoked are deleted.
    #[error(transparent)]
    Records(#[from] SdkError),
    /// The device list in effect, the held one joined with the attached one,
    /// names no active holder of the device id the message claims, so there is
    /// no device key to bind it to. No prekey was spent and no session was
    /// stored; when the stale step learned a revocation, that revocation is
    /// stored and the session rows of the keys it newly revoked are deleted.
    #[error("no active device of the sender holds the claimed device id")]
    NoActiveHolder,
    /// The held record could not be read or replaced. For a bound message
    /// whose commit failed, no prekey was spent and no session was stored; when
    /// the stale step learned a revocation, that revocation is stored unless
    /// this error came from storing it.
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
            StoreError::ContactChanged
            | StoreError::PrivatePrekeysChanged
            | StoreError::SessionRecordChanged,
        ))
        | ReceiveError::Store(
            StoreError::ContactChanged
            | StoreError::PrivatePrekeysChanged
            | StoreError::SessionRecordChanged,
        )
        | ReceiveError::Core(CoreError::SessionRecord(SessionRecordError::CommitConflict)) => {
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
    /// Opens one mailbox blob and returns its text, or [`Received::Control`]
    /// for a control message, once the profile's records no longer hold
    /// anything the blob spent and the sender is stored as a contact. A write
    /// grant it carried is stored or dropped by `grant_receive.rs` and never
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
    ) -> Result<Received, ReceiveError> {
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
    fn open_once(&mut self, account: &Account, blob: &[u8]) -> Result<Received, ReceiveError> {
        let claimed = Inbox::peek_sender(blob)?;
        let starts_session = Inbox::starts_session(blob)?;
        let mut inbox = match self.inbox.take() {
            Some(inbox) => inbox,
            None => self.build_inbox()?,
        };
        let opened = if starts_session {
            self.open_first_message(&mut inbox, account, blob, &claimed)
        } else {
            self.open_established(&inbox, account, blob, &claimed)
        };
        match opened {
            Ok(received) => {
                self.inbox = Some(inbox);
                Ok(received)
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

    /// A message that is not session-starting, on the stored record of a sender
    /// whose device list the profile holds. The record is read, decrypted on
    /// and written back in one transaction, so a message that was opened is a
    /// ratchet step that was stored (and one that does not open stores nothing).
    fn open_established(
        &self,
        inbox: &Inbox,
        account: &Account,
        blob: &[u8],
        claimed: &ClaimedSender,
    ) -> Result<Received, Failure> {
        let read = self
            .profile
            .read_contact(&claimed.account_id)?
            .ok_or(ReceiveError::NoActiveHolder)?;
        let holder = read
            .contact
            .device_list()
            .active_device(claimed.device_id)
            .ok_or(ReceiveError::NoActiveHolder)?;
        let opened = self
            .profile
            .transact_with::<_, ReceiveError>(|transaction| {
                Ok(inbox.open_established(
                    account,
                    blob,
                    &holder,
                    &mut SessionRows::new(transaction),
                )?)
            })
            .map_err(|error| Failure::InboxIntact(contention(error)))?;
        let source = GrantSource::of(Some(&holder), &holder, &read.contact);
        Ok(self.profile.received(opened, &source))
    }

    /// A session-starting message: ADR 0011 section 2.6, decrypt-then-bind list, steps 1 to 6.
    fn open_first_message(
        &self,
        inbox: &mut Inbox,
        account: &Account,
        blob: &[u8],
        claimed: &ClaimedSender,
    ) -> Result<Received, Failure> {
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
        let table = SessionTable::new(&self.profile.database);
        let held_sessions = StoredSessions::new(
            &identity,
            self.profile.device_id,
            self.profile.device.registration_id(),
            &table,
            Arc::clone(&self.clock),
        );
        let pending = inbox.begin_first_message(
            &identity,
            device_key,
            blob,
            provisional.as_ref(),
            &held_sessions,
        )?;
        let mut acceptance = accept_from(
            Source::Attached,
            held,
            &claimed.account_id,
            pending.identity_doc(),
            pending.device_list(),
        )?;
        // Whatever refuses the message from here on, the revocations the
        // attached list taught are stored first: an older list or a fork may
        // never be served again, and the message was the only carrier (ADR 0011
        // section 2.6, merge list, point 6.1). The refusal is the one of the
        // acceptance (a fork that taught, a refused `IdentityDoc`), the lack of a
        // holder, or the bind; any refusal at the commit is kept the same way by
        // `commit_keeping_what_was_learned`.
        let attached = AttachedRecords::when_learned(&pending, &acceptance);
        let refusal = acceptance.refusal.take().map(ReceiveError::from);
        let remote = acceptance
            .contact
            .device_list()
            .active_device(claimed.device_id)
            .ok_or(ReceiveError::NoActiveHolder);
        let bound = match (refusal, remote) {
            (Some(refusal), _) => Err(refusal),
            (None, Err(no_holder)) => Err(no_holder),
            (None, Ok(remote)) => pending
                .bind(&remote)
                .map(|bound| (bound, remote))
                .map_err(ReceiveError::from),
        };
        let (bound, sender) = match bound {
            Ok(bound) => bound,
            Err(refusal) => {
                self.keep_what_was_learned(&claimed.account_id, read.as_ref(), &acceptance)?;
                return Err(refusal.into());
            }
        };
        let outcome = self.commit_keeping_what_was_learned(
            inbox,
            &claimed.account_id,
            read.as_ref(),
            &acceptance,
            attached.as_ref(),
            bound,
        )?;
        let source = GrantSource::of(provisional.as_ref(), &sender, &acceptance.contact);
        Ok(self.profile.received(outcome, &source))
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
