// SPDX-License-Identifier: AGPL-3.0-only
//! The first send to a device after a profile opens (spec section 3.11.4, rule
//! R4, row "First send after a profile open"; ADR 0011 section 2.6 "Freshness
//! beyond R3"; user rule of 2026-11-03, finding S1 of SL-PS928, option A).
//!
//! A restored profile puts back session rows and an older contact list, so the
//! provenance byte of a stored row cannot prove that the device is still active:
//! a row of a key the current list revokes comes back with the copy, and the row
//! the revocation deleted (PS-348) is back too. The first send per device after
//! each open therefore asks a node for the contact's `DeviceList`, **whatever the
//! byte says** (`0x02` as well as `0x01`), and seals only on what the answer
//! teaches:
//!
//! - **The set.** [`ListsFetched`] holds the device addresses (account, device
//!   key and id, as the session row is named) whose list this open already
//!   fetched. It lives in memory in the [`Profile`] and nowhere else: it is empty
//!   at every open and is never written to the database, so a restart, a
//!   restore and a second open all fetch again. A device address is added only
//!   after an answer that verified (it taught something, or was the same or a
//!   lower list), never before. A poisoned lock reads as "not fetched".
//! - **The fetch.** One request per send, from the `directory` of the send, with
//!   the token of rule R3 (`confirmation.rs`): a `0x01` record then confirms from
//!   the same answer, so a send never asks twice. The bytes go through the
//!   contact rules as an answer that has the contact in hand
//!   (`Source::Resolved`): a newer list is joined, an older or forked one teaches
//!   its revocations, all of it stored in one transaction that also deletes the
//!   rows of every key it newly revokes (PS-348). The round then goes on from the
//!   stored contact, and the holder of the id is pinned from before the fetch, so
//!   a list that hands the id to another key ends the send with `DeviceNotActive`
//!   as the R3 confirmation does.
//! - **No answer seals nothing.** A node that does not answer, a `NotFound` and a
//!   list that does not verify return their error ([`SdkError::Transport`],
//!   [`SdkError::PeerRecord`]); a fork that taught a revocation returns
//!   [`SdkError::PeerEquivocation`] after what it taught is stored. No entry is
//!   added and the row is unchanged. The message is kept (the queue rule of the
//!   parent module); only `DeviceNotActive` drops it.
//! - **A device with no row** resolves the device from the node in any case
//!   (`resolve.rs` fetches the list and stores what it teaches), so it asks no
//!   second time: the resolution adds the address when it succeeds.
//!
//! The product path ([`Messenger::send`](crate::Messenger::send)) fetches the
//! list on every send before it routes (`messenger/send.rs`) and adds the
//! addresses of the devices it then sends to ([`Profile::note_lists_fetched`]),
//! so the seal does not ask again; it never makes fewer fetches than this rule
//! asks for.
//!
//! The bound: a node that withholds a newer list, or serves an older one that
//! teaches nothing, leaves the contact as it was, and the send goes on from the
//! held list (residual of ADR 0014 section 2.9, closed by PS-925). The set holds
//! public device addresses only, at most one per active device id of each
//! accepted contact (a verified list carries at most 127 ids).
//!
//! **The receive side** (ADR 0002 section 2.10, R7 receive side; user decision
//! of 2026-11-14). The same set says who a received message is from: the inbox
//! names the sender of a message only through a [`ConfirmedSender`], which
//! [`ListsFetched::confirm`] makes only when a list a node served in this open
//! recorded the device address of the session the message opened on. Every
//! other message is returned with no sender, so a revoked device whose row and
//! older list a restored copy put back is never shown as the contact before a
//! fetch of this open taught what the node serves. The receive path never adds
//! an address: the list a first message carries confirms nothing (it is the
//! sender's own claim, `Source::Attached`). The one fetch that confirms a grant
//! received on a `0x01` record (`grant_confirm.rs`) is bounded by its own set
//! beside it and leaves this one as it is, so the next send to that device
//! still makes its first-send fetch.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
};

use pigeon_core::{account::Account, outbound::OutboundConversation};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    error::DirectoryError,
    identity_records::device_list::RemoteDevice,
    session::{peer::SessionPeer, record::SessionRecordAddress},
};

use super::{
    Stored,
    commit::pin_holder,
    confirmation::{FetchedDeviceList, fetched_once},
};
use crate::{
    contacts::{Source, StoredContact},
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, directory::stored_contacts::ReadContact},
};

/// The device addresses whose contact list this open of the profile already
/// fetched on a send (see the module documentation). No `Serialize`, `Clone` or
/// `Debug`: it names the contacts of the profile.
#[derive(Default)]
pub(in crate::profile) struct ListsFetched(Mutex<Addresses>);

/// What [`ListsFetched`] keeps, behind one lock, in memory only.
#[derive(Default)]
struct Addresses {
    /// The addresses whose list a send of this open fetched and verified.
    fetched: HashSet<SessionRecordAddress>,
    /// The addresses whose list this open already tried to fetch to confirm a
    /// grant received on a `0x01` record, whatever the answer was
    /// (`grant_confirm.rs`). Never read by a send.
    grant_tried: HashSet<SessionRecordAddress>,
    /// Whether a learning fetch of the own list (`ServedDeviceList::observe_to_learn`)
    /// whose answer verified happened in this open: the served-this-open flag.
    served: bool,
    /// Whether this open already made the one fetch of the own list that a
    /// refused sibling message triggers, whatever the answer was.
    own_tried: bool,
}

impl ListsFetched {
    /// Whether the list for `address` was fetched in this open. A poisoned lock
    /// reads as not fetched: the send then asks the node again.
    fn holds(&self, address: &SessionRecordAddress) -> bool {
        self.0
            .lock()
            .is_ok_and(|sets| sets.fetched.contains(address))
    }

    /// Records that a list for `address` was fetched and verified in this open.
    /// A poisoned lock records nothing.
    fn record(&self, address: SessionRecordAddress) {
        if let Ok(mut sets) = self.0.lock() {
            sets.fetched.insert(address);
        }
    }

    /// Marks `address` as tried for the receive-side R3 of a grant and says
    /// whether this is the first time in this open. Marked before the request,
    /// so a fetch that fails counts. A poisoned lock says no: the grant is
    /// dropped and no node is asked (fail closed, the opposite of
    /// [`ListsFetched::holds`] on purpose: this bounds what a peer can make the
    /// device ask). The set of fetched lists is not touched.
    pub(super) fn try_first_grant_fetch(&self, address: SessionRecordAddress) -> bool {
        self.0
            .lock()
            .is_ok_and(|mut sets| sets.grant_tried.insert(address))
    }

    /// Records that a verified answer of a learning fetch of the own list was
    /// seen in this open. A poisoned lock records nothing.
    pub(in crate::profile) fn mark_served(&self) {
        if let Ok(mut sets) = self.0.lock() {
            sets.served = true;
        }
    }

    /// Whether a verified answer of a learning fetch of the own list was seen in
    /// this open: the one fact the keep of a sibling's grant asks (spec section
    /// 4.5.5). A poisoned lock reads as not served (fail closed).
    pub(in crate::profile) fn served(&self) -> bool {
        self.0.lock().is_ok_and(|sets| sets.served)
    }

    /// Marks the one own-list fetch of this open as tried and says whether this
    /// is the first time. Marked before the request, so a fetch that fails
    /// counts. A poisoned lock says no: no node is asked (fail closed).
    fn try_first_own_fetch(&self) -> bool {
        self.0.lock().is_ok_and(|mut sets| {
            let first = !sets.own_tried;
            sets.own_tried = true;
            first
        })
    }

    /// The standing of a message opened on the session of `holder`, the active
    /// holder of its id in the list the profile holds: a [`ConfirmedSender`]
    /// only when a list a node served in this open recorded the address of
    /// `holder`; `None` otherwise, and for a poisoned lock (fail closed: the
    /// message is then returned with no sender).
    pub(in crate::profile) fn confirm(&self, holder: &RemoteDevice) -> Option<ConfirmedSender> {
        let address = SessionRecordAddress::of(holder).ok()?;
        self.holds(&address)
            .then_some(ConfirmedSender { holder: *holder })
    }

    /// Poisons the lock of the set, the way a thread that panicked while it
    /// held the lock leaves it: the seam of the test that a poisoned set
    /// confirms no sender and records nothing.
    #[cfg(test)]
    pub(in crate::profile) fn poison_for_a_test(&self) {
        std::thread::scope(|scope| {
            let poisoner = scope.spawn(|| {
                let _held = self.0.lock();
                panic!("a thread that panics with the lock held poisons it");
            });
            assert!(poisoner.join().is_err(), "the thread panicked");
        });
        assert!(self.0.is_poisoned());
    }
}

/// The proof that the device a message opened on was confirmed, in this open
/// of the profile, as the active holder of its id by a `DeviceList` a node
/// served (see the module documentation). Made only by
/// [`ListsFetched::confirm`]; a message names its sender only with it.
///
/// No `Clone`, `Debug`, `Serialize` or `Display`: it is not copied out of the
/// message it confirms, and it names a contact of the profile.
pub(crate) struct ConfirmedSender {
    /// The confirmed device, as the verified list the profile holds names it.
    holder: RemoteDevice,
}

impl AsRef<RemoteDevice> for ConfirmedSender {
    /// The confirmed device.
    fn as_ref(&self) -> &RemoteDevice {
        &self.holder
    }
}

impl Profile {
    /// What one round of a send reads for the device `device_id` of `peer`: the
    /// contact to decide and commit against, and the stored session when one can
    /// be used (`None`: no row, or a row the import refuses, so the send starts
    /// from a bundle).
    ///
    /// The steps are rules R4, R1, R2 and R3 of the parent module, and the first
    /// send after an open: the device must be the active holder of its id in
    /// `read`; its row is read; a row that exists makes the first send of this
    /// open fetch the list ([`Profile::list_of_the_first_send`]); a `0x01` row is
    /// then confirmed from the one fetched list.
    ///
    /// # Errors
    /// [`SdkError::PeerBundle`] with `DeviceNotActive` when the held list, or the
    /// one the first send fetched, does not show the device as the active holder
    /// of its id (what the answer taught is stored first); the errors of
    /// [`Profile::list_of_the_first_send`] and of the R3 confirmation
    /// (`confirmation.rs`).
    pub(super) async fn session_of_holder<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        device_id: DeviceId,
        read: ReadContact,
        (clock, fetched, chosen): (
            &Arc<dyn Clock>,
            &mut Option<FetchedDeviceList>,
            &mut Option<RemoteDevice>,
        ),
    ) -> Result<(ReadContact, Option<OutboundConversation>), SdkError> {
        // R4: a send goes only to the active holder of the id, the same key in
        // every round.
        let remote = read
            .contact
            .device_list()
            .active_device(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        pin_holder(chosen, remote)?;
        let peer = SessionPeer::new(read.contact.identity_doc().keys(), &remote)?;
        match self.stored_session(account, &peer, clock)? {
            // No row: the resolution that follows fetches the records itself.
            Stored::Absent => Ok((read, None)),
            Stored::Ready(conversation) => {
                let read = self
                    .list_of_the_first_send(directory, read, device_id, (fetched, chosen))
                    .await?;
                Ok((read, Some(*conversation)))
            }
            Stored::NotConfirmed(mut conversation) => {
                let read = self
                    .list_of_the_first_send(directory, read, device_id, (fetched, chosen))
                    .await?;
                // R3: the list the node served confirms, and the contact it made
                // is the one the rest of the round reads.
                let peer = read.contact.account_id();
                let list =
                    fetched_once(fetched, directory, peer, &OwnAccount::of_profile(self)).await?;
                let confirmed =
                    self.confirm_bound_session(&read, &remote, &mut conversation, list)?;
                Ok((confirmed, Some(*conversation)))
            }
        }
    }

    /// The first send to the device `device_id` of the contact `read` after this
    /// open: fetches its `DeviceList` once (see the module documentation) and
    /// returns the contact as stored after it. A device whose address this open
    /// already fetched costs nothing and returns `read` as it is.
    ///
    /// `fetched` is the token of the send; it is filled here, so that the R3
    /// confirmation of a `0x01` record asks no second time. `chosen` is the
    /// device the first round chose: a list that gives its id to another key is
    /// refused.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node does not answer or does not hold the
    /// list; [`SdkError::PeerRecord`] for a list that does not verify;
    /// [`SdkError::PeerEquivocation`] for a fork that taught a revocation (stored
    /// first); [`SdkError::PeerBundle`] with `DeviceNotActive` when the stored
    /// contact then lists no active key under the id, or another key than the
    /// round chose; [`SdkError::Store`] with `ContactChanged` when another
    /// handle kept writing the contact (the caller reads again).
    async fn list_of_the_first_send<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        read: ReadContact,
        device_id: DeviceId,
        (fetched, chosen): (&mut Option<FetchedDeviceList>, &mut Option<RemoteDevice>),
    ) -> Result<ReadContact, SdkError> {
        let held = read
            .contact
            .device_list()
            .active_device(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        if self.lists_fetched.holds(&SessionRecordAddress::of(&held)?) {
            return Ok(read);
        }
        let peer = read.contact.account_id();
        let list = fetched_once(fetched, directory, peer, &OwnAccount::of_profile(self)).await?;
        let stored = self.accept_answers_into_basis(
            Source::Resolved,
            peer,
            &[(read.contact.identity_doc_bytes(), list.bytes())],
        )?;
        let holder = stored
            .contact
            .device_list()
            .active_device(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        pin_holder(chosen, holder)?;
        self.lists_fetched
            .record(SessionRecordAddress::of(&holder)?);
        Ok(stored)
    }

    /// Marks the one fetch of the own list that a refused sibling message may
    /// trigger in this open and says whether this is the first time (spec
    /// section 3.10.4 point 4). Call it before the request.
    pub(crate) fn try_first_own_list_fetch(&self) -> bool {
        self.lists_fetched.try_first_own_fetch()
    }

    /// Records, for a test that has no node to serve a list, that a verified list
    /// of the own account was seen in this open.
    #[cfg(test)]
    pub(crate) fn mark_own_list_served_for_a_test(&self) {
        self.lists_fetched.mark_served();
    }

    /// Poisons the lock of the set of fetched lists (the seam of the test that a
    /// poisoned set makes a receiver fetch nothing).
    #[cfg(test)]
    pub(crate) fn poison_lists_fetched_for_a_test(&self) {
        self.lists_fetched.poison_for_a_test();
    }

    /// Records that the resolution of a send fetched and verified the list of
    /// `device`'s account in this open: the resolution is the first-send fetch
    /// of a device with no usable row.
    pub(super) fn note_list_fetched(&self, device: &RemoteDevice) {
        if let Ok(address) = SessionRecordAddress::of(device) {
            self.lists_fetched.record(address);
        }
    }

    /// Records that the list `contact` was accepted from was fetched in this
    /// open, for every device the contact lists as active: the product path
    /// fetches the list before it routes a send (`messenger/send.rs`), so the
    /// seals that follow ask no second time. Called only after the acceptance
    /// returned `Ok`; a device the list does not show as active is never added.
    pub(crate) fn note_lists_fetched(&self, contact: &StoredContact) {
        for (device_id, _key) in contact.device_list().devices().active() {
            if let Some(holder) = contact.device_list().active_device(device_id) {
                self.note_list_fetched(&holder);
            }
        }
    }
}
