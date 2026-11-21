// SPDX-License-Identifier: AGPL-3.0-only
//! The first send to a device after a profile opens (spec section 3.11.4, rule
//! R4, row "First send after a profile open"; ADR 0011 section 2.6 "Freshness
//! beyond R3"; user rule of 2026-11-03).
//!
//! A restored profile puts back session rows and an older contact list, so the
//! provenance byte of a stored row cannot prove that the device is still active:
//! a row of a key the current list revokes comes back with the copy, and the row
//! the revocation deleted is back too. The first send per device after
//! each open therefore asks a node for the contact's `DeviceList`, **whatever the
//! byte says** (`0x02` as well as `0x01`), and seals only on what the answer
//! teaches:
//!
//! - **The set.** [`ListsFetched`] (`devices/lists_fetched.rs`) holds the device
//!   addresses whose list this open already fetched. A device address is added
//!   only after an answer that verified (it taught something, or was the same or
//!   a lower list), never before; a poisoned lock reads as "not fetched".
//! - **The fetch.** One request per send, from the `directory` of the send, with
//!   the token of rule R3 (`confirmation.rs`): a `0x01` record then confirms from
//!   the same answer, so a send never asks twice. The bytes go through the
//!   contact rules as an answer that has the contact in hand
//!   (`Source::Resolved`): a newer list is joined, an older or forked one teaches
//!   its revocations, all of it stored in one transaction that also deletes the
//!   rows of every key it newly revokes. The round then goes on from the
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
//! addresses of the devices it then sends to
//! ([`Profile::fetch_and_accept_contact`]), so the seal does not ask again; it
//! never makes fewer fetches than this rule asks for. The other two fetches of
//! a contact's list that the messenger makes, the first sight of a carried
//! account of a fan-out and the learning fetch of a rotation round, add the
//! addresses the same way (`first_send/contact_fetch.rs`).
//!
//! **The proof.** [`ListsFetched::record`] takes a [`VerifiedListFetch`], which
//! this module alone can make: its field and its constructor have no visibility
//! modifier, so rustc lets only this module and its child `contact_fetch.rs` name
//! them. Each mint sits right after the `Ok` of the answer it stands for: the
//! first send of a device with a row ([`Profile::list_of_the_first_send`], after
//! the acceptance and the pin of the holder), the resolution of a device with no
//! row ([`Profile::record_resolved_list`], from the `Resolved` that only the
//! resolution builds), and the three fetches of `contact_fetch.rs`. No function
//! of the product takes a device, a contact or an address from its caller to
//! record it.
//!
//! The bound: a node that withholds a newer list, or serves an older one that
//! teaches nothing, leaves the contact as it was, and the send goes on from the
//! held list (residual of ADR 0014 section 2.9). The set holds
//! public device addresses only, at most one per active device id of each
//! accepted contact (a verified list carries at most 127 ids).
//!
//! **The receive side** (the sender of a received message is named only through a
//! `ConfirmedSender`) is in `devices/lists_fetched.rs`; it reads the same set and
//! never adds an address to it.

use std::sync::Arc;

use pigeon_core::{account::Account, outbound::OutboundConversation};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    error::{CryptoError, DirectoryError},
    identity_records::device_list::RemoteDevice,
    session::{peer::SessionPeer, record::SessionRecordAddress},
};

use super::{
    Stored,
    commit::pin_holder,
    confirmation::{FetchedDeviceList, fetched_once},
    resolve::Resolved,
};
use crate::{
    contacts::Source,
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, directory::stored_contacts::ReadContact},
};

mod contact_fetch;

/// The proof that a verified answer fetched the `DeviceList` of the device at
/// `address` in this open: what `ListsFetched::record` takes (see the module
/// documentation, "The proof").
///
/// Public only so that a compile-fail test can name it (as
/// [`FetchedDeviceList`]); no public function takes or returns one. It has no
/// `Default`, `Clone`, `Copy`, `Debug`, `Display` or `Serialize`: it is made
/// once per accepted answer, spent by value, and never formatted. The field and
/// the constructor carry no visibility modifier on purpose: do not widen them.
pub struct VerifiedListFetch {
    address: SessionRecordAddress,
}

impl VerifiedListFetch {
    /// The proof for `holder`, the device a verified list shows as active.
    /// Called only right after the answer it stands for was accepted.
    ///
    /// # Errors
    /// [`CryptoError::InvalidDeviceId`] for a device id libsignal refuses.
    fn of(holder: &RemoteDevice) -> Result<Self, CryptoError> {
        Ok(Self {
            address: SessionRecordAddress::of(holder)?,
        })
    }
}

impl From<VerifiedListFetch> for SessionRecordAddress {
    /// Spends the proof: the address it stands for.
    fn from(proof: VerifiedListFetch) -> Self {
        proof.address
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
        self.lists_fetched.record(VerifiedListFetch::of(&holder)?);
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

    /// Whether this open recorded the list of `device` as fetched (the read seam
    /// of the tests outside `profile`, which cannot reach the set).
    #[cfg(test)]
    pub(crate) fn list_fetched_for_a_test(&self, device: &RemoteDevice) -> bool {
        self.lists_fetched.confirm(device).is_some()
    }

    /// Records that the resolution of a send fetched and verified the list of
    /// the device it resolved in this open: the resolution is the first-send
    /// fetch of a device with no usable row. The device is read from `resolved`,
    /// which only the resolution builds after it stored what the answer taught.
    pub(super) fn record_resolved_list(&self, resolved: &Resolved) {
        if let Ok(proof) = VerifiedListFetch::of(&resolved.device) {
            self.lists_fetched.record(proof);
        }
    }
}
