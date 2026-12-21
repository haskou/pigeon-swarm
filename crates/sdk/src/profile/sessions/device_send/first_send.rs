// SPDX-License-Identifier: AGPL-3.0-only
//! The first send to a device after a profile opens (spec section 3.11.4, rule
//! R4; ADR 0011 section 2.6, "Freshness beyond R3").
//!
//! A restored profile brings back stale session rows and an older contact list,
//! so the provenance byte cannot prove the device is still active. The first
//! send per device after each open therefore fetches the contact's `DeviceList`
//! whatever the byte says, and seals only on what the answer teaches: no
//! answer, `NotFound` or an unverified list returns the error, adds nothing and
//! keeps the message; only `DeviceNotActive` drops it. [`ListsFetched`] holds
//! public device addresses only, added after a verified answer, never before.
//! [`ListsFetched::record`] takes a spent [`VerifiedListFetch`] that only this
//! module and `contact_fetch.rs` can build, each right after the answer it
//! stands for. A node that withholds a newer list leaves the held list
//! (residual of ADR 0014 section 2.9). The receive side is in
//! `pigeon_core::send::fetched_lists`.

use std::sync::Arc;

use pigeon_core::{account::Account, outbound::OutboundConversation};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    error::{CryptoError, DirectoryError},
    identity_records::{device_list::RemoteDevice, fetched::FetchedDeviceList},
    session::{peer::SessionPeer, record::SessionRecordAddress},
};

use super::{Stored, commit::pin_holder, confirmation::fetched_once, resolve::Resolved};
use crate::{
    contacts::Source,
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, directory::stored_contacts::ReadContact},
};

mod contact_fetch;

/// What the rounds of one send have learned about the device it sends to: the
/// list the node served (the send's token, so R3 asks no second time) and the
/// key that held the device id in the first round (R4: the same key in every
/// round). Both are filled by the first round that needs them.
pub(super) struct LearnedInSend<'send> {
    pub(super) fetched: &'send mut Option<FetchedDeviceList>,
    pub(super) chosen: &'send mut Option<RemoteDevice>,
}

/// The proof that a verified answer fetched the `DeviceList` of the device at
/// `address` in this open. Spending it (`VerifiedListFetch::spend`) gives the
/// `SpentListFetch` that `ListsFetched::record` takes. Public only for the
/// compile-fail test; no `Default`, `Clone`, `Copy`, `Debug`, `Display` or
/// `Serialize`. Field and constructor carry no visibility modifier on purpose:
/// do not widen them.
pub struct VerifiedListFetch {
    address: SessionRecordAddress,
}

impl VerifiedListFetch {
    /// The proof for `holder`, the device a verified list shows as active.
    /// Called only right after the answer it stands for was accepted. Errors:
    /// [`CryptoError::InvalidDeviceId`] for a device id libsignal refuses.
    fn of(holder: &RemoteDevice) -> Result<Self, CryptoError> {
        Ok(Self {
            address: SessionRecordAddress::of(holder)?,
        })
    }
}

/// What `ListsFetched::record` takes: the address of a [`VerifiedListFetch`]
/// that was spent. Only this module makes one, from a proof. No `Default`,
/// `Clone`, `Copy`, `Debug`, `Display` or `Serialize` (held by `tests.rs`). The
/// field and the constructor carry no visibility modifier on purpose: do not
/// widen them.
pub(crate) struct SpentListFetch(SessionRecordAddress);

impl From<SpentListFetch> for SessionRecordAddress {
    fn from(spent: SpentListFetch) -> Self {
        spent.0
    }
}

impl VerifiedListFetch {
    /// Spends the proof: the address it stands for.
    fn spend(self) -> SpentListFetch {
        SpentListFetch(self.address)
    }
}

impl Profile {
    /// What one round of a send reads for the device `device_id` of `peer`: the
    /// contact to commit against and the stored session when usable. Rules R4,
    /// R1, R2, R3: the device must be the active holder of its id in `read`; an
    /// existing row makes the first send fetch the list; a `0x01` row is
    /// confirmed from it.
    pub(super) async fn session_of_holder<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        device_id: DeviceId,
        read: ReadContact,
        clock: &Arc<dyn Clock>,
        learned: &mut LearnedInSend<'_>,
    ) -> Result<(ReadContact, Option<OutboundConversation>), SdkError> {
        // R4: a send goes only to the active holder of the id, the same key in
        // every round.
        let remote = read
            .contact
            .holder_of(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        pin_holder(learned.chosen, remote)?;
        let peer = SessionPeer::new(read.contact.identity_doc_crypto().keys(), &remote)?;
        match self.stored_session(account, &peer, clock)? {
            // No row: the resolution that follows fetches the records itself.
            Stored::Absent => Ok((read, None)),
            Stored::Ready(conversation) => {
                let read = self
                    .list_of_the_first_send(directory, read, device_id, learned)
                    .await?;
                Ok((read, Some(*conversation)))
            }
            Stored::NotConfirmed(mut conversation) => {
                let read = self
                    .list_of_the_first_send(directory, read, device_id, learned)
                    .await?;
                // R3: the list the node served confirms, and the contact it made
                // is the one the rest of the round reads.
                let peer = read.contact.account_id_crypto();
                let own = OwnAccount::of_profile(self);
                let list = fetched_once(learned.fetched, directory, peer, &own).await?;
                let confirmed =
                    self.confirm_bound_session(&read, &remote, &mut conversation, list)?;
                Ok((confirmed, Some(*conversation)))
            }
        }
    }

    /// The first send to the device `device_id` of the contact `read` after
    /// this open: fetches its `DeviceList` once and returns the contact as
    /// stored after it; a device already fetched costs nothing. The list is
    /// kept in `learned` so no second fetch is asked; a list that gives the id
    /// of the chosen key to another key is refused (`DeviceNotActive`).
    async fn list_of_the_first_send<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        read: ReadContact,
        device_id: DeviceId,
        learned: &mut LearnedInSend<'_>,
    ) -> Result<ReadContact, SdkError> {
        let held = read
            .contact
            .holder_of(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        if self.lists_fetched.holds(&SessionRecordAddress::of(&held)?) {
            return Ok(read);
        }
        let peer = read.contact.account_id_crypto();
        let own = OwnAccount::of_profile(self);
        let list = fetched_once(learned.fetched, directory, peer, &own).await?;
        let stored = self.accept_answers_into_basis(
            Source::Resolved,
            peer,
            &[(read.contact.identity_doc_bytes(), list.bytes())],
        )?;
        let holder = stored
            .contact
            .holder_of(device_id)
            .ok_or(DirectoryError::DeviceNotActive)?;
        pin_holder(learned.chosen, holder)?;
        self.lists_fetched
            .record(VerifiedListFetch::of(&holder)?.spend());
        Ok(stored)
    }

    /// Marks the one fetch of the own list that a refused sibling message may
    /// trigger in this open and says whether this is the first time (spec
    /// section 3.10.4 point 4). Call it before the request.
    pub(crate) fn try_first_own_list_fetch(&self) -> bool {
        self.lists_fetched.try_first_own_fetch()
    }

    /// Marks the one fetch of the list of `account` that a message of one of its
    /// devices may trigger in this open, and says whether this is the first time
    /// (ADR 0002 section 2.10, R7 receive side). Call it before the request.
    pub(crate) fn try_first_receive_list_fetch(&self, account: &AccountId) -> bool {
        self.lists_fetched.try_first_receive_fetch(account)
    }

    /// Records, for a test that has no node to serve a list, that a verified list
    /// of the own account was seen in this open.
    #[cfg(test)]
    pub(crate) fn mark_own_list_served_for_a_test(&self) {
        self.lists_fetched.mark_served();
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
            self.lists_fetched.record(proof.spend());
        }
    }
}

#[cfg(test)]
mod tests;
