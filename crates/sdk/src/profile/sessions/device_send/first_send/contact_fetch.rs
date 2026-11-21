// SPDX-License-Identifier: AGPL-3.0-only
//! The three fetches of a contact's `DeviceList` that the messenger makes outside
//! a seal, each ending in the record of the fetched devices (spec section
//! 3.11.4, rule R4; ADR 0002 section 2.10; `devices/lists_fetched.rs`). The
//! messenger asks for the fetch and gets the contact back; it never says which
//! devices count as fetched, so no caller can record a device from a contact it
//! read somewhere else.
//!
//! - [`Profile::fetch_and_accept_contact`]: step 1 of a send
//!   (`messenger/send.rs`): the list of a claimed account, accepted against the
//!   `IdentityDoc` already proven.
//! - [`Profile::fetch_and_add_contact`]: the first sight of a carried account of
//!   a fan-out (`messenger/send/fanout.rs`): the list, accepted with its
//!   `IdentityDoc` as a new contact or a held one.
//! - [`Profile::learn_contact_list`]: the learning fetch of a rotation round
//!   (`messenger/rotation_run/grant_seal.rs`, row W8): the list of a contact the
//!   profile holds. A node that refuses to serve it, a list the rules refuse and
//!   a missing contact record nothing and leave the held list.
//!
//! The devices are recorded by one private function, after the acceptance
//! returned `Ok` and for the devices the accepted contact shows as active, never
//! before and never for a device the list does not show as active. This module is
//! a child of `first_send.rs` so that it can make the [`VerifiedListFetch`]
//! proof, which no other module can.

use pigeon_crypto::account::AccountId;

use super::VerifiedListFetch;
use crate::{
    contacts::StoredContact,
    directory::{DirectoryClient, OwnAccount},
    error::{SdkError, is_refusal},
    port::DirectoryNode,
    profile::Profile,
};

impl Profile {
    /// The list of `peer` fetched from `directory` and accepted against
    /// `document`, the proven `IdentityDoc` of `peer`; the stored contact, whose
    /// active devices count as fetched in this open (step 1 of a send, so the
    /// seals that follow ask no second time).
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node does not answer or does not hold the
    /// list; [`SdkError::PeerRecord`] for a list that does not verify; the errors
    /// of the acceptance of a contact.
    pub(crate) async fn fetch_and_accept_contact<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        document: &[u8],
    ) -> Result<StoredContact, SdkError> {
        let list = directory
            .fetch_device_list(*peer.as_bytes())
            .await?
            .of_contact(&OwnAccount::of_profile(self))?;
        let contact = self.accept_contact(peer, document, &list)?;
        self.record_fetched_devices(&contact);
        Ok(contact)
    }

    /// The list of `account` fetched from `directory` and stored with its
    /// `document` as the contact (a new contact is unverified, a held one keeps
    /// its trust); the stored contact, whose active devices count as fetched in
    /// this open (the first sight of a carried account of a fan-out).
    ///
    /// # Errors
    /// As [`Profile::fetch_and_accept_contact`], and the errors of adding a
    /// contact from its answers.
    pub(crate) async fn fetch_and_add_contact<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        account: &AccountId,
        document: &[u8],
    ) -> Result<StoredContact, SdkError> {
        let list = directory
            .fetch_device_list(*account.as_bytes())
            .await?
            .of_contact(&OwnAccount::of_profile(self))?;
        let contact = self.add_contact_from_answers(account, &[(document, &list)])?;
        self.record_fetched_devices(&contact);
        Ok(contact)
    }

    /// The contact of `peer` with its `DeviceList` as it stands now (row W8): one
    /// learning fetch on `directory`, kept by the contact rules, and the active
    /// devices of the kept contact count as fetched in this open. A list the
    /// rules refuse (an older one, a fork, one that does not verify) or one the
    /// node refuses to serve leaves the held verified list and records nothing.
    /// `None` when no contact is held.
    ///
    /// # Errors
    /// [`SdkError::Transport`] when the node did not answer; [`SdkError::Store`].
    pub(crate) async fn learn_contact_list<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
    ) -> Result<Option<StoredContact>, SdkError> {
        let served = match directory.fetch_device_list(*peer.as_bytes()).await {
            Ok(served) => served,
            Err(error) if is_refusal(&error) => return self.contact(peer),
            Err(error) => return Err(error.into()),
        };
        let list = served.of_contact(&OwnAccount::of_profile(self))?;
        let Some(held) = self.contact(peer)? else {
            return Ok(None);
        };
        match self.accept_contact(peer, held.identity_doc_bytes(), &list) {
            Ok(contact) => {
                self.record_fetched_devices(&contact);
                Ok(Some(contact))
            }
            Err(SdkError::Store(error)) => Err(error.into()),
            Err(_refused) => self.contact(peer),
        }
    }

    /// Records the list `contact` was accepted from as fetched, for every device
    /// the contact lists as active: the one function that makes the proof for a
    /// whole contact. Called only after the acceptance returned `Ok`.
    fn record_fetched_devices(&self, contact: &StoredContact) {
        for (device_id, _key) in contact.device_list().devices().active() {
            let Some(holder) = contact.device_list().active_device(device_id) else {
                continue;
            };
            if let Ok(proof) = VerifiedListFetch::of(&holder) {
                self.lists_fetched.record(proof);
            }
        }
    }

    /// Records `contact` as fetched for a test that has no node to serve the
    /// list. Nothing outside a test build can record from a contact the caller
    /// holds.
    #[cfg(test)]
    pub(crate) fn note_lists_fetched_for_a_test(&self, contact: &StoredContact) {
        self.record_fetched_devices(contact);
    }
}
