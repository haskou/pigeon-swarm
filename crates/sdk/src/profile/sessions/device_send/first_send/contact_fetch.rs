// SPDX-License-Identifier: AGPL-3.0-only
//! The fetches of a contact's `DeviceList` that the messenger makes
//! outside a seal, each ending in the record of the fetched devices (spec
//! section 3.11.4, rule R4; `pigeon_core::send::fetched_lists`). The messenger
//! gets the contact back and never says which devices count as fetched, so no
//! caller can record a device from a contact it read elsewhere.
//! [`Profile::fetch_and_accept_contact`] is step 1 of a send;
//! [`Profile::fetch_and_add_contact`] is the first sight of a carried account
//! of a fan-out and [`Profile::fetch_contact_list`] the fetch for a held contact
//! of a fan-out (row W8), where only a list learned now counts;
//! [`Profile::learn_contact_list`] is the fetch of the receiver, when a message of
//! a held contact opened and no list of the open names its device (`ContactListLearner`): a node
//! that refuses, a list the rules refuse or a missing contact record nothing. The
//! devices are recorded by one
//! function, after the acceptance returned `Ok` and only for devices the
//! accepted contact shows as active. This module is a child of `first_send.rs`
//! so that it can make the [`VerifiedListFetch`] proof.

use std::{future::Future, pin::Pin};

use pigeon_crypto::account::AccountId;

use super::VerifiedListFetch;
use crate::{
    contacts::{Source, StoredContact},
    directory::{DirectoryClient, OwnAccount},
    error::{SdkError, StoreCause, is_refusal},
    port::DirectoryNode,
    profile::{ContactListLearner, Profile, ReadContact, directory::stored_contacts::NoContact},
};

/// The receiver asks for the learning fetch of a held contact's list on its class N connection
/// (`ReceiverDirectory::contacts`), whose answer is observed or refused.
impl<N: DirectoryNode> ContactListLearner for DirectoryClient<N> {
    fn learn_contact_list<'call>(
        &'call mut self,
        profile: &'call Profile,
        peer: &'call AccountId,
    ) -> Pin<Box<dyn Future<Output = Result<(), SdkError>> + 'call>> {
        Box::pin(async move { profile.learn_contact_list(self, peer).await.map(drop) })
    }
}

impl Profile {
    /// The list of `peer` fetched from `directory` and accepted against
    /// `document`, the proven `IdentityDoc` of `peer`; the contact with the
    /// record it is stored as, on which a send accepts the account
    /// ([`Profile::accept_fetched`]). Its active devices count as fetched in
    /// this open (step 1 of a send, so the seals ask no second time).
    /// `held_at_start` says whether the contact was held when the call that fetches began, before
    /// its first wait: such a contact that is gone now was deleted, and is not written back.
    /// Errors: `Transport`, `PeerRecord`, `ProfileNotAContact` for the deleted contact, and the
    /// acceptance of a contact.
    pub(crate) async fn fetch_and_accept_contact<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        document: &[u8],
        held_at_start: bool,
    ) -> Result<ReadContact, SdkError> {
        let list = directory
            .fetch_device_list(*peer.as_bytes())
            .await?
            .of_contact(&OwnAccount::of_profile(self))?;
        let stored = self.accept_answers_after_wait(
            Source::Served,
            peer,
            &[(document, &list)],
            NoContact::after(held_at_start),
        )?;
        self.record_fetched_devices(stored.contact());
        Ok(stored)
    }

    /// The list of `account` fetched from `directory` and stored with its
    /// `document` as the contact (a new contact is unverified, a held one keeps
    /// its trust); its active devices count as fetched in this open (the first
    /// sight of a fan-out's carried account). Errors: as
    /// [`Profile::fetch_and_accept_contact`], and adding a contact.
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
        self.add_contact_from_answers(account, &[(document, &list)])
    }

    /// The contact of `peer` with its `DeviceList` as `directory` serves it now (row W8), kept by
    /// the contact rules: `None` when no contact is held. Its active devices count as fetched in
    /// this open. Unlike [`Profile::learn_contact_list`] it gives no held list back: a node that
    /// does not serve the list and a list the rules refuse are errors, so whoever is told of a
    /// grant is active by a list learned now. Errors: `Transport`, `PeerRecord`, and the acceptance
    /// of a contact.
    pub(crate) async fn fetch_contact_list<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
    ) -> Result<Option<StoredContact>, SdkError> {
        let served = directory.fetch_device_list(*peer.as_bytes()).await?;
        let list = served.of_contact(&OwnAccount::of_profile(self))?;
        self.accept_list_of_held(peer, &list)
    }

    /// The contact of `peer` with its `DeviceList` as it stands now:
    /// one learning fetch on `directory`, kept by the contact rules; the kept
    /// contact's active devices count as fetched in this open. A list the rules
    /// refuse, or a node that does not serve, leaves the held list and records
    /// nothing. `None` when no contact is held.
    pub(crate) async fn learn_contact_list<N: DirectoryNode>(
        &self,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
    ) -> Result<Option<StoredContact>, SdkError> {
        let served = match directory.fetch_device_list(*peer.as_bytes()).await {
            Ok(served) => served,
            Err(error) if is_refusal(&error) => return self.contact_crypto(peer),
            Err(error) => return Err(error.into()),
        };
        let list = served.of_contact(&OwnAccount::of_profile(self))?;
        match self.accept_list_of_held(peer, &list) {
            Ok(contact) => Ok(contact),
            Err(SdkError::Store(StoreCause(error))) => Err(error.into()),
            Err(_refused) => self.contact_crypto(peer),
        }
    }

    /// Accepts `list`, which a node served, for the held contact of `peer` and records its devices
    /// as fetched; `None` when no contact is held. Errors: the acceptance of a contact.
    fn accept_list_of_held(
        &self,
        peer: &AccountId,
        list: &[u8],
    ) -> Result<Option<StoredContact>, SdkError> {
        let Some(held) = self.contact_crypto(peer)? else {
            return Ok(None);
        };
        let contact = self.accept_contact_crypto(peer, held.identity_doc_bytes(), list)?;
        self.record_fetched_devices(&contact);
        Ok(Some(contact))
    }

    /// Records the list `contact` was accepted from as fetched, for every device
    /// the contact lists as active: the one function that makes the proof for a
    /// whole contact. Called only after the acceptance of served answers returned `Ok`: here, and
    /// by the add of a contact (`Profile::add_contact_from_answers`).
    pub(in crate::profile) fn record_fetched_devices(&self, contact: &StoredContact) {
        for holder in contact.active_holders() {
            if let Ok(proof) = VerifiedListFetch::of(&holder) {
                self.lists_fetched.record(proof.spend());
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
