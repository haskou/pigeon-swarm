// SPDX-License-Identifier: AGPL-3.0-only
//! Rule R3 of ADR 0011 section 2.6: the confirmation of a bound (`0x01`)
//! session by a `DeviceList` fetched from a node, before the first send on it.
//!
//! A responder holds the initiator's list only as fresh as the initiator's own
//! view: a revoked device that never learned its revocation attaches itself as
//! active. [`fetch_device_list`] asks the `directory` connection of the send
//! through `pigeon_directory::fetch_for_r3`, the one fetch that makes a
//! `FetchedDeviceList`. What the bytes teach is stored in every case
//! (`accept_served_list`); the promotion is decided by
//! `SendReadyConfirmation::decide` of `pigeon-crypto`, which confirms only when
//! the served list itself became the contact's newest and names the record's
//! key as the active holder of its id: an older list or a fork never confirms,
//! else the first message's list would confirm itself. No answer stores nothing
//! and keeps the message. Another holder is [`DirectoryError::DeviceNotActive`],
//! with no new session in the same call. The byte and the list are one
//! compare-and-swap.

use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::{
    account::AccountId,
    error::{DirectoryError, RecordError},
    identity_records::{device_list::RemoteDevice, fetched::FetchedDeviceList},
    session::{
        peer::SessionPeer,
        send_ready::{R3Outcome, SendReadyConfirmation},
    },
};
use pigeon_directory::{DeviceListSource, fetch_for_r3};
use pigeon_store::sessions::SessionRows;

use super::before_send_commit;
use crate::{
    contacts::{Acceptance, accept_served_list},
    directory::{DirectoryClient, OwnAccount},
    error::{RecordCause, SdkError},
    port::DirectoryNode,
    profile::{Profile, directory::stored_contacts::ReadContact, sessions::session_commit_error},
};

/// The directory connection of one send, as the source of the R3 fetch. `own`
/// is this account: its own list is never read as a contact's (ADR 0027
/// section 2.2).
struct DirectorySource<'send, N: DirectoryNode> {
    directory: &'send mut DirectoryClient<N>,
    own: &'send OwnAccount,
}

impl<N: DirectoryNode> DeviceListSource for DirectorySource<'_, N> {
    type Error = SdkError;

    async fn fetch_device_list(&mut self, account_id: &AccountId) -> Result<Vec<u8>, SdkError> {
        self.directory
            .fetch_device_list(*account_id.as_bytes())
            .await?
            .of_contact(self.own)
    }
}

/// The R3 fetch: asks `directory` for the `DeviceList` of `peer` and returns it
/// as the input of the confirmation. One request, no bundle, no one-time
/// prekey. Errors: `Transport` (the message stays queued),
/// `OwnListAsContactList`.
pub(super) async fn fetch_device_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    own: &OwnAccount,
) -> Result<FetchedDeviceList, SdkError> {
    fetch_for_r3(&mut DirectorySource { directory, own }, peer).await
}

/// The token of this send: the one kept from an earlier step or round of the
/// send, or the result of one [`fetch_device_list`] made now. A send asks the
/// node for the list once, whichever of the two rules that need it (R3 here,
/// the first send after an open in `first_send.rs`) comes first. Errors: As
/// [`fetch_device_list`].
pub(super) async fn fetched_once<'send, N: DirectoryNode>(
    fetched: &'send mut Option<FetchedDeviceList>,
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    own: &OwnAccount,
) -> Result<&'send FetchedDeviceList, SdkError> {
    if fetched.is_none() {
        *fetched = Some(fetch_device_list(directory, peer, own).await?);
    }
    fetched.as_ref().ok_or(SdkError::SessionNotConfirmed)
}

impl Profile {
    /// Confirms `conversation`, the resumed bound session with `remote`, from
    /// `fetched` and stores the confirmed byte with the contact the fetch made;
    /// returns that contact with its record, the base to commit against. `read`
    /// is the contact the send read (the compare-and-swap base). Nothing is
    /// confirmed on any error.
    pub(super) fn confirm_bound_session(
        &self,
        read: &ReadContact,
        remote: &RemoteDevice,
        conversation: &mut OutboundConversation,
        fetched: &FetchedDeviceList,
    ) -> Result<ReadContact, SdkError> {
        let peer = read.contact.account_id_crypto();
        let acceptance = match accept_served_list(&read.contact, fetched.bytes()) {
            Ok(acceptance) => acceptance,
            Err(SdkError::PeerRecord(RecordCause(RecordError::NotNewer { .. }))) => {
                return Err(SdkError::SessionNotConfirmed);
            }
            Err(other) => return Err(other),
        };
        let Acceptance {
            contact, refusal, ..
        } = acceptance;
        let holder = contact.ensure_holder(remote);
        let served_list_is_newest = contact.device_list_bytes() == fetched.bytes();
        let Some(holder) = holder else {
            self.store_contact(peer, Some(read), &contact)?;
            return Err(DirectoryError::DeviceNotActive.into());
        };
        if let Some(refusal) = refusal {
            self.store_contact(peer, Some(read), &contact)?;
            return Err(refusal);
        }
        if !served_list_is_newest {
            self.store_contact(peer, Some(read), &contact)?;
            return Err(SdkError::SessionNotConfirmed);
        }
        // The holder with the verified keys of its account, from the same list.
        let holder = SessionPeer::new(contact.identity_doc_crypto().keys(), &holder)?;
        let confirmation = Self::decide_promotion(read, fetched, &holder)?;
        conversation.confirm_send_ready(confirmation)?;
        // Test hook only: lets another handle write the contact in this gap.
        before_send_commit();
        self.store_contact_with(peer, Some(read), &contact, |writes| {
            conversation
                .commit(&mut SessionRows::new(writes))
                .map_err(session_commit_error)
        })
    }

    /// The confirmation of rule R3 for `holder` from `fetched`, decided by
    /// `pigeon-crypto` against the contact as it was read before the fetch and
    /// the state the store keeps with it.
    fn decide_promotion(
        read: &ReadContact,
        fetched: &FetchedDeviceList,
        holder: &SessionPeer,
    ) -> Result<SendReadyConfirmation, SdkError> {
        let held = &read.contact;
        let outcome = SendReadyConfirmation::decide(
            fetched,
            held.device_list_crypto(),
            held.device_list_bytes(),
            read.record().reload_state(),
            held.identity_doc_crypto().keys(),
            holder,
        )?;
        match outcome {
            R3Outcome::Confirmed(confirmation) => Ok(confirmation),
            R3Outcome::AnotherHolder => Err(DirectoryError::DeviceNotActive.into()),
            R3Outcome::NotConfirmed => Err(SdkError::SessionNotConfirmed),
        }
    }
}
