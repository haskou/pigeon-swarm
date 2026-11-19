// SPDX-License-Identifier: AGPL-3.0-only
//! Rule R3 of ADR 0011 section 2.6: the confirmation of a bound (`0x01`)
//! session by a `DeviceList` fetched from a node, before the first send on it
//! (PS-491; finding F10 of PS-490 and F2 of SL-RULE483).
//!
//! A responder that bound a first message holds the initiator's list only as
//! fresh as the initiator's own view: a revoked device that never learned its
//! revocation attaches itself as active. The record may therefore send only
//! after one fetch, and only on what that fetch taught:
//!
//! - **Who fetches.** [`fetch_device_list`] asks the `directory` connection of
//!   the send, the one a bundle fetch of the same call would use, and nothing
//!   else (F10: no node set of its own). It mints the [`FetchedDeviceList`]
//!   token. The field is private to this module and nothing else builds one,
//!   so the list that came with the first message, the contact's held list or
//!   any `VerifiedDeviceList` cannot stand in (F2; trybuild
//!   `fetched_device_list_made_by_hand`). The send fetches once and keeps the
//!   token across the rounds of a compare-and-swap conflict.
//! - **What a node's answer may do.** The bytes go through the join or the
//!   stale step of the contact (`accept_served_list`, point 6 of the ADR) and
//!   what they teach is stored in every case. The record is confirmed only
//!   when the served list itself became the contact's newest list (newer than
//!   the one held, or the same bytes) and names the record's own key as the
//!   active holder of its id. A list **older** than the held one, or a **fork**
//!   of it, is a node as stale as the first message or worse: it is never a
//!   confirmation, because reading the holder from the held list afterwards
//!   would let the first message's list confirm itself. This is stricter than
//!   the literal text of R3 for an older list that teaches nothing (the
//!   message stays queued until a fresher answer instead of confirming).
//! - **No answer.** A transport failure, a `NotFound` or a list that does not
//!   verify stores nothing and returns the error: the message stays queued.
//! - **Another holder.** When the joined list does not show the record's key as
//!   the active holder of the id (revoked, standby, or the id reused), the
//!   answer is [`DirectoryError::DeviceNotActive`] and the queued copy for the
//!   device is dropped. The send does **not** go on to a new session with the
//!   new holder of the id in the same call: the caller decides what to send to
//!   it. The rows of a revoked key go with the list that taught the revocation
//!   (`Profile::store_contact_with`, PS-348).
//! - **One transaction.** The confirmed byte and the list update are stored
//!   together (`Profile::store_contact_with`), both compare-and-swap, so a
//!   restart in the middle leaves either both or neither.

use pigeon_core::outbound::OutboundConversation;
use pigeon_crypto::{
    account::AccountId,
    error::{DirectoryError, RecordError},
    identity_records::device_list::RemoteDevice,
    session::peer::SessionPeer,
};
use pigeon_store::sessions::SessionRows;

use super::before_send_commit;
use crate::{
    contacts::{Acceptance, accept_served_list},
    directory::{DirectoryClient, OwnAccount},
    error::SdkError,
    port::DirectoryNode,
    profile::{Profile, directory::stored_contacts::ReadContact, sessions::session_commit_error},
};

/// The bytes of a `DeviceList` that a node served in the fetch of rule R3
/// (ADR 0011 section 2.6): the only input of the confirmation of a bound
/// session.
///
/// It is made by the R3 fetch of this module and by nothing else: the field is
/// private to this module. The list that came with a first message, a contact's
/// held list and a verified list read from the store have no way to become one,
/// which is the rule that a bound session is confirmed by a fetched list only
/// (SL-RULE483 F2). The type is public so that the compile-fail test of the
/// crate can name it; no public function takes or returns one. Public data.
///
/// No `Clone`: one token per fetch.
pub struct FetchedDeviceList {
    bytes: Vec<u8>,
}

impl FetchedDeviceList {
    /// The signed bytes the node served, not verified yet.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// The R3 fetch: asks `directory` for the `DeviceList` of `peer` and returns it
/// as the token of the confirmation. One request, no bundle, no one-time
/// prekey. `own` is the account of this profile: its own list is never read
/// as a contact's (ADR 0027 section 2.2).
///
/// # Errors
/// [`SdkError::Transport`] when the request fails or the node refuses it
/// (`NotFound` included): the message stays queued;
/// [`SdkError::OwnListAsContactList`] when `peer` is `own`.
pub(super) async fn fetch_device_list<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    peer: &AccountId,
    own: &OwnAccount,
) -> Result<FetchedDeviceList, SdkError> {
    let bytes = directory
        .fetch_device_list(*peer.as_bytes())
        .await?
        .of_contact(own)?;
    Ok(FetchedDeviceList { bytes })
}

/// The token of this send: the one kept from an earlier step or round of the
/// send, or the result of one [`fetch_device_list`] made now. A send asks the
/// node for the list once, whichever of the two rules that need it (R3 here,
/// the first send after an open in `first_send.rs`) comes first.
///
/// # Errors
/// As [`fetch_device_list`].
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
    /// `fetched` (see the module documentation) and stores the confirmed byte
    /// with the contact the fetch made. Returns that contact with the record it
    /// was stored as, the one to read from and to commit against for the rest of
    /// the send.
    ///
    /// `read` is the contact the send read, the base of the compare-and-swap.
    ///
    /// # Errors
    /// [`SdkError::PeerBundle`] with `DeviceNotActive` when the joined list does
    /// not show `remote` as the active holder of its id (what the list taught
    /// is stored first); [`SdkError::SessionNotConfirmed`] when the served list
    /// is older than the held one (what it revokes is stored);
    /// [`SdkError::PeerEquivocation`] for a fork; [`SdkError::PeerRecord`] for a
    /// list that does not verify; [`SdkError::Store`] with `ContactChanged` or
    /// `SessionRecordChanged` when another handle wrote in between (the caller
    /// reads again); nothing is confirmed in any error case.
    pub(super) fn confirm_bound_session(
        &self,
        read: &ReadContact,
        remote: &RemoteDevice,
        conversation: &mut OutboundConversation,
        fetched: &FetchedDeviceList,
    ) -> Result<ReadContact, SdkError> {
        let peer = read.contact.account_id();
        let acceptance = match accept_served_list(&read.contact, fetched.bytes()) {
            Ok(acceptance) => acceptance,
            Err(SdkError::PeerRecord(RecordError::NotNewer { .. })) => {
                return Err(SdkError::SessionNotConfirmed);
            }
            Err(other) => return Err(other),
        };
        let Acceptance {
            contact, refusal, ..
        } = acceptance;
        let holder = contact.device_list().active_device(remote.device_id());
        let served_list_is_newest = contact.device_list_bytes() == fetched.bytes();
        let Some(holder) = holder.filter(|holder| holder == remote) else {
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
        let holder = SessionPeer::new(contact.identity_doc().keys(), &holder)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (PS-491): the one promotion of a bound session in the sdk, reached only with the holder read from the list the fetched DeviceList left (ADR 0011 section 2.6 R3, SL-RULE483 F2)"
        )]
        let promoted = conversation.confirm_send_ready(&holder);
        promoted?;
        // Test hook only: lets another handle write the contact in this gap.
        before_send_commit();
        self.store_contact_with(peer, Some(read), &contact, |writes| {
            conversation
                .commit(&mut SessionRows::new(writes))
                .map_err(session_commit_error)
        })
    }
}
