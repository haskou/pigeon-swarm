// SPDX-License-Identifier: AGPL-3.0-only
//! Sealing a message for a device over its stored session: the one send path of
//! the profile (ADR 0011 section 2.6, rules R1 to R4; PS-484).
//!
//! [`Profile::seal_for_device`] is the only path that turns a plaintext into a
//! blob for a device with a stored or a new session. **Every** kind of message
//! goes through it: chat, and grant-only and other control messages
//! ([`Profile::seal_grant_only_for_device`] is this path with no text), because
//! rule R4 has no exception for a kind (ADR 0021 section 2.5: a write grant goes
//! only on a bound and send-ready session). Nothing else in this crate encrypts
//! for a device with the stored table, and `OutboundConversation` refuses a
//! session that is not `0x02` whatever calls it (the second lock, in core). The
//! payload is a payload envelope that carries a grant of the own mailbox when
//! the send gate of `devices/grants/send.rs` lets one go; the caller names the network
//! of that mailbox and the size class of the blob.
//!
//! The steps, each one rule of the ADR:
//!
//! 1. the device is the active holder of its id in the contact's held
//!    `DeviceList` (a standby or revoked key gets no send: R4 goes through
//!    `active_device`), or the contact is not held yet and the next step starts
//!    from a resolution;
//! 2. the table row of that device address is read and imported (R1: one record
//!    per address; R2: the byte decides):
//!    - `0x02` is used: the send reuses its session, with no bundle fetch and
//!      no one-time prekey spent;
//!    - `0x01` is **not** used before rule R3 ran: the send fetches the peer's
//!      `DeviceList` once, from the same `directory` a bundle fetch of this call
//!      would ask (no bundle, no one-time prekey), and only that fetched list
//!      may confirm the record (`confirmation.rs`, PS-491). A confirmation
//!      moves the byte to `0x02` in the transaction that stores the list and
//!      the send goes on with the confirmed session. **The queue rule** (no
//!      queue exists yet; the first queue card keeps it): on a `0x01` record
//!      every error keeps the message, whatever it is (`SessionNotConfirmed`,
//!      `Transport`, `PeerEquivocation`, `PeerRecord`, `Store`, `Core`): nothing
//!      was sealed and the record is still `0x01`, and a fork or a bad list a
//!      node served must never delete a reply. The one exception is
//!      [`SdkError::PeerBundle`] with `DeviceNotActive`, which drops the copy
//!      for that device; its retry must not go to a new holder of the id;
//!    - no row, or a row the import refuses, counts as no record, and so does a
//!      current state that went stale (`BindingError::StaleStart`, 30 days
//!      without an answer): the send resolves the device and starts a new state
//!      from its verified bundle (byte `0x02`), keeping the older states of the
//!      record;
//! 3. the message is sealed (a frame with the CB1 binding while the state is
//!    session-starting, a plain ratchet message after the first reply), and the
//!    session record is written back in one transaction, a compare-and-swap
//!    against the record it was read from, **before** the blob is returned: a
//!    blob that left with no stored ratchet step would be followed by another
//!    one that reuses its message key. The same transaction checks that the
//!    stored contact still is the one the holder of the id was read from
//!    (`commit.rs`, ADR 0011 section 2.6 point 6.5): a revocation another handle
//!    stored in the gap drops the blob. A record or a contact that moved
//!    meanwhile makes the send read again, up to [`SEND_ATTEMPTS`] times, and the
//!    key it sends to is the one the first round chose.
//!
//! Before step 1, the gate of an identity change (spec section 3.2, `trust.rs`):
//! a verified contact marked changed gets nothing, and no node is asked for
//! anything. The commit of step 3 reads the gate again in its transaction.
//!
//! The blob is returned, not put: a node write needs the write key of the
//! contact's mailbox (ADR 0021 section 2.5), which is the next card's business.
//! A put that fails after this function returned loses that one message and
//! never reuses its key.

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    error::CoreError,
    outbound::{OutboundConversation, SendingDevice},
    payload::SizeClass,
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    error::CryptoError,
    identity_records::device_list::RemoteDevice,
    session::{
        Session,
        binding::BindingError,
        peer::SessionPeer,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordError, SessionRecordStore as _},
    },
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::{ContactError, SessionError, StoreError},
    sessions::SessionTable,
};

use crate::profile::Profile;
use crate::profile::devices::grants::send::SendContent;
use crate::{
    device_account::DeviceAccount, directory::DirectoryClient, error::SdkError, port::DirectoryNode,
};

/// How many times a send reads the record again after another handle or
/// process wrote it between the read and the commit. Each round starts from the
/// record that won; three rounds are far more than two writers of one profile
/// need (the same bound as the other compare-and-swap loops of the profile).
pub(in crate::profile) const SEND_ATTEMPTS: usize = 3;

mod commit;
mod confirmation;
mod first_send;
mod grant_confirm;
mod own_account;
mod resolve;
pub use confirmation::FetchedDeviceList;
pub(crate) use first_send::ConfirmedSender;
pub(in crate::profile) use first_send::ListsFetched;

/// Runs in the two gaps of a send where another handle can write the profile
/// file: before the transaction that stores a confirmation (the contact and the
/// byte `0x02`, `confirmation.rs`), and between sealing a message and committing
/// its session record. A test makes another handle write in the gap. Nothing in
/// a release build.
#[cfg(test)]
fn before_send_commit() {
    test_hook::run();
}

/// Nothing happens between the seal and the commit outside tests.
#[cfg(not(test))]
const fn before_send_commit() {}

#[cfg(test)]
pub(in crate::profile) mod test_hook;

/// What the sessions table held for a device when a send began.
enum Stored {
    /// A `0x02` record, imported: the send reuses it.
    Ready(Box<OutboundConversation>),
    /// A `0x01` record: bound here, not confirmed by a `DeviceList` fetch (R3);
    /// the send confirms it first.
    NotConfirmed(Box<OutboundConversation>),
    /// No row, or a row the import refuses (R2): the next send starts from a
    /// bundle.
    Absent,
}

impl Profile {
    /// Seals `plaintext` for device `device_id` of `peer` and stores the
    /// session's new state; returns the blob for the device's mailbox, of size
    /// class `class`. This is the only send path of the profile and it applies
    /// rule R4 to every kind of message (see the module documentation). A
    /// grant of this device's mailbox in `network` goes with the text when the
    /// send gate of `devices/grants/send.rs` lets one go, and the message goes without
    /// one otherwise.
    ///
    /// `account` is this device's account (the one the profile is bound to) and
    /// `directory` serves the peer's records and bundle, which are asked for
    /// **only** when no usable session exists: a second send to a device
    /// fetches no bundle and spends no one-time prekey.
    ///
    /// # Errors
    /// [`SdkError::OwnListAsContactList`] for the own account, first of all;
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::VerifiedIdentityChanged`] for a verified contact marked
    /// changed (nothing is asked of `directory`, nothing is sealed);
    /// [`SdkError::OwnRecordsNotPublished`] when the profile published no
    /// records to attach; [`SdkError::PeerBundle`] with `DeviceNotActive` when
    /// the held `DeviceList` of the peer does not list the device as active;
    /// [`SdkError::SessionNotConfirmed`] when the record is `0x01` and the node
    /// served no fresh list to confirm it (rule R3, PS-491). On a `0x01` record
    /// every error keeps the message (nothing was sealed, the record stays
    /// `0x01`: [`SdkError::Transport`] for a node that did not answer,
    /// [`SdkError::PeerRecord`] for a list that does not verify,
    /// [`SdkError::PeerEquivocation`] for a fork, [`SdkError::Store`] with
    /// `ContactChanged` or `SessionRecordChanged` when another handle kept
    /// writing, and the others), except [`SdkError::PeerBundle`] with
    /// `DeviceNotActive`, which also covers a fetched list that shows another
    /// holder of the id: the copy for the device is dropped and its retry must
    /// not go to a new holder; the errors of `resolve_for_send`
    /// (`resolve.rs`) and of the contact rules when a new state must start;
    /// [`SdkError::Core`] when the message does not seal (too large, an empty
    /// text, no binding can be made); [`SdkError::Store`] with
    /// `SessionRecordChanged` or `ContactChanged` when the record or the
    /// contact kept moving under every attempt, and the other store errors.
    #[expect(
        clippy::too_many_arguments,
        reason = "the send path's arguments and the grant's network and class"
    )]
    pub async fn seal_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: DeviceId,
        plaintext: &[u8],
        network: &NetworkId,
        class: SizeClass,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        // No text goes to a device of the own account in v1 (spec section
        // 3.8.11, "Kind"): before any store read, request, bundle or one-time
        // prekey. A grant for a sibling goes by `seal_grant_for_sibling`.
        if crate::directory::OwnAccount::of_profile(self).is(peer) {
            return Err(SdkError::OwnListAsContactList);
        }
        self.seal_content_for_device(
            account,
            directory,
            (peer, device_id),
            &SendContent::text(plaintext, network, class),
            clock,
        )
        .await
    }

    /// [`Profile::seal_for_device`] for any content: a text, or nothing for a
    /// grant-only message.
    pub(in crate::profile) async fn seal_content_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        (peer, device_id): (&AccountId, DeviceId),
        content: &SendContent<'_>,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let account = account.account();
        let _ = self.refuse_sending_when_removed()?;
        // Before any directory request, bundle or one-time prekey.
        self.send_gate(peer)?;
        let own_records = self
            .published_records(&account.account_id()?)?
            .ok_or(SdkError::OwnRecordsNotPublished)?;
        let (identity_doc, device_list) = own_records.records_to_hand_out()?;
        let sending = SendingDevice::new(
            self.device.auth_key(),
            own_records.device_list(),
            identity_doc,
            device_list,
        )
        .map_err(CoreError::from)?;
        // The R3 fetch is made once per send, however many rounds it takes, and
        // so is the choice of the device the send is for (`commit.rs`).
        let mut fetched = None;
        let mut chosen = None;
        let mut last_conflict = StoreError::Session(SessionError::SessionRecordChanged);
        for _ in 0..SEND_ATTEMPTS {
            let attempt = self
                .seal_once(
                    account,
                    directory,
                    peer,
                    device_id,
                    content,
                    &sending,
                    &clock,
                    (&mut fetched, &mut chosen),
                )
                .await;
            match attempt {
                Err(SdkError::Core(CoreError::SessionRecord(
                    SessionRecordError::CommitConflict,
                ))) => last_conflict = StoreError::Session(SessionError::SessionRecordChanged),
                // The confirmation stores the byte and the list together: a
                // lost compare-and-swap in either reads both again.
                Err(SdkError::Store(
                    moved @ (StoreError::Session(SessionError::SessionRecordChanged)
                    | StoreError::Contact(ContactError::ContactChanged)),
                )) => last_conflict = moved,
                done => return done,
            }
        }
        Err(last_conflict.into())
    }

    /// One round of [`Profile::seal_for_device`]. `memory` is what the rounds of
    /// one send keep: the R3 fetch and the device the first round chose.
    #[expect(clippy::too_many_arguments, reason = "one round of the one send path")]
    async fn seal_once<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: DeviceId,
        content: &SendContent<'_>,
        sending: &SendingDevice<'_>,
        clock: &Arc<dyn Clock>,
        (fetched, chosen): (&mut Option<FetchedDeviceList>, &mut Option<RemoteDevice>),
    ) -> Result<Vec<u8>, SdkError> {
        let Some(read) = self.read_contact(peer)? else {
            return self
                .seal_from_new_state(
                    account,
                    directory,
                    (peer, device_id),
                    None,
                    (content, sending, clock),
                    chosen,
                )
                .await;
        };
        // R4, R1 to R3 and the first send after an open (`first_send.rs`): the
        // contact the rest of the round reads and the session a row gives.
        let (basis, mut stored_session) = self
            .session_of_holder(
                account,
                directory,
                device_id,
                read,
                (clock, fetched, chosen),
            )
            .await?;
        if let (Some(conversation), Some(remote)) = (stored_session.as_mut(), *chosen) {
            match self.seal_and_commit(conversation, content, sending, (&basis, &remote)) {
                // The current state went stale: a new state starts from a
                // bundle, in this record (R4).
                Err(SdkError::Core(CoreError::Binding(BindingError::StaleStart))) => {}
                done => return done,
            }
        }
        self.seal_from_new_state(
            account,
            directory,
            (peer, device_id),
            stored_session,
            (content, sending, clock),
            chosen,
        )
        .await
    }

    /// No usable session: resolves the device (`resolve.rs`: the records are
    /// fetched, stored as the contact, the device is read from the **stored**
    /// contact and only then is the bundle fetched), starts a state from its
    /// verified bundle (a new session, or a new state in the record `stale` came
    /// from) and seals on it.
    ///
    /// The session row is committed against the contact the resolution stored,
    /// and only while the resolved key still is the holder of the id in it: a
    /// revocation that another handle stored while the bundle was awaited is in
    /// that contact, so no row is written under the revoked key (point 6.5).
    async fn seal_from_new_state<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        (peer, device_id): (&AccountId, DeviceId),
        stale: Option<OutboundConversation>,
        (content, sending, clock): (&SendContent<'_>, &SendingDevice<'_>, &Arc<dyn Clock>),
        chosen: &mut Option<RemoteDevice>,
    ) -> Result<Vec<u8>, SdkError> {
        let resolved = self
            .resolve_for_send(directory, (peer, device_id), chosen)
            .await?;
        // The resolution fetched and verified the list: it was this open's
        // first-send fetch for the device (`first_send.rs`).
        self.note_list_fetched(&resolved.device);
        let mut conversation = match stale {
            Some(mut conversation) => {
                conversation.start_new_state(
                    account,
                    &resolved.device,
                    &resolved.bundle.bundle,
                    resolved.bundle.one_time_prekey.as_ref(),
                )?;
                conversation
            }
            None => OutboundConversation::start_to_device(
                account,
                &resolved.device,
                &resolved.bundle.bundle,
                resolved.bundle.one_time_prekey.as_ref(),
                Arc::clone(clock),
            )?,
        };
        self.seal_and_commit(
            &mut conversation,
            content,
            sending,
            (&resolved.stored, &resolved.device),
        )
    }

    /// The row of the device of `remote`, imported under this account's own
    /// keys (R1, R2). A row that cannot be read is an error, never an empty
    /// answer: a record that is only unreadable must not make the next send
    /// start a new session.
    fn stored_session(
        &self,
        account: &Account,
        remote: &SessionPeer,
        clock: &Arc<dyn Clock>,
    ) -> Result<Stored, SdkError> {
        let table = SessionTable::new(&self.database);
        let Some(record) = table
            .read_record(&SessionRecordAddress::of(remote.device())?)
            .map_err(|_| CryptoError::SessionStoreFailed)?
        else {
            return Ok(Stored::Absent);
        };
        let session = match Session::import_record(
            &account.identity()?,
            account.keys()?,
            account.device_id(),
            account.registration_id(),
            remote,
            record,
            Arc::clone(clock),
        ) {
            Ok(session) => session,
            Err(SessionRecordError::Refused) => return Ok(Stored::Absent),
            Err(other) => return Err(CoreError::from(other).into()),
        };
        match session.provenance() {
            SessionProvenance::SendReady => Ok(Stored::Ready(Box::new(
                OutboundConversation::resume(account, session)?,
            ))),
            SessionProvenance::BoundNotConfirmed => Ok(Stored::NotConfirmed(Box::new(
                OutboundConversation::resume(account, session)?,
            ))),
        }
    }
}
