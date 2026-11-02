// SPDX-License-Identifier: AGPL-3.0-only
//! Sealing a message for a device over its stored session: the one send path of
//! the profile (ADR 0011 section 2.6, rules R1 to R4; PS-484).
//!
//! [`Profile::seal_for_device`] is the only function that turns a plaintext into
//! a blob for a device with a stored or a new session. **Every** kind of message
//! goes through it: chat, grant-only and other control messages, because rule R4
//! has no exception for a kind (ADR 0021 section 2.5: a write grant goes only on
//! a bound and send-ready session). A caller that wants another kind passes its
//! plaintext here; nothing else in this crate encrypts for a device with the
//! stored table, and `OutboundConversation` refuses a session that is not `0x02`
//! whatever calls it (the second lock, in core).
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
//!    - `0x01` is **not** used: [`SdkError::SessionNotConfirmed`], nothing is
//!      sealed and nothing is fetched. The `DeviceList` fetch that moves the
//!      record to `0x02` is rule R3 and card PS-491; this is its seam: it runs
//!      here, before the seal, and only a fetched list may confirm;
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
//!    one that reuses its message key. A record that moved meanwhile makes the
//!    send read again, up to [`SEND_ATTEMPTS`] times.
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
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    error::{CryptoError, DirectoryError},
    identity_records::device_list::RemoteDevice,
    session::{
        Session,
        binding::BindingError,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordError, SessionRecordStore as _},
    },
};
use pigeon_store::{
    error::StoreError,
    sessions::{SessionRows, SessionTable},
};

use super::Profile;
use crate::{
    contacts::StoredContact,
    directory::DirectoryClient,
    error::SdkError,
    peer::{PeerPins, resolve_peer},
    port::DirectoryNode,
};

/// How many times a send reads the record again after another handle or
/// process wrote it between the read and the commit. Each round starts from the
/// record that won; three rounds are far more than two writers of one profile
/// need (the same bound as the other compare-and-swap loops of the profile).
pub(super) const SEND_ATTEMPTS: usize = 3;

/// Runs between sealing a message and committing its session record, so a test
/// can make another handle write the record in that gap. Nothing in a release
/// build.
#[cfg(test)]
fn before_send_commit() {
    test_hook::run();
}

/// Nothing happens between the seal and the commit outside tests.
#[cfg(not(test))]
const fn before_send_commit() {}

#[cfg(test)]
pub(super) mod test_hook;

/// What the sessions table held for a device when a send began.
enum Stored {
    /// A `0x02` record, imported: the send reuses it.
    Ready(Box<OutboundConversation>),
    /// A `0x01` record: bound here, not confirmed by a `DeviceList` fetch (R3).
    NotConfirmed,
    /// No row, or a row the import refuses (R2): the next send starts from a
    /// bundle.
    Absent,
}

impl Profile {
    /// Seals `plaintext` for device `device_id` of `peer` and stores the
    /// session's new state; returns the blob for the device's mailbox. This is
    /// the only send path of the profile and it applies rule R4 to every kind of
    /// message (see the module documentation).
    ///
    /// `account` is this device's account (the one the profile is bound to) and
    /// `directory` serves the peer's records and bundle, which are asked for
    /// **only** when no usable session exists: a second send to a device
    /// fetches no bundle and spends no one-time prekey.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::OwnRecordsNotPublished`] when the profile published no
    /// records to attach; [`SdkError::PeerBundle`] with `DeviceNotActive` when
    /// the held `DeviceList` of the peer does not list the device as active;
    /// [`SdkError::SessionNotConfirmed`] when the record is `0x01` (rule R3,
    /// PS-491: nothing was sealed or fetched); the errors of `resolve_peer`
    /// and of the contact rules when a new state must start;
    /// [`SdkError::Core`] when the message does not seal (too large, no
    /// binding can be made); [`SdkError::Store`] with `SessionRecordChanged`
    /// when the record kept moving under every attempt, and the other store
    /// errors.
    pub async fn seal_for_device<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: DeviceId,
        plaintext: &[u8],
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        self.refuse_sending_when_removed()?;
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
        for _ in 0..SEND_ATTEMPTS {
            let attempt = self
                .seal_once(
                    account, directory, peer, device_id, plaintext, &sending, &clock,
                )
                .await;
            match attempt {
                Err(SdkError::Core(CoreError::SessionRecord(
                    SessionRecordError::CommitConflict,
                ))) => {}
                done => return done,
            }
        }
        Err(StoreError::SessionRecordChanged.into())
    }

    /// One round of [`Profile::seal_for_device`].
    #[allow(clippy::too_many_arguments, reason = "one round of the one send path")]
    async fn seal_once<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: DeviceId,
        plaintext: &[u8],
        sending: &SendingDevice<'_>,
        clock: &Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let read = self.read_contact(peer)?;
        let held = read.as_ref().map(|read| &read.contact);
        let mut stored_session = None;
        if let Some(contact) = held {
            // R4: a send goes only to the active holder of the id.
            let remote = contact
                .device_list()
                .active_device(device_id)
                .ok_or(DirectoryError::DeviceNotActive)?;
            match self.stored_session(account, &remote, clock)? {
                Stored::Ready(conversation) => stored_session = Some(*conversation),
                Stored::NotConfirmed => return Err(SdkError::SessionNotConfirmed),
                Stored::Absent => {}
            }
        }
        if let Some(conversation) = stored_session.as_mut() {
            match self.seal_and_commit(conversation, plaintext, sending) {
                // The current state went stale: a new state starts from a
                // bundle, in this record (R4).
                Err(SdkError::Core(CoreError::Binding(BindingError::StaleStart))) => {}
                done => return done,
            }
        }
        let pins = held.map(StoredContact::pins).unwrap_or_default();
        self.seal_from_new_state(
            account,
            directory,
            peer,
            device_id,
            &pins,
            stored_session,
            plaintext,
            sending,
            clock,
        )
        .await
    }

    /// No usable session: resolves the device, stores what the resolution
    /// taught as the contact, starts a state from its verified bundle (a new
    /// session, or a new state in the record `stale` came from) and seals on it.
    #[allow(clippy::too_many_arguments, reason = "one step of the one send path")]
    async fn seal_from_new_state<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: DeviceId,
        pins: &PeerPins<'_>,
        stale: Option<OutboundConversation>,
        plaintext: &[u8],
        sending: &SendingDevice<'_>,
        clock: &Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let resolved = resolve_peer(directory, peer, device_id, pins).await?;
        self.accept_contact(
            peer,
            resolved.identity_doc_bytes(),
            resolved.device_list_bytes(),
        )?;
        let mut conversation = match stale {
            Some(mut conversation) => {
                conversation.start_new_state(
                    account,
                    resolved.device(),
                    resolved.bundle(),
                    resolved.one_time_prekey(),
                )?;
                conversation
            }
            None => OutboundConversation::start_to_device(
                account,
                resolved.device(),
                resolved.bundle(),
                resolved.one_time_prekey(),
                Arc::clone(clock),
            )?,
        };
        self.seal_and_commit(&mut conversation, plaintext, sending)
    }

    /// Seals on `conversation`, then writes its record in one transaction. The
    /// blob is returned only after the write succeeded: when the record moved
    /// (`CommitConflict`) the blob is dropped and the caller reads again.
    fn seal_and_commit(
        &self,
        conversation: &mut OutboundConversation,
        plaintext: &[u8],
        sending: &SendingDevice<'_>,
    ) -> Result<Vec<u8>, SdkError> {
        let blob = conversation.seal_from_device(plaintext, sending)?;
        before_send_commit();
        self.transact_with::<_, SdkError>(|transaction| {
            Ok(conversation.commit(&mut SessionRows::new(transaction))?)
        })?;
        Ok(blob)
    }

    /// The row of `remote`, imported (R1, R2). A row that cannot be read is an
    /// error, never an empty answer: a record that is only unreadable must not
    /// make the next send start a new session.
    fn stored_session(
        &self,
        account: &Account,
        remote: &RemoteDevice,
        clock: &Arc<dyn Clock>,
    ) -> Result<Stored, SdkError> {
        let table = SessionTable::new(&self.database);
        let Some(record) = table
            .read_record(&SessionRecordAddress::of(remote)?)
            .map_err(|_| CryptoError::SessionStoreFailed)?
        else {
            return Ok(Stored::Absent);
        };
        let session = match Session::import_record(
            &account.identity()?,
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
            SessionProvenance::BoundNotConfirmed => Ok(Stored::NotConfirmed),
        }
    }
}
