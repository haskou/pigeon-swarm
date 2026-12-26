// SPDX-License-Identifier: AGPL-3.0-only
//! Sealing a message for a device over its stored session: the one send path of
//! the profile (ADR 0011 section 2.6, rules R1 to R4).
//!
//! [`Profile::seal_for_device`] is the only path that turns a plaintext into a
//! blob for a device; every kind of message uses it, grant-only ones included
//! (R4 has no exception for a kind; ADR 0021 section 2.5). The device is the
//! active holder of its id in the held `DeviceList` (`active_device`); a `0x02`
//! row is reused; a `0x01` row is confirmed only by a fetched list (R3,
//! `confirmation.rs`) and every error on it keeps the message, since a fork or
//! a bad list a node served must never delete a reply (only `DeviceNotActive`
//! drops the copy); no row or a stale state starts from a verified bundle. The
//! session record is written back in one compare-and-swap transaction before
//! the blob is returned, so a ratchet step never leaves unstored (`commit.rs`,
//! point 6.5).

use std::sync::Arc;

use pigeon_core::{
    account::Account, error::CoreError, outbound::OutboundConversation, outbox::MessageId,
};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    error::CryptoError,
    identity_records::{AccountKeys, device_list::RemoteDevice},
    session::{
        Session, peer::SessionPeer, provenance::SessionProvenance, record::SessionRecordError,
    },
};
use pigeon_store::sessions::SessionTable;

use crate::profile::devices::{
    grants::send::{DeviceAndBasis, PeerDevice, SendContent},
    own_records::PublishedRecords,
};
use crate::profile::{Profile, UseOfNetwork};
use crate::{
    device_account::DeviceAccount, directory::DirectoryClient, error::SdkError,
    identifiers::DeviceId as SdkDeviceId, port::DirectoryNode,
    size_class::SizeClass as SdkSizeClass,
};

mod commit;
mod confirmation;
mod first_send;
mod grant_confirm;
mod grant_only;
mod own_account;
mod queue;
mod resolve;
mod rounds;
pub(crate) use first_send::SpentListFetch;
pub use first_send::VerifiedListFetch;
pub(in crate::profile) use own_account::{ServedHolder, SiblingMessage};
#[cfg(test)]
pub(crate) use queue::ack_fault;
pub(in crate::profile) use queue::outbox_refusal;
pub(crate) use queue::{CopyRoute, Keep, KeptCopy, QueueCopy, Recipients, SentRow};
#[cfg(test)]
pub(in crate::profile) use queue::{EnqueueError, Entry};
pub(in crate::profile) use rounds::Sealed;
use rounds::silent_current_state;

/// What a round of a send seals and stamps with: the content, the own records
/// that go with it and the clock of the session.
struct Sealing<'a> {
    content: &'a SendContent<'a>,
    own_records: &'a PublishedRecords,
    clock: &'a Arc<dyn Clock>,
    /// The queued copy the seal leaves in the outbox (`queue.rs`), when the
    /// send is to be kept and sent again.
    queue: Option<&'a QueueCopy>,
}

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
pub(crate) mod test_hook;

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
    /// Seals `plaintext`, sent at `sent_ms` (milliseconds since 1970, the one
    /// time of the send, equal on every copy of it), for device `device_id` of
    /// `peer` and stores the session's new state; returns the blob of size
    /// class `class`. The only
    /// send path of the profile; rule R4 applies to every kind of message. A
    /// grant of this device's mailbox in the network of `used` goes along when the send
    /// gate lets one go.
    ///
    /// # Errors
    /// `OwnListAsContactList` (first), `VerifiedIdentityChanged`,
    /// `OwnRecordsNotPublished` and `OwnDeviceRemoved` (nothing asked or
    /// sealed), `PeerBundle` (`DeviceNotActive`),
    /// `SessionNotConfirmed` (R3), `ProfileNotAContact` (the contact was
    /// deleted meanwhile), `NetworkNotInUse` (the use `used` is over, nothing
    /// stored), `Core`, `Store`; on a `0x01` record every error but
    /// `DeviceNotActive` keeps the message (module documentation).
    #[expect(
        clippy::too_many_arguments,
        reason = "the send path's arguments and the grant's network and class"
    )]
    pub(crate) async fn seal_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        peer: &AccountId,
        device_id: SdkDeviceId,
        plaintext: &[u8],
        sent_ms: u64,
        used: &UseOfNetwork,
        class: SdkSizeClass,
        clock: Arc<dyn Clock>,
        queue: Option<&QueueCopy>,
    ) -> Result<Vec<u8>, SdkError> {
        // The text carries the id of its queued copy, the one an
        // acknowledgement names; a text sealed with no copy to keep gets an id
        // of its own.
        let id = queue.map_or_else(MessageId::fresh, |queue| queue.id);
        self.seal_content_for_device(
            account,
            directory,
            PeerDevice {
                peer,
                device_id: device_id.to_crypto(),
            },
            &SendContent::text(plaintext, id, sent_ms, used, class.to_core()),
            clock,
            queue,
        )
        .await
    }

    /// No session the send may use: none is stored, or the current state is `stale` (too old, or
    /// silent for a text that is sealed again, `rounds.rs`), which stays archived in the record.
    /// Resolves the device (`resolve.rs`: records stored as
    /// the contact, the device read from the **stored** contact, then the
    /// bundle fetched), starts a state from it and seals. The row is committed
    /// against the contact the resolution stored, only while the key still
    /// holds the id there: no row is written under a revoked key (point 6.5). When the state it
    /// replaces is the silent one, the commit makes the other texts sealed on it due.
    async fn seal_from_new_state<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        device: PeerDevice<'_>,
        stale: Option<OutboundConversation>,
        sealing: &Sealing<'_>,
        chosen: &mut Option<RemoteDevice>,
    ) -> Result<Vec<u8>, SdkError> {
        let resolved = self
            .resolve_for_send(directory, device, sealing.content.used(), chosen)
            .await?;
        // The resolution fetched and verified the list: it was this open's
        // first-send fetch for the device (`first_send.rs`).
        self.record_resolved_list(&resolved);
        let silent = match &stale {
            Some(conversation) => silent_current_state(sealing.queue, conversation)?,
            None => None,
        };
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
                Arc::clone(sealing.clock),
            )?,
        };
        self.seal_and_commit(
            &mut conversation,
            sealing.content,
            sealing.own_records,
            DeviceAndBasis {
                basis: &resolved.stored,
                device: &resolved.device,
            },
            sealing.queue,
            silent.as_ref(),
        )
    }

    /// The row of the device `remote` of the account of `keys`, imported under
    /// this account's own keys (R1, R2). A row that cannot be read is an error, never an empty
    /// answer: a record that is only unreadable must not make the next send
    /// start a new session. The left-over rows of the account of `remote` are
    /// swept first.
    fn stored_session(
        &self,
        account: &Account,
        keys: &AccountKeys,
        remote: &RemoteDevice,
        clock: &Arc<dyn Clock>,
    ) -> Result<Stored, SdkError> {
        self.sweep_contact(remote.account_id())?;
        let table = SessionTable::new(&self.database);
        let session = match Session::import_stored(
            &table,
            &account.identity()?,
            account.keys()?,
            account.device_id(),
            account.registration_id(),
            &SessionPeer::new(keys, remote)?,
            Arc::clone(clock),
        ) {
            Ok(Some(session)) => session,
            Ok(None) => return Ok(Stored::Absent),
            Err(SessionRecordError::StoreFailed) => {
                return Err(CryptoError::SessionStoreFailed.into());
            }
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
