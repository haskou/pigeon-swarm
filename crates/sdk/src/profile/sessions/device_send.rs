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
        peer::SessionPeer,
        provenance::SessionProvenance,
        record::{SessionRecordAddress, SessionRecordError, SessionRecordStore as _},
    },
};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::sessions::SessionTable;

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
mod rounds;
pub use confirmation::FetchedDeviceList;
pub use first_send::VerifiedListFetch;
pub(in crate::profile) use rounds::Sealed;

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
    /// Seals `plaintext` for device `device_id` of `peer` and stores the
    /// session's new state; returns the blob of size class `class`. The only
    /// send path of the profile; rule R4 applies to every kind of message. A
    /// grant of this device's mailbox in `network` goes along when the send
    /// gate lets one go.
    ///
    /// # Errors
    /// `OwnListAsContactList` (first), `OwnDeviceRemoved`,
    /// `VerifiedIdentityChanged` (nothing asked or sealed),
    /// `OwnRecordsNotPublished`, `PeerBundle` (`DeviceNotActive`),
    /// `SessionNotConfirmed` (R3), `Core`, `Store`; on a `0x01` record every
    /// error but `DeviceNotActive` keeps the message (module documentation).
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
        self.seal_content_for_device(
            account,
            directory,
            (peer, device_id),
            &SendContent::text(plaintext, network, class),
            clock,
        )
        .await
    }

    /// No usable session: resolves the device (`resolve.rs`: records stored as
    /// the contact, the device read from the **stored** contact, then the
    /// bundle fetched), starts a state from it and seals. The row is committed
    /// against the contact the resolution stored, only while the key still
    /// holds the id there: no row is written under a revoked key (point 6.5).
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
        self.record_resolved_list(&resolved);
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
