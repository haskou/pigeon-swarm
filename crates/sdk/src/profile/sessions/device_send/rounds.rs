// SPDX-License-Identifier: AGPL-3.0-only
//! The rounds of the one send path (steps 1 to 3 of the parent module): the
//! compare-and-swap loop of a send and one round of it, with what a round does
//! when no stored session can be used.
//!
//! A send may start a new state from the device's verified bundle there
//! ([`NewState::Start`], every send of the profile), or must not
//! ([`NewState::Refuse`], the grant-only answer to an accepted correspondent's
//! message from the intro queue, spec section 4.5.5, way 2, third bullet): no
//! row, a row the import refuses and a current state that went stale then end
//! the send with [`Sealed::NoStoredSession`], before any bundle is fetched or
//! any one-time prekey is spent.

use std::sync::Arc;

use pigeon_core::{account::Account, error::CoreError};
use pigeon_crypto::{
    account::AccountId,
    clock::Clock,
    device::DeviceId,
    error::DirectoryError,
    identity_records::device_list::RemoteDevice,
    session::{binding::BindingError, record::SessionRecordError},
};
use pigeon_store::error::{ContactError, SessionError, StoreError};

use super::FetchedDeviceList;
use crate::profile::transaction::SWAP_ROUNDS;
use crate::profile::{
    Profile,
    devices::{grants::send::SendContent, own_records::PublishedRecords},
};
use crate::{
    device_account::DeviceAccount, directory::DirectoryClient, error::SdkError, port::DirectoryNode,
};

/// What a round does when the device has no stored session it can use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NewState {
    /// It starts a new state from the device's verified bundle (rule R4).
    Start,
    /// It seals nothing: no bundle is fetched, no one-time prekey is spent.
    Refuse,
}

/// How a send that must not start a new state ended without an error.
pub(in crate::profile) enum Sealed {
    /// The blob, sealed on the stored session, whose new state is stored.
    Blob(Vec<u8>),
    /// No row, a row the import refuses, or a current state that went stale:
    /// nothing was sealed and the session state did not move.
    NoStoredSession,
}

impl Profile {
    /// [`Profile::seal_for_device`] for any content: a text, or nothing for a
    /// grant-only message. Its rounds refuse the own account first.
    pub(in crate::profile) async fn seal_content_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        (peer, device_id): (&AccountId, DeviceId),
        content: &SendContent<'_>,
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let sealed = self
            .seal_in_rounds(
                account,
                directory,
                (peer, device_id, None),
                (content, NewState::Start),
                clock,
            )
            .await?;
        match sealed {
            Sealed::Blob(blob) => Ok(blob),
            // A send that may start a new state never ends without one; read
            // as the device having no usable holder, so nothing is retried.
            Sealed::NoStoredSession => Err(DirectoryError::DeviceNotActive.into()),
        }
    }

    /// [`Profile::seal_content_for_device`] for `holder` only, on the session
    /// stored for it and never on a new state ([`NewState::Refuse`]). A round
    /// that finds another active holder of the id refuses the send
    /// ([`SdkError::PeerBundle`] with `DeviceNotActive`). Errors: The errors of
    /// [`Profile::seal_for_device`] except those of a resolution.
    pub(in crate::profile) async fn seal_on_stored_session<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        holder: &RemoteDevice,
        content: &SendContent<'_>,
        clock: Arc<dyn Clock>,
    ) -> Result<Sealed, SdkError> {
        self.seal_in_rounds(
            account,
            directory,
            (holder.account_id(), holder.device_id(), Some(*holder)),
            (content, NewState::Refuse),
            clock,
        )
        .await
    }

    /// The loop of a send: up to [`SWAP_ROUNDS`] rounds while another task
    /// moves the record or the contact. `pinned` is the device the send is
    /// for when the caller already knows it; otherwise the first round chooses
    /// it.
    async fn seal_in_rounds<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        (peer, device_id, pinned): (&AccountId, DeviceId, Option<RemoteDevice>),
        (content, new_state): (&SendContent<'_>, NewState),
        clock: Arc<dyn Clock>,
    ) -> Result<Sealed, SdkError> {
        // No message of this path goes to the own account (spec section 3.8.11,
        // "Kind"): before any request, bundle or one-time prekey, on every
        // caller of the rounds (text, grant-only, intro answer). A grant for a
        // sibling goes by `seal_grant_for_sibling`.
        if crate::directory::OwnAccount::of_profile(self).is(peer) {
            return Err(SdkError::OwnListAsContactList);
        }
        let account = account.account();
        let _ = self.refuse_sending_when_removed()?;
        // Before any directory request, bundle or one-time prekey.
        self.send_gate(peer)?;
        let own_records = self
            .published_records(&account.account_id()?)?
            .ok_or(SdkError::OwnRecordsNotPublished)?;
        // The seal hands the records out; an unsettled set is refused here,
        // before any request, bundle or one-time prekey.
        let _ = own_records.records_to_hand_out()?;
        // The R3 fetch is made once per send, however many rounds it takes, and
        // so is the choice of the device the send is for (`commit.rs`).
        let mut fetched = None;
        let mut chosen = pinned;
        let mut last_conflict = StoreError::Session(SessionError::SessionRecordChanged);
        for _ in 0..SWAP_ROUNDS {
            let attempt = self
                .seal_once(
                    account,
                    directory,
                    (peer, device_id),
                    (content, new_state),
                    &own_records,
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
        (peer, device_id): (&AccountId, DeviceId),
        (content, new_state): (&SendContent<'_>, NewState),
        own_records: &PublishedRecords,
        clock: &Arc<dyn Clock>,
        (fetched, chosen): (&mut Option<FetchedDeviceList>, &mut Option<RemoteDevice>),
    ) -> Result<Sealed, SdkError> {
        let stale = match self.read_contact(peer)? {
            None => None,
            Some(read) => {
                // R4, R1 to R3 and the first send after an open
                // (`first_send.rs`): the contact the rest of the round reads
                // and the session a row gives.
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
                    match self.seal_and_commit(
                        conversation,
                        content,
                        own_records,
                        (&basis, &remote),
                    ) {
                        // The current state went stale: a new state starts
                        // from a bundle, in this record (R4).
                        Err(SdkError::Core(CoreError::Binding(BindingError::StaleStart))) => {}
                        done => return done.map(Sealed::Blob),
                    }
                }
                stored_session
            }
        };
        if new_state == NewState::Refuse {
            return Ok(Sealed::NoStoredSession);
        }
        // Boxed: the resolution is the rare branch of a send and its largest
        // state, which would grow the future of every send.
        Box::pin(self.seal_from_new_state(
            account,
            directory,
            (peer, device_id),
            stale,
            (content, own_records, clock),
            chosen,
        ))
        .await
        .map(Sealed::Blob)
    }
}
