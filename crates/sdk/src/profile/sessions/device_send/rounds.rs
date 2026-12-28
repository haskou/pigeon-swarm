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
//!
//! The new seal of a text that nothing answered never goes on the state of its first seal: the
//! contact may have deleted that state, and nothing says so. While that state is the current one,
//! the round starts a new one, as for a state that went stale. The stored state is read in each
//! round, so a round that lost its commit to another new state uses that one.

use std::sync::Arc;

use pigeon_core::{account::Account, error::CoreError, outbound::OutboundConversation};
use pigeon_crypto::{
    clock::Clock,
    error::DirectoryError,
    identity_records::device_list::RemoteDevice,
    session::{binding::BindingError, record::SessionRecordError},
};
use pigeon_store::{
    error::{ContactError, SessionError, StoreError},
    outbox::StateBaseKey,
};

use super::{QueueCopy, Sealing, first_send::LearnedInSend};
use crate::profile::transaction::SWAP_ROUNDS;
use crate::profile::{
    Profile,
    devices::grants::send::{DeviceAndBasis, PeerDevice, SendContent},
};
use crate::{
    device_account::DeviceAccount,
    directory::DirectoryClient,
    error::{CoreCause, SdkError, StoreCause},
    port::DirectoryNode,
};

/// What a round does when the device has no stored session it can use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NewState {
    /// It starts a new state from the device's verified bundle (rule R4).
    Start,
    /// It seals nothing: no bundle is fetched, no one-time prekey is spent.
    Refuse,
}

/// What a send seals and whether its rounds may start a new state.
struct SendPlan<'a> {
    content: &'a SendContent<'a>,
    new_state: NewState,
    queue: Option<&'a QueueCopy>,
}

/// How a send that must not start a new state ended without an error.
pub(in crate::profile) enum Sealed {
    /// The blob, sealed on the stored session, whose new state is stored.
    Blob(Vec<u8>),
    /// No row, a row the import refuses, or a current state that went stale:
    /// nothing was sealed and the session state did not move.
    NoStoredSession,
}

/// The current state of `conversation` when `queue` is the new seal of a text that nothing answered
/// on it; `None` when the seal may go on that state.
pub(super) fn silent_current_state(
    queue: Option<&QueueCopy>,
    conversation: &OutboundConversation,
) -> Result<Option<StateBaseKey>, SdkError> {
    let Some(silent) = queue.and_then(QueueCopy::silent_state) else {
        return Ok(None);
    };
    let current = StateBaseKey::from_bytes(&conversation.current_base_key()?)?;
    Ok((current == silent).then_some(current))
}

impl Profile {
    /// [`Profile::seal_for_device`] for any content: a text, nothing for a
    /// grant-only message, or an acknowledgement. Its rounds refuse the own
    /// account first.
    pub(in crate::profile) async fn seal_content_for_device<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        device: PeerDevice<'_>,
        content: &SendContent<'_>,
        clock: Arc<dyn Clock>,
        queue: Option<&QueueCopy>,
    ) -> Result<Vec<u8>, SdkError> {
        let plan = SendPlan {
            content,
            new_state: NewState::Start,
            queue,
        };
        let sealed = self
            .seal_in_rounds(account, directory, device, None, &plan, clock)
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
    /// ([`SdkError::PeerBundle`] with `DeviceNotActive`). With a `queue` the
    /// blob is stored as that queued copy in the commit of its session row
    /// (an acknowledgement); without one it is only returned (the answer to a
    /// message request, sent in the same call). Errors: The errors of
    /// [`Profile::seal_for_device`] except those of a resolution.
    pub(in crate::profile) async fn seal_on_stored_session<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        holder: &RemoteDevice,
        content: &SendContent<'_>,
        clock: Arc<dyn Clock>,
        queue: Option<&QueueCopy>,
    ) -> Result<Sealed, SdkError> {
        let device = PeerDevice {
            peer: holder.account_id(),
            device_id: holder.device_id(),
        };
        let plan = SendPlan {
            content,
            new_state: NewState::Refuse,
            queue,
        };
        self.seal_in_rounds(account, directory, device, Some(*holder), &plan, clock)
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
        device: PeerDevice<'_>,
        pinned: Option<RemoteDevice>,
        plan: &SendPlan<'_>,
        clock: Arc<dyn Clock>,
    ) -> Result<Sealed, SdkError> {
        let peer = device.peer;
        // No message of this path goes to the own account (spec section 3.8.11,
        // "Kind"): before any request, bundle or one-time prekey, on every
        // caller of the rounds (text, grant-only, intro answer). A grant for a
        // sibling goes by `Profile::send_to_sibling`.
        if crate::directory::OwnAccount::of_profile(self).is(peer) {
            return Err(SdkError::OwnListAsContactList);
        }
        let account = account.account();
        // Before any directory request, bundle or one-time prekey.
        self.send_gate(peer)?;
        let own_records = self
            .published_records_crypto(&account.account_id()?)?
            .ok_or(SdkError::OwnRecordsNotPublished)?;
        // The seal hands the records out; an unsettled set is refused here,
        // before any request, bundle or one-time prekey.
        let _ = own_records.records_to_hand_out()?;
        // The R3 fetch is made once per send, however many rounds it takes, and
        // so is the choice of the device the send is for (`commit.rs`).
        let mut fetched = None;
        let mut chosen = pinned;
        let sealing = Sealing {
            content: plan.content,
            own_records: &own_records,
            clock: &clock,
            queue: plan.queue,
        };
        let mut last_conflict = StoreError::Session(SessionError::SessionRecordChanged);
        for _ in 0..SWAP_ROUNDS {
            // A round begins after the waits of the one before it.
            let _ = self.permit_in(plan.content.used())?;
            let mut learned = LearnedInSend {
                fetched: &mut fetched,
                chosen: &mut chosen,
            };
            let attempt = self
                .seal_once(
                    account,
                    directory,
                    device,
                    plan.new_state,
                    &sealing,
                    &mut learned,
                )
                .await;
            match attempt {
                Err(SdkError::Core(CoreCause(CoreError::SessionRecord(
                    SessionRecordError::CommitConflict,
                )))) => last_conflict = StoreError::Session(SessionError::SessionRecordChanged),
                // The confirmation stores the byte and the list together: a
                // lost compare-and-swap in either reads both again.
                Err(SdkError::Store(StoreCause(
                    moved @ (StoreError::Session(SessionError::SessionRecordChanged)
                    | StoreError::Contact(ContactError::ContactChanged)),
                ))) => last_conflict = moved,
                done => return done,
            }
        }
        Err(last_conflict.into())
    }

    /// One round of [`Profile::seal_for_device`]. `learned` is what the rounds
    /// of one send keep: the R3 fetch and the device the first round chose.
    async fn seal_once<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        device: PeerDevice<'_>,
        new_state: NewState,
        sealing: &Sealing<'_>,
        learned: &mut LearnedInSend<'_>,
    ) -> Result<Sealed, SdkError> {
        let stale = match self.read_contact(device.peer)? {
            None => None,
            Some(read) => {
                // R4, R1 to R3 and the first send after an open
                // (`first_send.rs`): the contact the rest of the round reads
                // and the session a row gives.
                let (basis, mut stored_session) = self
                    .session_of_holder(
                        account,
                        directory,
                        device.device_id,
                        read,
                        sealing.clock,
                        learned,
                    )
                    .await?;
                if let (Some(conversation), Some(remote)) =
                    (stored_session.as_mut(), *learned.chosen)
                    && silent_current_state(sealing.queue, conversation)?.is_none()
                {
                    match self.seal_and_commit(
                        conversation,
                        sealing.content,
                        sealing.own_records,
                        DeviceAndBasis {
                            basis: &basis,
                            device: &remote,
                        },
                        sealing.queue,
                        None,
                    ) {
                        // The current state went stale: a new state starts
                        // from a bundle, in this record (R4).
                        Err(SdkError::Core(CoreCause(CoreError::Binding(
                            BindingError::StaleStart,
                        )))) => {}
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
            device,
            stale,
            sealing,
            learned.chosen,
        ))
        .await
        .map(Sealed::Blob)
    }
}
