// SPDX-License-Identifier: AGPL-3.0-only
//! A grant sent to a sibling device of the own account (ADR 0011 section 2.6,
//! R3 and R4 and merge point 6; ADR 0027 section 2.2; spec section 3.8.11).
//!
//! The own account has no contact row (it would hold the own list as a
//! correspondent's, which `ServedDeviceList::of_contact` refuses by type), so
//! this branch never reads or stores a contact. Order: fetch the own
//! `DeviceList` and pass the bytes through `observe_to_learn`, which observes
//! them only when they verify; ask the removed state again (rows W11 and D16);
//! verify the bytes it returned under the account keys; the holder of the id is
//! the one `Profile::own_holder_in` answers, never a key the own lists hold as
//! revoked, so a stale node is not believed; fetch the bundle last, because the
//! node removes a one-time prekey when it hands it out; commit the session
//! record in one transaction that asks the revocation and removed questions
//! again. The payload is the one-entry grant batch (kind `0x0D`) built from the
//! own account and key, so no caller names the sender.

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    outbound::OutboundConversation,
    own_list::VerifiedOwnList,
    payload::{OutgoingOwnGrant, OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    clock::Clock,
    error::DirectoryError,
    identity_records::device_list::RemoteDevice,
    session::{binding::BindingError, record::SessionRecordError},
    write_grant::WriteGrant,
};
use pigeon_store::{
    error::{ContactError, SessionError, StoreError},
    sessions::SessionRows,
};

use super::{Stored, before_send_commit};
use crate::directory::DirectoryClient;
use crate::profile::transaction::SWAP_ROUNDS;
use crate::{
    error::{CoreCause, SdkError, StoreCause},
    peer::fetch_verified_bundle,
    port::DirectoryNode,
    profile::{
        Profile, UseOfNetwork, devices::own_records::PublishedRecords,
        sessions::session_commit_error,
    },
};
use pigeon_core::error::CoreError;

/// What a send to a sibling carries: the grant of this device and the size
/// class of the blob.
#[derive(Clone, Copy)]
pub(in crate::profile) struct SiblingMessage<'a> {
    /// The grant of this device's own mailbox.
    pub(in crate::profile) grant: &'a WriteGrant,
    /// The use of the network whose mailbox the grant is for.
    pub(in crate::profile) used: &'a UseOfNetwork,
    /// The size class of the blob.
    pub(in crate::profile) class: SizeClass,
}

/// The holder of a device id that a served list named, and that list: the
/// recheck inside the transaction of the send asks the holder rule again on
/// the same list.
#[derive(Clone, Copy)]
pub(in crate::profile) struct ServedHolder<'a> {
    /// The holder of the device id.
    pub(in crate::profile) holder: RemoteDevice,
    /// The served list that named it.
    pub(in crate::profile) list: &'a VerifiedOwnList,
}

impl Profile {
    /// The own records a send to a sibling attaches, read before any request.
    /// The seal hands the records out, so a set that is not settled is refused
    /// here, before any request, bundle or one-time prekey.
    ///
    /// # Errors
    /// [`SdkError::OwnRecordsNotPublished`] when the profile published none;
    /// [`SdkError::OwnRecordInvalid`] with `InvalidJoinState` while the own
    /// list holds a key of a linking that is not settled; the errors of reading
    /// the records.
    pub(in crate::profile) fn sibling_records(&self) -> Result<PublishedRecords, SdkError> {
        let records = self
            .published_records_crypto(&self.account_id)?
            .ok_or(SdkError::OwnRecordsNotPublished)?;
        let _ = records.records_to_hand_out()?;
        Ok(records)
    }

    /// Steps 1 and 2 of the module documentation: the own `DeviceList` the node
    /// of `directory` serves, observed when it verifies (the removed state is
    /// asked again afterwards) and verified under the keys of `account`. Errors:
    /// `OwnDeviceRemoved`, `PeerRecord`, and the fetch's and the observation
    /// step's.
    pub(in crate::profile) async fn served_own_list<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
    ) -> Result<VerifiedOwnList, SdkError> {
        let keys = account.keys()?;
        let served = directory
            .fetch_device_list(*self.account_id.as_bytes())
            .await?;
        let observed = served.observe_to_learn(self, &self.account_id, keys)?;
        // The observation may have committed the revocation of the own key.
        let _ = self.refuse_sending_when_removed()?;
        VerifiedOwnList::verify(observed.into_bytes(), keys).map_err(SdkError::from)
    }

    /// Steps 4 and 5 of the module documentation for `served`, the holder of
    /// its id that [`Profile::own_holder_in`] answered for the list it names:
    /// seals the grant batch of `message` on the stored session or a new state
    /// from the bundle, and commits the record; a record that moved is read
    /// again, up to [`SWAP_ROUNDS`] times.
    pub(in crate::profile) async fn seal_grant_to_holder<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        served: ServedHolder<'_>,
        message: SiblingMessage<'_>,
        own_records: &PublishedRecords,
        clock: &Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let mut last_conflict = StoreError::Session(SessionError::SessionRecordChanged);
        for _ in 0..SWAP_ROUNDS {
            let attempt = self
                .seal_sibling_once(account, directory, served, message, own_records, clock)
                .await;
            match attempt {
                Err(SdkError::Core(CoreCause(CoreError::SessionRecord(
                    SessionRecordError::CommitConflict,
                )))) => last_conflict = StoreError::Session(SessionError::SessionRecordChanged),
                Err(SdkError::Store(StoreCause(
                    moved @ (StoreError::Session(SessionError::SessionRecordChanged)
                    | StoreError::Contact(ContactError::ContactChanged)),
                ))) => last_conflict = moved,
                done => return done,
            }
        }
        Err(last_conflict.into())
    }

    /// Steps 4 and 5 of one round: the stored send-ready session of the holder
    /// is reused; no row, a record that is not send-ready or a state gone stale
    /// starts a new state from the bundle.
    async fn seal_sibling_once<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        served: ServedHolder<'_>,
        message: SiblingMessage<'_>,
        own_records: &PublishedRecords,
        clock: &Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let keys = account.keys()?;
        let holder = &served.holder;
        let stale = match self.stored_session(account, keys, holder, clock)? {
            Stored::Ready(mut conversation) => {
                match self.seal_and_commit_sibling(&mut conversation, &served, message, own_records)
                {
                    Err(SdkError::Core(CoreCause(CoreError::Binding(
                        BindingError::StaleStart,
                    )))) => Some(*conversation),
                    done => return done,
                }
            }
            Stored::NotConfirmed(conversation) => Some(*conversation),
            Stored::Absent => None,
        };
        // A network that is over spends no one-time prekey of the sibling.
        let _ = self.permit_in(message.used)?;
        let fetched = fetch_verified_bundle(directory, &self.account_id, keys, holder).await?;
        let mut conversation = match stale {
            Some(mut conversation) => {
                conversation.start_new_state(
                    account,
                    holder,
                    &fetched.bundle,
                    fetched.one_time_prekey.as_ref(),
                )?;
                conversation
            }
            None => OutboundConversation::start_to_device(
                account,
                holder,
                &fetched.bundle,
                fetched.one_time_prekey.as_ref(),
                Arc::clone(clock),
            )?,
        };
        self.seal_and_commit_sibling(&mut conversation, &served, message, own_records)
    }

    /// Seals on `conversation`, then writes its record in one transaction that
    /// asks the removed state and the holder rule again on the served list. The
    /// blob is returned only after the write succeeded.
    fn seal_and_commit_sibling(
        &self,
        conversation: &mut OutboundConversation,
        served: &ServedHolder<'_>,
        message: SiblingMessage<'_>,
        own_records: &PublishedRecords,
    ) -> Result<Vec<u8>, SdkError> {
        let SiblingMessage { grant, used, class } = message;
        // The one entry names this device: its account and its own key, never
        // a name a caller passed.
        let own_key = self.signer.public_key().map_err(CoreError::from)?;
        let entries = [OutgoingOwnGrant::new(&self.account_id, &own_key, grant)];
        let blob = self.permitted_signer()?.seal_from_device(
            conversation,
            &OutgoingPayload::own_grant_batch(&entries),
            class,
            own_records,
        )?;
        before_send_commit();
        self.transact(|transaction| {
            let _ = self.refuse_sending_when_removed()?;
            self.in_use_in(transaction, used)?;
            let still_held = self.own_holder_in(served.list.list(), served.holder.device_id())?;
            if still_held != Some(served.holder) {
                return Err(DirectoryError::DeviceNotActive.into());
            }
            conversation
                .commit(&mut SessionRows::new(transaction))
                .map_err(session_commit_error)?;
            Ok(())
        })?;
        Ok(blob)
    }
}

#[cfg(test)]
mod test_support;
