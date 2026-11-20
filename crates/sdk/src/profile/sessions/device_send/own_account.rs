// SPDX-License-Identifier: AGPL-3.0-only
//! A grant sent to a sibling device of the own account (ADR 0011 section 2.6,
//! R3 and R4, and merge list, point 6, for an owner device and its own account;
//! ADR 0027 section 2.2; spec section 3.8.11, "Kind").
//!
//! The contact path reads the holder of the device id from a stored contact. The
//! own account has none: a contact row for it would hold the own list as a
//! correspondent's, which `ServedDeviceList::of_contact` refuses by type. This
//! branch never reads a contact and never stores one, and it never reaches the
//! send gate of a contact (`send_gate`), which names a correspondent.
//!
//! **The order of a send to a sibling:**
//!
//! 1. the node is asked for the own `DeviceList` (the R3 fetch), and the served
//!    bytes go through the observation step of the profile
//!    (`ServedDeviceList::observe_to_learn`, X1b) before anything verifies
//!    them, so a change another device made raises its notice and the held own
//!    list may adopt a newer superset (spec section 3.10.4 point 4);
//! 2. the observed bytes are verified under the keys of the account, from the
//!    seed;
//! 3. the holder of the device id is the one `Profile::own_holder_in` answers
//!    for that served list: its active holder, and **not** a key the own lists
//!    hold as revoked, the kept list's tombstones or the observed set
//!    (`Profile::own_key_revoked`): a stale node that still serves a revoked
//!    sibling as active is not believed. The observed set only denies;
//! 4. the bundle is fetched last, because the node removes a one-time prekey
//!    from its pool when it hands the bundle out (`peer.rs`);
//! 5. the message is sealed and its session record is committed in one
//!    transaction that asks the revocation question again, so a revocation
//!    committed since step 3 drops the blob with no session step stored.
//!
//! **The payload** is the one-entry own-device grant batch (kind `0x0D`) that
//! names this device (its own account and the hash of its own key) and carries
//! the grant given; no text goes to a sibling in v1. The sealer builds the entry
//! itself from its own account and key, so no caller names the sender.
//!
//! A stored record that is not send-ready (`0x01`, a first message of the
//! sibling bound it) is not promoted here: a new state starts from the bundle
//! and keeps the older states of the record, as for a state gone stale. The
//! node is asked in every send, because the kept list changes only by a keep or
//! by the adoption of a served newer superset (ADR 0027 section 2.1), so the
//! held list may not name a sibling linked since.

use std::sync::Arc;

use pigeon_core::{
    account::Account,
    outbound::{OutboundConversation, SendingDevice},
    own_list::VerifiedOwnList,
    payload::{OutgoingOwnGrant, OutgoingPayload, SizeClass},
};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    error::DirectoryError,
    identity_records::device_list::RemoteDevice,
    session::{binding::BindingError, peer::SessionPeer, record::SessionRecordError},
    write_grant::WriteGrant,
};
use pigeon_store::{
    error::{ContactError, SessionError, StoreError},
    sessions::SessionRows,
};

use super::{SEND_ATTEMPTS, Stored, before_send_commit};
use crate::directory::DirectoryClient;
use crate::{
    device_account::DeviceAccount,
    error::SdkError,
    peer::fetch_verified_bundle,
    port::DirectoryNode,
    profile::{Profile, sessions::session_commit_error},
};
use pigeon_core::error::CoreError;

/// What a send to a sibling carries: the grant of this device and the size
/// class of the blob.
type SiblingMessage<'a> = (&'a WriteGrant, SizeClass);

/// The holder of a device id that a served list named, and that list: the
/// recheck inside the transaction of the send asks the holder rule again on
/// the same list.
struct ServedHolder {
    holder: RemoteDevice,
    list: VerifiedOwnList,
}

impl Profile {
    /// Seals the one-entry grant batch of `grant` (a grant of this device's own
    /// mailbox) for device `device_id` of the own account and stores the
    /// session's new state (module documentation); returns the blob, of size
    /// class `class`. The entry names this device: the sealer builds it from the
    /// own account and the own device key, and no text goes with it.
    ///
    /// # Errors
    /// [`SdkError::OwnDeviceRemoved`] for a removed device;
    /// [`SdkError::PeerBundle`] with `DeviceNotActive` when the served list
    /// names no active holder of the id, or its holder is a key the own lists
    /// hold as revoked; [`SdkError::PeerRecord`] for a served list that does not
    /// verify; [`SdkError::OwnRecordsNotPublished`]; the errors of the fetches
    /// and of the observation step; [`SdkError::Core`] when the message does not
    /// seal; [`SdkError::Store`] with `SessionRecordChanged` when the record kept
    /// moving under every attempt.
    pub async fn seal_grant_for_sibling<N: DirectoryNode>(
        &self,
        account: &DeviceAccount,
        directory: &mut DirectoryClient<N>,
        device_id: DeviceId,
        message: (&WriteGrant, SizeClass),
        clock: Arc<dyn Clock>,
    ) -> Result<Vec<u8>, SdkError> {
        let account = account.account();
        let clock = &clock;
        let _ = self.refuse_sending_when_removed()?;
        let own_records = self
            .published_records(&self.account_id)?
            .ok_or(SdkError::OwnRecordsNotPublished)?;
        let (identity_doc, device_list) = own_records.records_to_hand_out()?;
        let sending = SendingDevice::new(
            self.device.auth_key(),
            own_records.device_list(),
            identity_doc,
            device_list,
        )
        .map_err(CoreError::from)?;
        let served = self.served_sibling(account, directory, device_id).await?;
        let mut last_conflict = StoreError::Session(SessionError::SessionRecordChanged);
        for _ in 0..SEND_ATTEMPTS {
            let attempt = self
                .seal_sibling_once(account, directory, &served, message, (&sending, clock))
                .await;
            match attempt {
                Err(SdkError::Core(CoreError::SessionRecord(
                    SessionRecordError::CommitConflict,
                ))) => last_conflict = StoreError::Session(SessionError::SessionRecordChanged),
                Err(SdkError::Store(
                    moved @ (StoreError::Session(SessionError::SessionRecordChanged)
                    | StoreError::Contact(ContactError::ContactChanged)),
                )) => last_conflict = moved,
                done => return done,
            }
        }
        Err(last_conflict.into())
    }

    /// Steps 1 to 3 of the module documentation: the holder of `device_id`.
    async fn served_sibling<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        device_id: DeviceId,
    ) -> Result<ServedHolder, SdkError> {
        let keys = account.keys()?;
        let served = directory
            .fetch_device_list(*self.account_id.as_bytes())
            .await?;
        let observed = served.observe_to_learn(self, &self.account_id, keys)?;
        let list =
            VerifiedOwnList::verify(observed.into_bytes(), keys).map_err(SdkError::PeerRecord)?;
        let holder = self
            .own_holder_in(list.list(), device_id)?
            .ok_or(DirectoryError::DeviceNotActive)?;
        Ok(ServedHolder { holder, list })
    }

    /// Steps 4 and 5 of one round: the stored send-ready session of the holder
    /// is reused; no row, a record that is not send-ready or a state gone stale
    /// starts a new state from the bundle.
    async fn seal_sibling_once<N: DirectoryNode>(
        &self,
        account: &Account,
        directory: &mut DirectoryClient<N>,
        served: &ServedHolder,
        message: SiblingMessage<'_>,
        (sending, clock): (&SendingDevice<'_>, &Arc<dyn Clock>),
    ) -> Result<Vec<u8>, SdkError> {
        let keys = account.keys()?;
        let holder = &served.holder;
        let peer = SessionPeer::new(keys, holder)?;
        let stale = match self.stored_session(account, &peer, clock)? {
            Stored::Ready(mut conversation) => {
                match self.seal_and_commit_sibling(&mut conversation, served, message, sending) {
                    Err(SdkError::Core(CoreError::Binding(BindingError::StaleStart))) => {
                        Some(*conversation)
                    }
                    done => return done,
                }
            }
            Stored::NotConfirmed(conversation) => Some(*conversation),
            Stored::Absent => None,
        };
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
        self.seal_and_commit_sibling(&mut conversation, served, message, sending)
    }

    /// Seals on `conversation`, then writes its record in one transaction that
    /// asks the holder rule again on the served list. The blob is returned only
    /// after the write succeeded.
    fn seal_and_commit_sibling(
        &self,
        conversation: &mut OutboundConversation,
        served: &ServedHolder,
        (grant, class): SiblingMessage<'_>,
        sending: &SendingDevice<'_>,
    ) -> Result<Vec<u8>, SdkError> {
        // The one entry names this device: its account and its own key, never
        // a name a caller passed.
        let own_key = self
            .device
            .auth_key()
            .public_key()
            .map_err(CoreError::from)?;
        let entries = [OutgoingOwnGrant::new(&self.account_id, &own_key, grant)];
        let blob = conversation.seal_from_device(
            &OutgoingPayload::own_grant_batch(&entries),
            class,
            sending,
        )?;
        before_send_commit();
        self.transact(|transaction| {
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
