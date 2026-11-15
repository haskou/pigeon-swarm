// SPDX-License-Identifier: AGPL-3.0-only
//! The sending side: start a session with a verified device, then turn payloads
//! into padded mailbox blobs.
//!
//! Every conversation is **device-bound**: it is started from a verified
//! `RemoteDevice` and bundle ([`OutboundConversation::start_to_device`]) or
//! resumed from a stored record ([`OutboundConversation::resume`]). Every
//! message carries a payload envelope ([`crate::payload`]: a text, a write
//! grant, or both) built inside a `SecretPayload`, and every message the
//! session seals while it is still session-starting also carries the CB1 binding
//! and the sender's signed records inside the padded plaintext
//! ([`crate::frame`], ADR 0011 section 2.6).
//! [`OutboundConversation::seal_from_device`] does it; the plain
//! [`OutboundConversation::seal`] seals a text envelope on a session that
//! already answered. A conversation seals **only while its session is `0x02`
//! send-ready** (rule R4): the check is the first statement of both seal calls,
//! before the binding is made, the frame built, the plaintext padded or
//! anything encrypted, and the two exits of the `SecretPayload` check it again,
//! so no message kind, grant-only and control messages included, has a way
//! around it. There is no account-only conversation: the constructor that
//! named a device by account and device id alone, and the exemption it needed,
//! went with PS-438 (ADR 0011 section 2.6, CB1).
//! [`OutboundConversation::resume`] continues a session imported from its
//! stored record, and [`OutboundConversation::commit`] writes it back.

use std::sync::Arc;

use pigeon_crypto::{
    account::claim::ClaimedPqKeyHash,
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    error::CryptoError,
    identity::IdentityPublicKey,
    identity_records::device_list::{RemoteDevice, VerifiedDeviceList},
    session::{
        Session, binding::BindingError, peer::SessionPeer, provenance::SessionProvenance,
        record::SessionRecordStore,
    },
};
use pigeon_proto::directory::OneTimePrekey;

use crate::{
    account::Account,
    envelope::Envelope,
    error::CoreError,
    frame::{self, FrameError},
    payload::{OutgoingPayload, SizeClass},
};

/// What a sending device holds to start a session with its records: the key it
/// signs the binding with, its account's own held `DeviceList` (the key must be
/// the active holder of the device id in it, rule I2) and the exact signed
/// bytes of the account's `IdentityDoc` and `DeviceList` to attach.
///
/// The record bytes are the ones the profile published and kept; they are never
/// signed again at send time, because a second signature at one version is a
/// fork that every receiver reports (PS-478). No `Debug`, `Clone` or
/// `Serialize`: it borrows the device key.
pub struct SendingDevice<'a> {
    device_key: &'a DeviceAuthKey,
    own_devices: &'a VerifiedDeviceList,
    identity_doc: &'a [u8],
    device_list: &'a [u8],
}

impl<'a> SendingDevice<'a> {
    /// The sending device's key and records.
    ///
    /// # Errors
    /// [`FrameError::EmptyRecord`] or [`FrameError::RecordTooLarge`] for a
    /// record the receiver would refuse before it reads it.
    pub fn new(
        device_key: &'a DeviceAuthKey,
        own_devices: &'a VerifiedDeviceList,
        identity_doc: &'a [u8],
        device_list: &'a [u8],
    ) -> Result<Self, FrameError> {
        frame::check_record(identity_doc)?;
        frame::check_record(device_list)?;
        Ok(Self {
            device_key,
            own_devices,
            identity_doc,
            device_list,
        })
    }
}

/// A session with one remote device, ready to seal messages for its mailbox.
///
/// No `Debug`, `Clone` or `Serialize`: it holds libsignal session state.
pub struct OutboundConversation {
    session: Session,
    sender_identity: IdentityPublicKey,
    /// The own `pq_key_hash`, from the own `AccountKeys` of the seed pair: the
    /// claim every envelope of this conversation carries.
    sender_claim: ClaimedPqKeyHash,
    sender_device: DeviceId,
}

impl OutboundConversation {
    /// Starts a session with the device `remote` names, bound to that device's
    /// key (decision S2, ADR 0011 section 2.6, ADR 0014 section 2.6).
    ///
    /// `remote` comes from the verified `DeviceList` of the recipient and
    /// `bundle` from `VerifiedDeviceBundle::verify` for that same device, so
    /// the keys that sign the prekeys are proven to belong to its current
    /// holder. `one_time_prekey` is the one the node handed out, or `None`
    /// when its pool was empty. If the device id is later reused by another
    /// key, this conversation is never found for the new device.
    ///
    /// The first message goes out with [`OutboundConversation::seal_from_device`].
    ///
    /// # Errors
    /// [`CoreError::Crypto`] when `bundle` was verified for another device
    /// than `remote`, the one-time prekey is not a canonical key, or the key
    /// derivation fails.
    pub fn start_to_device(
        account: &Account,
        remote: &RemoteDevice,
        bundle: &VerifiedDeviceBundle,
        one_time_prekey: Option<&OneTimePrekey>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CoreError> {
        let identity = account.identity()?;
        let session = Session::initiate_to_device_with_registration_id(
            &identity,
            account.keys()?,
            account.device_id(),
            account.registration_id(),
            remote,
            bundle,
            one_time_prekey,
            clock,
        )?;
        Self::of_session(account, session)
    }

    /// Seals `plaintext` as the text entry of a payload envelope, pads it,
    /// encrypts it and wraps the ciphertext in an envelope: the stored blob of
    /// the [`SizeClass::MailboxPut`] class.
    ///
    /// The padding is inside the encryption, so the node sees a blob whose
    /// length depends only on the padded size and on whether this message
    /// starts the session (spec section 4.8). It is the plain ratchet padding
    /// (padding version 2, ADR 0011 section 2.6): fresh bytes in the first
    /// cipher block, so a ratchet put back to an older copy never repeats a
    /// ciphertext block (ADR 0002 section 2.10, risk R7).
    ///
    /// A conversation that is still session-starting does not seal here: rule
    /// R4 refuses it first, and such a message must carry the binding
    /// ([`OutboundConversation::seal_from_device`]).
    ///
    /// # Errors
    /// [`CoreError::Crypto`] with [`CryptoError::SessionNotSendReady`] when the
    /// session is not `0x02` (rule R4: nothing is encrypted);
    /// [`CoreError::Padding`] past `MAX_RATCHET_PAYLOAD_BYTES`;
    /// [`CoreError::PayloadEnvelope`] for an empty text; [`CoreError::Crypto`]
    /// if the session fails.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.refuse_unless_send_ready()?;
        self.seal_ratchet(&OutgoingPayload::text(plaintext), SizeClass::MailboxPut)
    }

    /// Seals `payload` on a device-bound conversation, for a blob of `class`.
    ///
    /// The plaintext is built inside a `SecretPayload` and leaves only through
    /// its exits, which refuse a session that is not `0x02`, so a write grant
    /// in `payload` is never encrypted by another path. While the session is
    /// still session-starting (until a reply is decrypted), every message
    /// carries a frame inside its padded plaintext: the CB1 binding for the
    /// current session state, the sender's `IdentityDoc` and `DeviceList`, then
    /// the payload envelope (ADR 0011 section 2.6). The binding is signed again
    /// for each message, and the frame goes in the smallest padding bucket that
    /// holds it, never below 16 KiB. Once the state has decrypted a reply the
    /// message is a plain padded ratchet message in the size `class` gives it.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] with [`CryptoError::SessionNotSendReady`] when the
    /// session is not `0x02` (rule R4: nothing is signed or encrypted);
    /// [`CoreError::Binding`] when no binding can be made (the start is stale,
    /// this device is not active in its own list, the sealed message names
    /// another base key); only the refusal that the state is not
    /// session-starting falls through to a plain ratchet message; [`CoreError::PayloadEnvelope`] for an empty text;
    /// [`CoreError::Frame`] and [`CoreError::Padding`] when the frame does not
    /// fit the largest bucket (nothing is sent); [`CoreError::Crypto`] if the
    /// session fails.
    pub fn seal_from_device(
        &mut self,
        payload: &OutgoingPayload<'_>,
        class: SizeClass,
        sender: &SendingDevice<'_>,
    ) -> Result<Vec<u8>, CoreError> {
        self.refuse_unless_send_ready()?;
        let pending = match self
            .session
            .session_binding(sender.device_key, sender.own_devices)
        {
            Ok(pending) => pending,
            Err(BindingError::NotSessionStarting) => return self.seal_ratchet(payload, class),
            Err(refused) => return Err(refused.into()),
        };
        let plaintext = payload.session_start_plaintext(
            pending.binding(),
            sender.identity_doc,
            sender.device_list,
        )?;
        let ciphertext = plaintext.seal_first_message(pending)?;
        Ok(self.envelope(ciphertext).encode())
    }

    /// Continues the device-bound conversation of `session`, which was imported
    /// from its stored record (`Session::import_record`): the send reuses the
    /// stored session instead of starting a PQXDH session and spending a
    /// one-time prekey (ADR 0011 section 2.6, "Session persistence").
    ///
    /// The conversation seals only while the session is `0x02` send-ready, so a
    /// `0x01` record gives a conversation that refuses every message
    /// ([`CryptoError::SessionNotSendReady`]); the caller reads
    /// [`OutboundConversation::provenance`] first and confirms the session
    /// (rule R3, [`OutboundConversation::confirm_send_ready`]) instead.
    ///
    /// # Errors
    /// [`CoreError::Crypto`] or [`CoreError::Record`] if the key derivation
    /// fails.
    pub fn resume(account: &Account, session: Session) -> Result<Self, CoreError> {
        Self::of_session(account, session)
    }

    /// The conversation of `session`, whose envelopes name `account`'s device
    /// with the account's own identity key and own `pq_key_hash` (spec
    /// section 3.13.7): both from [`Account::keys`], never rebuilt from the
    /// classical key alone.
    fn of_session(account: &Account, session: Session) -> Result<Self, CoreError> {
        let own_keys = account.keys()?;
        Ok(Self {
            session,
            sender_identity: *own_keys.identity_public_key(),
            sender_claim: ClaimedPqKeyHash::from_bytes(*own_keys.pq_key_hash().as_bytes()),
            sender_device: account.device_id(),
        })
    }

    /// The provenance of the session (ADR 0011 section 2.6, R2). Decides
    /// whether this conversation may seal at all.
    #[must_use]
    pub const fn provenance(&self) -> SessionProvenance {
        self.session.provenance()
    }

    /// Moves a bound session to `0x02` on the confirmation of rule R3 (ADR 0011
    /// section 2.6): `peer` is the entry of this session's remote device in
    /// a `DeviceList` the caller **fetched from a node** for this send, with
    /// the verified keys of its account. The
    /// session is changed in memory only; the caller writes it with
    /// [`OutboundConversation::commit`], in the transaction that stores the
    /// fetched list.
    ///
    /// This function cannot tell a fetched list from the one that came with the
    /// first message, so the rule is held by the callers: `crates/sdk/clippy.toml`
    /// bans this method and `Session::confirm_send_ready` in the sdk, and the one
    /// reviewed `#[expect]` site there takes the `FetchedDeviceList` of the R3
    /// fetch (PS-491, SL-RULE483 F2; `tools/guards/keylint/suppression-sites.txt`).
    ///
    /// # Errors
    /// [`CoreError::SessionRecord`] with `DeviceMismatch` when `peer` is not
    /// this session's remote device, or `NoSessionState`; the session is
    /// unchanged.
    pub fn confirm_send_ready(&mut self, peer: &SessionPeer) -> Result<(), CoreError> {
        #[expect(
            clippy::disallowed_methods,
            reason = "reviewed site (PS-491): the one promotion of a bound session in core; the sdk calls it only with a DeviceList entry fetched from a node (ADR 0011 section 2.6 R3)"
        )]
        let promoted = self.session.confirm_send_ready(peer);
        promoted?;
        Ok(())
    }

    /// Starts a new state from a verified bundle in the record of this session,
    /// which keeps its older states: the send of rule R4 when the current state
    /// went stale (`BindingError::StaleStart`). The session becomes `0x02`.
    ///
    /// `remote`, `bundle` and `one_time_prekey` are as in
    /// [`OutboundConversation::start_to_device`].
    ///
    /// # Errors
    /// [`CoreError::Crypto`] as `Session::start_new_state` (a bundle verified for
    /// another device, a key that is not canonical); the session is unchanged.
    pub fn start_new_state(
        &mut self,
        account: &Account,
        remote: &RemoteDevice,
        bundle: &VerifiedDeviceBundle,
        one_time_prekey: Option<&OneTimePrekey>,
    ) -> Result<(), CoreError> {
        self.session.start_new_state(
            &account.identity()?,
            account.keys()?,
            account.device_id(),
            remote,
            bundle,
            one_time_prekey,
        )?;
        Ok(())
    }

    /// Writes the record of the session to `store` if the stored record is still
    /// the one the session descends from (`Session::commit_record`). `store`
    /// holds the caller's open transaction. Call it **before** the blob goes to
    /// a node: a message that left with no stored ratchet step would be followed
    /// by another one that reuses its message key.
    ///
    /// # Errors
    /// [`CoreError::SessionRecord`]: `CommitConflict` when the stored record
    /// moved (nothing is written; the caller reads again and seals again),
    /// `StoreFailed`, or `NotExportable`.
    pub fn commit(&mut self, store: &mut dyn SessionRecordStore) -> Result<(), CoreError> {
        self.session.commit_record(store)?;
        Ok(())
    }

    /// Rule R4: no message goes out on a session that is not `0x02`. The first
    /// statement of both seal calls, for every conversation.
    fn refuse_unless_send_ready(&self) -> Result<(), CoreError> {
        if self.session.provenance() != SessionProvenance::SendReady {
            return Err(CryptoError::SessionNotSendReady.into());
        }
        Ok(())
    }

    /// Seals `payload` as a plain ratchet message of `class`, through the first
    /// exit of its `SecretPayload`. Its callers have checked rule R4.
    fn seal_ratchet(
        &mut self,
        payload: &OutgoingPayload<'_>,
        class: SizeClass,
    ) -> Result<Vec<u8>, CoreError> {
        let ciphertext = payload
            .ratchet_plaintext(class)?
            .encrypt(&mut self.session)?;
        Ok(self.envelope(ciphertext).encode())
    }

    /// The envelope that names this device as the sender.
    fn envelope(&self, ciphertext: Vec<u8>) -> Envelope {
        Envelope {
            sender_identity: self.sender_identity,
            sender_claim: self.sender_claim,
            sender_device: self.sender_device,
            ciphertext,
        }
    }
}
