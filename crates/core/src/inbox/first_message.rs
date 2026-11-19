// SPDX-License-Identifier: AGPL-3.0-only
//! A first message in two phases: open and parse, then bind (ADR 0011 section
//! 2.6, decrypt-then-bind list, steps 1 to 5; card PS-482).
//!
//! The sender's records are inside the encrypted message, so the device that
//! yields the sender's `RemoteDevice` is known only after libsignal decrypted
//! it. [`Inbox::begin_first_message`] opens the message on copies, unpads it and
//! checks the structure of its frame; the caller, which owns the contact rules
//! (the SDK), verifies the two records it lends, takes `active_device` of the
//! result and calls [`PendingFirstMessage::bind`]. Core never verifies a record
//! itself.
//!
//! Nothing is stored, spent or released before the caller commits:
//!
//! - the open runs on copies and borrows the prekeys, so a message that does not
//!   bind leaves the inbox as it was;
//! - the held sessions are looked up through a [`HeldSessions`] the caller hands
//!   in (the SDK passes the sessions table), and the inbox keeps none of its own;
//! - the base keys this device already accepted are looked up through a
//!   [`SeenBaseKeys`] the caller hands in (the SDK passes its seen-base-key
//!   table): a first message that would start a new state with a base key the
//!   caller committed is a replay and does not open (ADR 0011 section 2.6,
//!   "Replay and delivery order"). The caller commits
//!   [`BoundMessage::fresh_state`] in the transaction of step 6, so the key is
//!   stored with the session or not at all;
//! - the payload is read as one payload envelope at the bind, from the
//!   plaintext `bind` released ([`crate::payload`]), and leaves only through
//!   [`BoundMessage::commit`], which writes the
//!   session record into the caller's open transaction, the same one that stores
//!   the contact and removes the spent one-time prekey (step 6), so the session
//!   is stored with them or not at all (PS-484).

use std::sync::Arc;

use super::{ClaimedSender, Inbox, OpenOutcome};
use crate::{
    envelope::Envelope,
    error::CoreError,
    frame::{self, FrameLayout},
    padding,
    payload::{OpenedPayload, PayloadOrigin},
};
use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity::{IdentityPrivateKey, IdentityPublicKey},
    identity_records::{AccountKeys, device_list::RemoteDevice},
    session::{
        Session,
        first_message::{HeldSessions, ProvisionalSender, ReceiverDevice, UnboundFirstMessage},
        peer::SessionPeer,
        record::SessionRecordStore,
        seen_base_key::{SeenBaseKey, SeenBaseKeys},
    },
};

/// The receiving side of a first message: the account's identity key, its
/// public keys ([`crate::account::Account::keys`], which must be the keys of
/// that identity key) and the public half of this device's authentication key
/// (the responder side of every binding statement). No `Debug`, `Clone` or
/// `Serialize`: it borrows the identity private key.
pub struct ReceivingDevice<'a> {
    identity: &'a IdentityPrivateKey,
    own_keys: &'a AccountKeys,
    device_key: DeviceAuthPublicKey,
}

impl<'a> ReceivingDevice<'a> {
    /// The receiving device of `identity`, `own_keys` and `device_key`.
    #[must_use]
    pub const fn new(
        identity: &'a IdentityPrivateKey,
        own_keys: &'a AccountKeys,
        device_key: DeviceAuthPublicKey,
    ) -> Self {
        Self {
            identity,
            own_keys,
            device_key,
        }
    }
}

/// A first message that libsignal decrypted but that is not yet bound to a
/// device: its frame is lent for verification, nothing is released, and it can
/// only be bound or dropped.
///
/// Borrows the inbox and the identity key of the receiving account. No `Debug`,
/// `Clone` or `Serialize`: it holds libsignal session state and the plaintext.
pub struct PendingFirstMessage<'a> {
    unbound: UnboundFirstMessage<'a>,
    /// Where the frame sits in the padded plaintext the unbound message lends.
    frame_start: usize,
    frame_end: usize,
    layout: FrameLayout,
    claimed: ClaimedSender,
    /// The account of the receiving device, for the kind rule at the bind.
    own_account: AccountId,
}

/// A first message that was bound: the payload and the session, held back until
/// [`BoundMessage::commit`]. No `Debug`, `Clone` or `Serialize`.
pub struct BoundMessage {
    payload: OpenedPayload,
    spent_one_time_prekey: Option<u32>,
    fresh_state: Option<SeenBaseKey>,
    session: Session,
}

impl BoundMessage {
    /// The one-time prekey id the message used, to be removed from the held
    /// set in the caller's commit; `None` when it used none. Read from the
    /// message libsignal decrypted, never from a claim on the wire.
    #[must_use]
    pub const fn spent_one_time_prekey(&self) -> Option<u32> {
        self.spent_one_time_prekey
    }

    /// The base key of the new state this message started, to be stored in the
    /// caller's commit beside the session, so that a replay of the message is
    /// refused at its open after a restart, after its state left the session
    /// record or after the record was lost (ADR 0011 section 2.6, "Replay and
    /// delivery order"). `None` for a message that continues a state the held
    /// record already has (message 2 before the first reply): it started
    /// nothing. Read from what libsignal marked, never from the wire.
    #[must_use]
    pub const fn fresh_state(&self) -> Option<SeenBaseKey> {
        self.fresh_state
    }

    /// Phase three: writes the session record to `store` and releases the
    /// payload. Call it inside the transaction that also stores the contact and
    /// removes the spent one-time prekey (step 6): `store` holds that open
    /// transaction, so a failure here rolls the others back, and the plaintext
    /// is handed out only after the whole transaction committed.
    ///
    /// The record gets the provenance byte of the session `bind` returned:
    /// `0x01` on an empty, refused or `0x01` record and `0x02` on a `0x02`
    /// record of the same address (ADR 0011 section 2.6, R2). The write is the
    /// compare-and-swap of `Session::commit_record` against the record read
    /// when the message was opened. The outcome carries that provenance beside
    /// a write grant the payload held ([`OpenOutcome::take_write_grant`]).
    ///
    /// # Errors
    /// [`CoreError::SessionRecord`] when the stored record moved since the open
    /// (`CommitConflict`: nothing is written, open the message again) or the
    /// store fails.
    pub fn commit(mut self, store: &mut dyn SessionRecordStore) -> Result<OpenOutcome, CoreError> {
        let provenance = self.session.provenance();
        self.session.commit_record(store)?;
        Ok(OpenOutcome::bound(
            self.payload,
            self.spent_one_time_prekey,
            provenance,
        ))
    }
}

impl Inbox {
    /// Phase one: opens a session-starting message on copies and checks its
    /// frame (steps 1 to 4, up to the records). The held prekeys and sessions
    /// are borrowed and unchanged; nothing is spent.
    ///
    /// `provisional` is the active holder of the claimed device id in the
    /// sender's device list held before this message (`None` for a sender the
    /// device has never seen): the message is opened on its held session.
    /// `receiver` is this device ([`ReceivingDevice`]). `held` answers the
    /// lookup of a stored session by device (`Ok(None)` only for no record or a
    /// refused one, `Err` for a store that cannot be read). `seen` answers whether a base key was
    /// committed before with the same prekey pair (`Err` for a store that
    /// cannot be read, never "not seen").
    ///
    /// # Errors
    /// [`CoreError::Envelope`] for an invalid envelope (also a device id outside
    /// `1..=127`, before anything is rebuilt from it); [`CoreError::SenderMismatch`]
    /// when `provisional` is not the account (the envelope's identity key with
    /// its claim) and device id the envelope claims;
    /// [`CoreError::Crypto`] when the message does not open (not a first message,
    /// another identity than the claimed account's, prekeys not held, a replay
    /// (`DuplicateMessage`, also for a base key `seen` holds), a message for a
    /// temporary linking identity, the error of a `seen` lookup that failed,
    /// own keys of `receiver` that are not the keys of its identity key);
    /// [`CoreError::Padding`] and
    /// [`CoreError::Frame`] for a plaintext that is not a frame of this version.
    pub fn begin_first_message<'a>(
        &'a self,
        receiver: &ReceivingDevice<'a>,
        blob: &[u8],
        provisional: Option<&RemoteDevice>,
        held: &'a dyn HeldSessions,
        seen: &'a dyn SeenBaseKeys,
    ) -> Result<PendingFirstMessage<'a>, CoreError> {
        let envelope = Envelope::decode(blob)?;
        let claimed = ClaimedSender::of(&envelope);
        let sender = match provisional {
            Some(holder) => {
                if *holder.account_id() != claimed.account_id
                    || holder.device_id() != claimed.device_id
                {
                    return Err(CoreError::SenderMismatch);
                }
                ProvisionalSender::held(holder, &envelope.sender_identity, &envelope.sender_claim)?
            }
            None => ProvisionalSender::unknown(
                &envelope.sender_identity,
                &envelope.sender_claim,
                claimed.device_id,
            ),
        };
        let unbound = UnboundFirstMessage::open(
            ReceiverDevice::new(
                receiver.identity,
                receiver.own_keys,
                receiver.device_key,
                &self.prekeys,
                seen,
            )?,
            &sender,
            held,
            &envelope.ciphertext,
            Arc::clone(&self.clock),
        )?;
        let frame = padding::unpad_session_start(unbound.untrusted_plaintext())?;
        let layout = FrameLayout::locate(frame)?;
        let frame_end = padding::SESSION_START_HEADER_BYTES + frame.len();
        Ok(PendingFirstMessage {
            unbound,
            frame_start: padding::SESSION_START_HEADER_BYTES,
            frame_end,
            layout,
            claimed,
            own_account: *receiver.own_keys.account_id(),
        })
    }
}

impl PendingFirstMessage<'_> {
    /// Who the envelope says sent the message (claims until `bind`).
    #[must_use]
    pub const fn claimed_sender(&self) -> &ClaimedSender {
        &self.claimed
    }

    /// The identity key libsignal authenticated in the message. The attached
    /// `IdentityDoc` must carry this key, and the account of its two keys must
    /// be the claimed account.
    #[must_use]
    pub const fn sender_identity_key(&self) -> &IdentityPublicKey {
        self.unbound.sender_identity_key()
    }

    /// The `IdentityDoc` bytes the sender attached, lent for verification only:
    /// nothing read from them may be shown, stored or acted on before `bind`
    /// except that verification.
    #[must_use]
    pub fn identity_doc(&self) -> &[u8] {
        self.layout.identity_doc(self.frame())
    }

    /// The `DeviceList` bytes the sender attached, lent as
    /// [`PendingFirstMessage::identity_doc`] is.
    #[must_use]
    pub fn device_list(&self) -> &[u8] {
        self.layout.device_list(self.frame())
    }

    /// The frame inside the lent padded plaintext.
    fn frame(&self) -> &[u8] {
        self.unbound
            .untrusted_plaintext()
            .get(self.frame_start..self.frame_end)
            .unwrap_or_default()
    }

    /// Phase two: binds the message to `remote`, the active holder of the
    /// claimed device id in the verified and joined list with the verified keys
    /// of its account (steps 4 and 5), and holds its payload and session back
    /// for [`BoundMessage::commit`].
    ///
    /// # Errors
    /// [`CoreError::Binding`] when `remote` is not the claimed account (the
    /// envelope's identity key with its claim) and device, the binding is not
    /// canonical or its signature does not verify under `remote`'s key, or the
    /// second open fails; [`CoreError::Padding`] and [`CoreError::Frame`] if
    /// the released plaintext is not the frame that was checked; [`CoreError::PayloadEnvelope`] and [`CoreError::WriteGrant`]
    /// for a frame payload that is not one canonical envelope, breaks the kind
    /// rule (spec section 3.8.11) or whose grant body is not exactly one record.
    pub fn bind(self, remote: &SessionPeer) -> Result<BoundMessage, CoreError> {
        let binding = frame::binding(self.frame())?;
        let bound = self.unbound.bind(remote, &binding)?;
        // Read again from the plaintext that was released, not from the offsets
        // of the lent one: the payload comes from what `bind` vouches for.
        let frame = padding::unpad_session_start(&bound.plaintext)?;
        let origin = PayloadOrigin::of(&self.claimed.account_id, &self.own_account);
        let payload = OpenedPayload::read(FrameLayout::locate(frame)?.payload(frame), origin)?;
        Ok(BoundMessage {
            payload,
            spent_one_time_prekey: bound.spent_one_time_prekey_id,
            fresh_state: bound.fresh_state,
            session: bound.session,
        })
    }
}
