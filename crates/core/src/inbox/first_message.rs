// SPDX-License-Identifier: AGPL-3.0-only
//! A first message in two phases: open and parse, then bind (ADR 0011 section
//! 2.6, "Decrypt-then-bind", steps 1 to 5; card PS-482).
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
//! - the plaintext leaves only through [`Inbox::commit_first_message`], which the
//!   caller calls after it stored the contact and removed the spent one-time
//!   prekey (step 6), and which also keeps the session.

use std::sync::Arc;

use pigeon_crypto::{
    account::AccountId,
    device_auth::DeviceAuthPublicKey,
    identity::{IdentityPrivateKey, IdentityPublicKey},
    identity_records::device_list::RemoteDevice,
    session::{
        Session,
        first_message::{ProvisionalSender, ReceiverDevice, UnboundFirstMessage},
    },
};
use zeroize::Zeroizing;

use super::{ClaimedSender, DeviceSessionKey, Inbox, OpenOutcome};
use crate::{
    envelope::Envelope,
    error::CoreError,
    frame::{self, FrameLayout},
    padding,
};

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
}

/// A first message that was bound: the payload and the session, held back until
/// [`Inbox::commit_first_message`]. No `Debug`, `Clone` or `Serialize`.
pub struct BoundMessage {
    plaintext: Zeroizing<Vec<u8>>,
    spent_one_time_prekey: Option<u32>,
    key: DeviceSessionKey,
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
}

impl Inbox {
    /// Phase one: opens a session-starting message on copies and checks its
    /// frame (steps 1 to 4, up to the records). The held prekeys and sessions
    /// are borrowed and unchanged; nothing is spent.
    ///
    /// `provisional` is the active holder of the claimed device id in the
    /// sender's device list held before this message (`None` for a sender the
    /// device has never seen): the message is opened on its held session.
    /// `identity` and `device_key` are the receiving account's identity key and
    /// the public half of this device's authentication key (the responder side
    /// of every binding statement).
    ///
    /// # Errors
    /// [`CoreError::Envelope`] for an invalid envelope (also a device id outside
    /// `1..=127`, before anything is rebuilt from it); [`CoreError::SenderMismatch`]
    /// when `provisional` is not the account and device id the envelope claims;
    /// [`CoreError::Crypto`] when the message does not open (not a first message,
    /// another identity than the claimed account's, prekeys not held, a replay,
    /// a message for a temporary linking identity); [`CoreError::Padding`] and
    /// [`CoreError::Frame`] for a plaintext that is not a frame of this version.
    pub fn begin_first_message<'a>(
        &'a self,
        identity: &'a IdentityPrivateKey,
        device_key: DeviceAuthPublicKey,
        blob: &[u8],
        provisional: Option<&RemoteDevice>,
    ) -> Result<PendingFirstMessage<'a>, CoreError> {
        let envelope = Envelope::decode(blob)?;
        let claimed = ClaimedSender {
            account_id: AccountId::of(&envelope.sender_identity),
            device_id: envelope.sender_device,
        };
        let sender = match provisional {
            Some(holder) => {
                if *holder.account_id() != claimed.account_id
                    || holder.device_id() != claimed.device_id
                {
                    return Err(CoreError::SenderMismatch);
                }
                ProvisionalSender::held(holder)
            }
            None => ProvisionalSender::unknown(&claimed.account_id, claimed.device_id),
        };
        let unbound = UnboundFirstMessage::open(
            ReceiverDevice::new(identity, device_key, &self.prekeys),
            &sender,
            &self.device_sessions,
            &envelope.ciphertext,
            Arc::clone(&self.clock),
        )?;
        let frame = padding::unpad_session_start(unbound.untrusted_plaintext())?;
        let layout = FrameLayout::locate(frame)?;
        let frame_end = padding::HEADER_BYTES + frame.len();
        Ok(PendingFirstMessage {
            unbound,
            frame_start: padding::HEADER_BYTES,
            frame_end,
            layout,
            claimed,
        })
    }

    /// Phase three: keeps the session of a bound first message and releases its
    /// payload. Call it only after the contact and the spent one-time prekey are
    /// stored (step 6); the plaintext is handed out last.
    pub fn commit_first_message(&mut self, bound: BoundMessage) -> OpenOutcome {
        self.device_sessions.0.insert(bound.key, bound.session);
        OpenOutcome {
            plaintext: bound.plaintext,
            spent_one_time_prekey: bound.spent_one_time_prekey,
        }
    }
}

impl PendingFirstMessage<'_> {
    /// Who the envelope says sent the message (claims until `bind`).
    #[must_use]
    pub const fn claimed_sender(&self) -> &ClaimedSender {
        &self.claimed
    }

    /// The identity key libsignal authenticated in the message. The attached
    /// `IdentityDoc` must carry the account this key hashes to.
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
    /// claimed device id in the verified and joined list (steps 4 and 5), and
    /// holds its payload and session back for
    /// [`Inbox::commit_first_message`].
    ///
    /// # Errors
    /// [`CoreError::Binding`] when `remote` is not the claimed account and
    /// device, the binding is not canonical or its signature does not verify
    /// under `remote`'s key, or the second open fails; [`CoreError::Padding`]
    /// and [`CoreError::Frame`] if the released plaintext is not the frame that
    /// was checked.
    pub fn bind(self, remote: &RemoteDevice) -> Result<BoundMessage, CoreError> {
        let binding = frame::binding(self.frame())?;
        let bound = self.unbound.bind(remote, &binding)?;
        // Read again from the plaintext that was released, not from the offsets
        // of the lent one: the payload comes from what `bind` vouches for.
        let frame = padding::unpad_session_start(&bound.plaintext)?;
        let payload = Zeroizing::new(FrameLayout::locate(frame)?.payload(frame).to_vec());
        Ok(BoundMessage {
            plaintext: payload,
            spent_one_time_prekey: bound.spent_one_time_prekey_id,
            key: (*remote.account_id(), remote.device_id(), *remote.key()),
            session: bound.session,
        })
    }
}
