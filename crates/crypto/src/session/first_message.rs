// SPDX-License-Identifier: AGPL-3.0-only
//! Decrypt-then-bind for a first message (ADR 0011 section 2.6, decrypt-then-bind list, steps 3 and 5;
//! card PS-481): the typed [`UnboundFirstMessage`] and its only exit,
//! [`UnboundFirstMessage::bind`].
//!
//! Under the user's decision of 2026-10-24 the sender's records travel inside
//! the encrypted first message, so the device that yields the sender's
//! [`RemoteDevice`] is known only after the message is decrypted. The
//! decryption therefore comes first and must have no effect:
//!
//! - It runs on **copies**: the session record the caller holds for the
//!   provisional sender, a fresh identity store (libsignal saves the sender's
//!   identity while it decrypts) and fresh prekey stores built from the
//!   borrowed [`PrivatePrekeys`] (PS-163). The sessions the caller holds are
//!   only read, so they are unchanged whatever becomes of the message, and no
//!   one-time prekey is spent: the caller removes
//!   [`BoundFirstMessage::spent_one_time_prekey_id`] in its commit transaction.
//! - The Kyber store of every open asks the receiver's [`SeenBaseKeys`] port
//!   (`session::seen_base_key`): a base key the caller already committed is
//!   refused, and the caller commits [`BoundFirstMessage::fresh_state`].
//! - Before `bind` the plaintext is only **lent**
//!   ([`UnboundFirstMessage::untrusted_plaintext`]) so that core can unpad it
//!   and the sdk can verify the records and read the binding; nothing read
//!   through the loan is shown, stored or acted on except that verification.
//!   The owned `Zeroizing` plaintext leaves only through `bind`, which consumes
//!   the unbound value; a dropped one wipes it.
//! - The unbound value never encrypts and is never stored.

mod copies;

use std::sync::Arc;

use libsignal_protocol::{CiphertextMessage, PreKeySignalMessage};
use zeroize::Zeroizing;

use self::copies::{OpenedCopy, open_on_copies};
use super::binding::{BindingError, PartyId, SessionBinding, verify_for_responder};
use super::peer::{SessionPeer, own_account};
use super::seen_base_key::{SeenBaseKey, SeenBaseKeys};
use super::{MAX_CIPHERTEXT_BYTES, Session};
use crate::account::AccountId;
use crate::account::claim::ClaimedPqKeyHash;
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthPublicKey;
use crate::error::CryptoError;
use crate::framing;
use crate::identity::{IdentityPrivateKey, IdentityPublicKey};
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::RemoteDevice;
use crate::identity_records::linking_bundle::temporary_id::LinkingTemporaryId;
use crate::keys::message as key_message;
use crate::prekeys::PrivatePrekeys;

/// The sessions a caller holds, looked up by the device they are with. The
/// caller keeps ownership: this module only reads them (it opens on copies), and
/// the caller replaces a held session with the one [`UnboundFirstMessage::bind`]
/// returns in the same transaction that stores the contact and spends the
/// prekey.
pub trait HeldSessions {
    /// The held session with the device of `peer`, whose account's verified
    /// identity key the stored record must hold. Over the sessions table this
    /// is [`super::stored::StoredSessions`].
    ///
    /// `Ok(None)` means exactly one of two things: no record is stored for
    /// the device, or the stored one was refused on import (ADR 0011 section
    /// 2.6, R2: such a record counts as no record). Any failure to read the store
    /// (I/O, a busy or locked database, a decryption failure) is `Err`, never
    /// `Ok(None)`: an empty answer lets a replayed session-starting message open
    /// on an empty record and replace the live session when it is committed.
    ///
    /// # Errors
    ///
    /// [`CryptoError`] if the held sessions cannot be read.
    fn held_session(&self, peer: &SessionPeer) -> Result<Option<&Session>, CryptoError>;
}

impl HeldSessions for Vec<Session> {
    fn held_session(&self, peer: &SessionPeer) -> Result<Option<&Session>, CryptoError> {
        let address = peer.address()?;
        Ok(self.iter().find(|session| session.remote == address))
    }
}

/// This device as the receiver of a first message: the keys it answers with,
/// the id the binding names for it and the base keys it already accepted with
/// them.
#[derive(Clone, Copy)]
pub struct ReceiverDevice<'a> {
    identity: &'a IdentityPrivateKey,
    party: PartyId,
    device_key: DeviceAuthPublicKey,
    prekeys: &'a PrivatePrekeys,
    seen_base_keys: &'a dyn SeenBaseKeys,
}

impl<'a> ReceiverDevice<'a> {
    /// The receiver: its account identity key and the account's keys
    /// (`RecordSigner::new` over the own seed pair), the public half of its
    /// device authentication key (the responder side of every binding
    /// statement), the private prekeys it published, borrowed and never moved
    /// out, and the port over the base keys it committed for those prekeys.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UnpairedIdentityKeys`] if `own_keys` are not the keys of
    /// `identity`; [`CryptoError::Internal`] if its public half cannot be
    /// derived.
    pub fn new(
        identity: &'a IdentityPrivateKey,
        own_keys: &AccountKeys,
        device_key: DeviceAuthPublicKey,
        prekeys: &'a PrivatePrekeys,
        seen_base_keys: &'a dyn SeenBaseKeys,
    ) -> Result<Self, CryptoError> {
        Ok(Self {
            identity,
            party: PartyId::Account(own_account(identity, own_keys)?),
            device_key,
            prekeys,
            seen_base_keys,
        })
    }

    /// The temporary device of a linking invitation as the receiver of the
    /// provisioning (ADR 0025 §2.8.1): the binding names its temporary id,
    /// never an account. Only `TemporaryIdentity::receiver` calls it, with the
    /// id of the same identity key.
    pub(crate) const fn for_linking(
        identity: &'a IdentityPrivateKey,
        temporary: &LinkingTemporaryId,
        device_key: DeviceAuthPublicKey,
        prekeys: &'a PrivatePrekeys,
        seen_base_keys: &'a dyn SeenBaseKeys,
    ) -> Self {
        Self {
            identity,
            party: PartyId::LinkingTemporary(*temporary),
            device_key,
            prekeys,
            seen_base_keys,
        }
    }
}

/// Who the envelope says sent a first message, and which held record to open it
/// on before the sender's records have been read (step 3).
///
/// Under `AccountId` v2 the envelope carries the sender's classical identity
/// key and a claim of its `pq_key_hash`; the claimed account is computed here
/// from both, so no caller pairs a key with an account it chose. The open trusts
/// only that key at the claimed account's address, and `bind` confirms the
/// claim against the verified device.
#[derive(Clone, Copy)]
pub struct ProvisionalSender {
    account_id: AccountId,
    device_id: DeviceId,
    identity: IdentityPublicKey,
    holder: Option<SessionPeer>,
}

impl ProvisionalSender {
    /// The sender is the active holder of the claimed id in the device list held
    /// before this message, and `identity` with `claim` must name that holder's
    /// account.
    ///
    /// # Errors
    ///
    /// [`CryptoError::UntrustedIdentity`] when the claim names another account
    /// than the holder's.
    pub fn held(
        holder: &RemoteDevice,
        identity: &IdentityPublicKey,
        claim: &ClaimedPqKeyHash,
    ) -> Result<Self, CryptoError> {
        let holder = SessionPeer::of_claim(holder, identity, claim)?;
        Ok(Self {
            account_id: *holder.device().account_id(),
            device_id: holder.device().device_id(),
            identity: *identity,
            holder: Some(holder),
        })
    }

    /// No device list names a holder of the claimed id yet: the message opens on
    /// an empty record, at the address of the account `identity` and `claim`
    /// name.
    #[must_use]
    pub fn unknown(
        identity: &IdentityPublicKey,
        claim: &ClaimedPqKeyHash,
        device_id: DeviceId,
    ) -> Self {
        Self {
            account_id: claim.claimed_account(identity),
            device_id,
            identity: *identity,
            holder: None,
        }
    }
}

/// A first message that libsignal decrypted but that is not yet bound to a
/// device: it holds the plaintext and the session it would start or continue,
/// can only be bound or dropped, and never encrypts (ADR 0011 section 2.6, decrypt-then-bind list,
/// step 3). Holds libsignal session state, which libsignal does not wipe on
/// drop. No `Debug`, `Clone` or `Serialize`.
pub struct UnboundFirstMessage<'a> {
    receiver: ReceiverDevice<'a>,
    held: &'a dyn HeldSessions,
    sender: ProvisionalSender,
    message: PreKeySignalMessage,
    clock: Arc<dyn Clock>,
    opened: Session,
    /// Whether the first open found a held record for the provisional holder:
    /// read once, with the record that was opened on.
    opened_on_held_record: bool,
    plaintext: Zeroizing<Vec<u8>>,
    /// The base key the first open accepted for a new state, if it started one.
    fresh_state: Option<SeenBaseKey>,
    sender_identity: IdentityPublicKey,
}

/// What a successful `bind` hands out. The caller stores `session` over the one
/// it held for the device, removes the spent one-time prekey and only then shows
/// `plaintext` (ADR 0011 section 2.6, decrypt-then-bind list, step 6). The plaintext is wiped on drop.
///
/// The session may decrypt at once. Whether it may send is its provenance (ADR
/// 0011 section 2.6, R2): `0x01` on an empty or a `0x01` record, so
/// `SecretPayload::encrypt` refuses it until `Session::confirm_send_ready` (R3),
/// and `0x02` on a `0x02` record of the same address.
///
/// The commit is `Session::commit_record` on `session`, in the transaction of
/// step 6: it compares the stored record against the one this message was opened
/// on, and an update in between is refused instead of lost.
pub struct BoundFirstMessage {
    /// The padded plaintext the first message carried.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// The session for the bound device, with the sender's state current.
    pub session: Session,
    /// The one-time prekey id this open really spent, to be removed from the
    /// held set with `PrivatePrekeys::remove_one_time_prekey`.
    ///
    /// Read from what libsignal did on the copy of the prekey store, never
    /// from the id on the wire: the id of a `PreKeySignalMessage` is not
    /// authenticated, and a message that continues a state the held record
    /// already has (message 2 before the first reply) uses no prekey at all
    /// whatever id its wrapper names. `None` in that case, and when the message
    /// used no one-time prekey.
    pub spent_one_time_prekey_id: Option<u32>,
    /// The base key this open accepted for a new state, to be stored in the
    /// commit transaction so that a replay of the message is refused later
    /// (`session::seen_base_key`). Read from what libsignal marked on the copy
    /// of the Kyber store, never from the wire: `None` for a message that
    /// continues a state the held record already has (it started nothing).
    pub fresh_state: Option<SeenBaseKey>,
}

impl<'a> UnboundFirstMessage<'a> {
    /// Opens a framed first message (step 3 of decrypt-then-bind) on copies; the
    /// caller's sessions and prekeys are unchanged.
    ///
    /// `held` is read for the record of the provisional holder (an empty record
    /// when it holds none, [`HeldSessions::held_session`] is `Ok(None)`), so a
    /// repeated session-starting message finds its own state. A lookup that
    /// fails makes the open fail before anything is decrypted. Every
    /// `PreKeySignalMessage` goes through here, also one from a held contact: it
    /// may start a new state in a held record, and only a verified binding may
    /// put one there.
    ///
    /// # Errors
    ///
    /// The error of [`HeldSessions::held_session`] if the held sessions cannot
    /// be read; [`CryptoError::Internal`] if the lookup answers with the session
    /// of another device; [`CryptoError::MessageTooLarge`] past
    /// [`MAX_CIPHERTEXT_BYTES`], before parsing;
    /// [`CryptoError::MalformedMessage`] if it does not parse or is not
    /// session-starting; [`CryptoError::UntrustedIdentity`] if the message's
    /// identity key is not the envelope's (`sender`);
    /// [`CryptoError::DuplicateMessage`] for a replay on a held state or of a
    /// base key the receiver's [`SeenBaseKeys`] has seen; the error of
    /// [`SeenBaseKeys::contains`] if that port cannot answer;
    /// [`CryptoError::InvalidBundle`] or [`CryptoError::DecryptionFailed`] if
    /// it names prekeys the receiver does not hold or does not authenticate.
    pub fn open(
        receiver: ReceiverDevice<'a>,
        sender: &ProvisionalSender,
        held: &'a dyn HeldSessions,
        ciphertext: &[u8],
        clock: Arc<dyn Clock>,
    ) -> Result<Self, CryptoError> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(CryptoError::MessageTooLarge);
        }
        let CiphertextMessage::PreKeySignalMessage(message) = framing::unframe(ciphertext)? else {
            return Err(CryptoError::MalformedMessage);
        };
        let held_record = sender.held_session(held)?;
        let OpenedCopy {
            session: opened,
            plaintext,
            fresh_state,
        } = open_on_copies(
            receiver,
            sender.address()?,
            sender.identity,
            held_record,
            &message,
            &clock,
        )?;
        let sender_identity =
            key_message::identity_key(&message).map_err(|_| CryptoError::UntrustedIdentity)?;
        Ok(Self {
            receiver,
            held,
            sender: *sender,
            message,
            clock,
            opened,
            opened_on_held_record: held_record.is_some(),
            plaintext,
            fresh_state,
            sender_identity,
        })
    }

    /// The padded plaintext, lent for verification only (ADR 0011 section 2.6,
    /// plaintext release rule). It is authenticated by libsignal but not yet
    /// bound to a device: nothing read from it may be shown, stored or acted on
    /// except to verify the sender's records and read the binding.
    #[must_use]
    pub fn untrusted_plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    /// The identity key that libsignal authenticated in the message. The
    /// `IdentityDoc` attached to the frame must carry this key (step 4).
    #[must_use]
    pub const fn sender_identity_key(&self) -> &IdentityPublicKey {
        &self.sender_identity
    }

    /// Verifies the binding for `remote` and releases the plaintext (step 5; V1
    /// to V5).
    ///
    /// `remote` is the active holder of the claimed id in the verified, joined
    /// list, with the verified identity key of its account. The first open used the record of the provisional holder, which is
    /// the right one in two cases only: the provisional holder's key is
    /// `remote`'s key, or neither the provisional holder nor `remote` has a held
    /// record (both opens would be on an empty record). In every other case
    /// the attached list changed the holder, and the same message is opened
    /// again on a copy of `remote`'s held record (or an empty one when `remote`
    /// has none); that session is the result.
    ///
    /// | provisional holder key is `remote`'s | provisional has a record | `remote` has a record | result |
    /// | --- | --- | --- | --- |
    /// | yes | any | any | first open stands |
    /// | no | no | no | first open stands |
    /// | no | yes | no | re-open on an empty record |
    /// | no | any | yes | re-open on a copy of `remote`'s record |
    ///
    /// A refusal drops the plaintext and every copy; nothing was stored or
    /// spent.
    ///
    /// # Errors
    ///
    /// [`BindingError::DeviceMismatch`] if `remote` is not the claimed account
    /// and device id, or the message's identity key is not `remote`'s;
    /// [`BindingError::Invalid`] if the binding is not canonical, the base key is
    /// not canonical or the signature does not verify under `remote`'s key;
    /// [`BindingError::Crypto`] if the held sessions cannot be read (the error of
    /// [`HeldSessions::held_session`]), the lookup answers with another device's
    /// session, or the second open fails (also on a seen base key).
    pub fn bind(
        self,
        remote: &SessionPeer,
        binding: &SessionBinding,
    ) -> Result<BoundFirstMessage, BindingError> {
        self.check_claimed_device(remote)?;
        verify_for_responder(
            binding,
            remote.device(),
            (
                &self.receiver.party,
                self.receiver.prekeys.device_id,
                &self.receiver.device_key,
            ),
            &key_message::base_key(&self.message).map_err(|_| BindingError::Invalid)?,
        )?;
        let address = remote.address()?;
        // Only a prekey the receiver holds can be spent by this open.
        let named_prekey_id = self
            .message
            .pre_key_id()
            .map(u32::from)
            .filter(|id| self.receiver.prekeys.one_time_prekey_ids().contains(id));
        let OpenedCopy {
            mut session,
            plaintext,
            fresh_state,
        } = self.opened_for(remote, address.clone())?;
        let spent_one_time_prekey_id = match named_prekey_id {
            Some(id) if session.has_spent_one_time_prekey(id)? => Some(id),
            _ => None,
        };
        session.rebind_to(address)?;
        Ok(BoundFirstMessage {
            plaintext,
            session,
            spent_one_time_prekey_id,
            fresh_state,
        })
    }
}

#[cfg(test)]
mod lookup_tests;
#[cfg(test)]
mod tests;
