// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's side of the provisioning (ADR 0025 §2.8.1 and §2.8.3, N1
//! and N2): decrypt-then-bind with the temporary identity as the receiver
//! (decrypt-then-bind), the 256 KiB unpad floor, and the one reply after R3.

use std::ops::Range;
use std::sync::{Arc, Mutex};

use zeroize::{Zeroize, Zeroizing};

use super::error::ProvisioningError;
use super::plaintext::{SEED_SLOT_START, frame_range};
use super::refused::is_the_refused_reply;
use crate::account::claim::ClaimedPqKeyHash;
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::error::CryptoError;
use crate::error::RecordError;
use crate::identity::IdentityPublicKey;
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::{RemoteDevice, VerifiedDeviceList};
use crate::identity_records::fetched::FetchedAnswers;
use crate::identity_records::linking_bundle::temporary::TemporaryIdentity;
use crate::secret_payload::SecretPayload;
use crate::seed::Seed;
use crate::session::Session;
use crate::session::binding::SessionBinding;
use crate::session::first_message::{HeldSessions, ProvisionalSender, UnboundFirstMessage};
use crate::session::peer::SessionPeer;
use crate::session::seen_base_key::{SeenBaseKey, SeenBaseKeys};
use crate::session::send_ready::{R3Outcome, SendReadyConfirmation, agree};

/// The temporary device holds no session: every provisioning opens on an
/// empty record.
struct NoHeldSessions;

impl HeldSessions for NoHeldSessions {
    fn held_session(&self, _peer: &SessionPeer) -> Result<Option<&Session>, CryptoError> {
        Ok(None)
    }
}

/// The seen-base-key port of a temporary identity: the base keys of the
/// provisionings it bound, held in memory beside it.
///
/// The rule of this port (`session::seen_base_key`): a temporary identity is
/// made for one invitation, lives in memory only, receives one provisioning
/// and is wiped with its prekeys when the invitation ends (ADR 0025 §2.1,
/// §2.8.1). No replay can reach those prekeys after the identity is gone, so
/// the set of what it bound while it lived is the whole seen set; nothing is
/// stored. A provisioning that `bind` released is added here, and the same
/// provisioning opened again is refused.
#[derive(Default)]
pub(crate) struct ProvisioningSeenBaseKeys {
    bound: Mutex<Vec<SeenBaseKey>>,
}

impl ProvisioningSeenBaseKeys {
    /// Adds the base key of a provisioning that was bound.
    fn insert(&self, base_key: SeenBaseKey) -> Result<(), CryptoError> {
        self.bound
            .lock()
            .map_err(|_| CryptoError::Internal)?
            .push(base_key);
        Ok(())
    }
}

impl SeenBaseKeys for ProvisioningSeenBaseKeys {
    /// A poisoned lock is an error, never "not seen".
    fn contains(&self, base_key: &SeenBaseKey) -> Result<bool, CryptoError> {
        Ok(self
            .bound
            .lock()
            .map_err(|_| CryptoError::Internal)?
            .contains(base_key))
    }
}

/// A provisioning that libsignal decrypted with the temporary identity and
/// whose padding is canonical, but that is not bound to a device yet (ADR 0011
/// §2.6, decrypt-then-bind list, step 3; ADR 0025 §2.8.3 N1 and the size check of N2).
///
/// The frame is only lent ([`UnboundProvisioning::untrusted_frame`]) so the
/// sdk can parse it and verify the sender's records and read the binding;
/// nothing read through the loan is shown, stored or acted on except that
/// verification. The loan holds no seed byte: the seed slot lies outside the
/// frame. The plaintext leaves only through
/// [`UnboundProvisioning::bind`]; a dropped value wipes it. No `Debug`,
/// `Clone` or `Serialize`.
pub struct UnboundProvisioning<'a> {
    message: UnboundFirstMessage<'a>,
    frame: Range<usize>,
    seen_base_keys: &'a ProvisioningSeenBaseKeys,
}

impl<'a> UnboundProvisioning<'a> {
    /// Opens a framed provisioning (N1) on copies, with `identity`'s temporary
    /// identity key, device key and prekeys as the receiver, and checks the
    /// unpad floor (N2): the plaintext must be exactly
    /// [`PROVISIONING_PLAINTEXT_BYTES`](super::plaintext::PROVISIONING_PLAINTEXT_BYTES)
    /// in canonical padding.
    ///
    /// `sender_identity`, `sender_claim` and `sender_device_id` are the sender
    /// the envelope names: the claimed account is computed from the key and the
    /// claim, libsignal refuses a message whose identity key is not
    /// `sender_identity`, and `bind` confirms the claim against the verified
    /// initiator.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::Crypto`] with the errors of
    /// `UnboundFirstMessage::open` (the size cap before parsing, a malformed or
    /// non-session-starting message, a message to other prekeys, an
    /// untrusted identity, [`CryptoError::DuplicateMessage`] for a provisioning
    /// this identity already bound); [`ProvisioningError::WrongPlaintextSize`],
    /// [`ProvisioningError::UnknownPaddingVersion`],
    /// [`ProvisioningError::PaddingLengthOutOfRange`] or
    /// [`ProvisioningError::NonZeroPadding`] for a plaintext that is not the
    /// canonical 256 KiB padding.
    pub fn open(
        identity: &'a TemporaryIdentity,
        sender_identity: &IdentityPublicKey,
        sender_claim: &ClaimedPqKeyHash,
        sender_device_id: DeviceId,
        ciphertext: &[u8],
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ProvisioningError> {
        let sender = ProvisionalSender::unknown(sender_identity, sender_claim, sender_device_id);
        let message = UnboundFirstMessage::open(
            identity.receiver(),
            &sender,
            &NoHeldSessions,
            ciphertext,
            clock,
        )?;
        let frame = frame_range(message.untrusted_plaintext())?;
        Ok(Self {
            message,
            frame,
            seen_base_keys: identity.seen_base_keys(),
        })
    }

    /// The frame (first-message frame with the provisioning payload), lent for
    /// verification only: it is authenticated by libsignal but not yet bound
    /// to a device.
    #[must_use]
    pub fn untrusted_frame(&self) -> &[u8] {
        &self.message.untrusted_plaintext()[self.frame.clone()]
    }

    /// The identity key libsignal authenticated in the message: the sender's
    /// `IdentityDoc` must carry it, and the seed of the payload must derive it
    /// (N2, N5).
    #[must_use]
    pub const fn sender_identity_key(&self) -> &IdentityPublicKey {
        self.message.sender_identity_key()
    }

    /// Verifies the CB1 `binding` of the frame for `initiator`, the active
    /// holder of the claimed device id in the sender's verified `DeviceList`
    /// of the frame with the keys of the sender's verified `IdentityDoc`, with the temporary device as the responder (N2; V1 to
    /// V5), and only then releases the plaintext. The base key of the
    /// provisioning joins the identity's seen set, so the same provisioning
    /// opened again is refused.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::Binding`] with the errors of
    /// `UnboundFirstMessage::bind`: [`crate::session::binding::BindingError::DeviceMismatch`]
    /// when `initiator` is not the claimed sender,
    /// [`crate::session::binding::BindingError::Invalid`] when the binding does
    /// not verify (another responder, another base key, a forged signature);
    /// [`ProvisioningError::Crypto`] with [`CryptoError::Internal`] if the seen
    /// set cannot be written.
    pub fn bind(
        self,
        initiator: &SessionPeer,
        binding: &SessionBinding,
    ) -> Result<BoundProvisioning, ProvisioningError> {
        let sender_identity = *self.message.sender_identity_key();
        let bound = self.message.bind(initiator, binding)?;
        if let Some(base_key) = bound.fresh_state {
            self.seen_base_keys.insert(base_key)?;
        }
        Ok(BoundProvisioning {
            plaintext: bound.plaintext,
            frame: self.frame,
            session: bound.session,
            initiator: *initiator,
            sender_identity,
            replied: false,
        })
    }
}

/// A provisioning bound to the existing device that sent it (state `0x01`).
///
/// Holds the plaintext (with the seed and the private write keys), wiped on
/// drop, and the temporary session, which sends exactly one message: the reply
/// of ADR 0025 §2.8.4, after R3. No store, export, `Debug`, `Clone` or
/// `Serialize`; it is wiped with the other temporary values.
pub struct BoundProvisioning {
    plaintext: Zeroizing<Vec<u8>>,
    frame: Range<usize>,
    session: Session,
    initiator: SessionPeer,
    sender_identity: IdentityPublicKey,
    replied: bool,
}

impl BoundProvisioning {
    /// The provenance of the temporary session, for the tests of this module.
    #[cfg(test)]
    pub(super) const fn provenance_for_tests(
        &self,
    ) -> crate::session::provenance::SessionProvenance {
        self.session.provenance()
    }

    /// The 64 bytes of the seed slot, for the tests of this module.
    #[cfg(test)]
    pub(super) fn seed_slot_for_tests(&self) -> &[u8] {
        &self.plaintext[SEED_SLOT_START..]
    }

    /// The frame, bound: the sdk reads the payload from it (N3, N4) and keeps
    /// the grants in it until activation. It holds no seed byte: the seed is
    /// read by [`Self::take_seed`] only.
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.plaintext[self.frame.clone()]
    }

    /// The seed of the provisioning, read from its slot (ADR 0001 section
    /// 2.5.1; ADR 0025 section 2.8.3, N5): the 64 bytes are read strictly
    /// (no case folding, no separators), must be the seed of the account of
    /// the bound initiator (its `AccountId` covers the identity key libsignal
    /// authenticated and the ML-DSA key hash), and are wiped from the
    /// plaintext on every outcome. It mirrors `Seed::provision_into` on the
    /// existing device.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::SeedNotCanonical`] unless the slot holds 64
    /// canonical bytes (a second take reads zeros and fails the same way);
    /// [`ProvisioningError::SeedNotTheSenders`] for the seed of another
    /// account; [`ProvisioningError::Crypto`] if the account id cannot be
    /// derived.
    pub fn take_seed(&mut self) -> Result<Seed, ProvisioningError> {
        let slot = self
            .plaintext
            .get_mut(SEED_SLOT_START..)
            .ok_or(ProvisioningError::SeedNotCanonical)?;
        let parsed = Seed::from_provisioning(slot);
        slot.zeroize();
        let seed = parsed.map_err(|_| ProvisioningError::SeedNotCanonical)?;
        if seed.account_id()? != *self.initiator.device().account_id() {
            return Err(ProvisioningError::SeedNotTheSenders);
        }
        Ok(seed)
    }

    /// The existing device the binding verified for.
    #[must_use]
    pub const fn initiator(&self) -> &RemoteDevice {
        self.initiator.device()
    }

    /// The identity key libsignal authenticated in the message.
    #[must_use]
    pub const fn sender_identity_key(&self) -> &IdentityPublicKey {
        &self.sender_identity
    }

    /// Decides rule R3 for the initiator on every answer of one rotation
    /// (ADR 0025 section 9.7), against the `DeviceList` this provisioning
    /// carried and no stored state: `carried_bytes` must be bytes of the bound
    /// frame, verify under `keys`, and name the initiator as the active holder
    /// of its id. Only [`R3Outcome::Confirmed`] carries the confirmation that
    /// [`Self::seal_confirmed_reply`] spends.
    ///
    /// # Errors
    ///
    /// [`RecordError::WrongAccount`] when the answers, `keys` and the
    /// initiator are not one account (before any list is read);
    /// [`RecordError::InvalidJoinState`] when `carried_bytes` are not a window
    /// of the frame (before any signature) or the carried list does not name
    /// the initiator as the active holder of its id; the errors of
    /// `VerifiedDeviceList::verify` for the carried bytes and those of
    /// [`SendReadyConfirmation::decide_answers`].
    pub fn decide_reply(
        &self,
        answers: &FetchedAnswers,
        carried_bytes: &[u8],
        keys: &AccountKeys,
    ) -> Result<R3Outcome, RecordError> {
        let initiator = self.initiator.device();
        agree(&[
            answers.account_id(),
            keys.account_id(),
            initiator.account_id(),
        ])?;
        if !self.frame_holds(carried_bytes) {
            return Err(RecordError::InvalidJoinState);
        }
        let carried = VerifiedDeviceList::verify(carried_bytes, keys, None)?;
        if carried.active_device(initiator.device_id()) != Some(*initiator) {
            return Err(RecordError::InvalidJoinState);
        }
        let state = carried.reload_state(&carried)?;
        SendReadyConfirmation::decide_answers(
            answers,
            &carried,
            carried_bytes,
            &state,
            keys,
            &self.initiator,
        )
    }

    /// Encrypts `reply` as the one reply of kind "confirmed" on the temporary
    /// session (ADR 0025 section 9.7), after R3: `confirmation` is the one
    /// [`Self::decide_reply`] returned and is spent here.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::AlreadySealed`] after one reply;
    /// [`ProvisioningError::InitiatorNotActive`] when the confirmation is not
    /// the initiator's (nothing is encrypted, the session is not promoted);
    /// [`ProvisioningError::Crypto`] with the errors of `Session::encrypt`.
    pub fn seal_confirmed_reply(
        &mut self,
        confirmation: SendReadyConfirmation,
        reply: &SecretPayload,
    ) -> Result<Vec<u8>, ProvisioningError> {
        if self.replied {
            return Err(ProvisioningError::AlreadySealed);
        }
        self.session
            .confirm_send_ready(confirmation)
            .map_err(|_| ProvisioningError::InitiatorNotActive)?;
        self.seal(reply)
    }

    /// Encrypts `reply` as the one reply of kind "refused" (ADR 0025 section
    /// 9.7). It takes no list and runs no R3, because it hands over nothing:
    /// `reply` must be exactly the padded plaintext of the fixed
    /// [`REFUSED_REPLY_BODY`](super::REFUSED_REPLY_BODY), so this seal can never carry a key or a grant.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::AlreadySealed`] after one reply;
    /// [`ProvisioningError::NotTheRefusedReply`] for any other plaintext
    /// (nothing is encrypted, the session is not promoted);
    /// [`ProvisioningError::InitiatorNotActive`] when the session cannot be
    /// promoted; [`ProvisioningError::Crypto`] with the errors of
    /// `Session::encrypt`.
    pub fn seal_refused_reply(
        &mut self,
        reply: &SecretPayload,
    ) -> Result<Vec<u8>, ProvisioningError> {
        if self.replied {
            return Err(ProvisioningError::AlreadySealed);
        }
        if !is_the_refused_reply(reply) {
            return Err(ProvisioningError::NotTheRefusedReply);
        }
        // The one send of the `0x01` of `bind` without R3: the content check
        // above is what lets it go.
        self.session
            .promote_to_send_ready(&self.initiator)
            .map_err(|_| ProvisioningError::InitiatorNotActive)?;
        self.seal(reply)
    }

    /// Whether `bytes` are a window of the bound frame: the carried list is
    /// read from the frame by the sdk, and crypto cannot parse the frame, so it
    /// checks only that the bytes are really in it.
    fn frame_holds(&self, bytes: &[u8]) -> bool {
        !bytes.is_empty()
            && self
                .frame()
                .windows(bytes.len())
                .any(|window| window == bytes)
    }

    /// Encrypts `reply` on the session, which is send-ready by now, and ends
    /// the one reply.
    fn seal(&mut self, reply: &SecretPayload) -> Result<Vec<u8>, ProvisioningError> {
        let ciphertext = reply.encrypt(&mut self.session)?;
        self.replied = true;
        Ok(ciphertext)
    }
}

#[cfg(test)]
mod tests;
