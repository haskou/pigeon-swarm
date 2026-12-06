// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's side of the provisioning (ADR 0025 §2.8.1 and §2.8.4):
//! a session started from a verified linking target only, one sealed
//! provisioning and one accepted reply.

use std::sync::Arc;

use zeroize::Zeroizing;

use super::error::ProvisioningError;
use super::plaintext::ProvisioningPlaintext;
use crate::address::{protocol_address, temporary_device_address};
use crate::clock::Clock;
use crate::device::DeviceId;
use crate::device_auth::DeviceAuthKey;
use crate::identity::IdentityPrivateKey;
use crate::identity_records::AccountKeys;
use crate::identity_records::device_list::VerifiedDeviceList;
use crate::identity_records::linking_bundle::target::VerifiedLinkingTarget;
use crate::registration_id::RegistrationId;
use crate::session::Session;
use crate::session::binding::{Initiation, PartyId, PendingBinding, Responder, SessionBinding};
use crate::session::peer::own_account;
use crate::session::provenance::Provenance;

/// Where a provisioning session is in its one exchange.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Exchange {
    /// Started; the provisioning is not sealed yet.
    Started,
    /// The provisioning is sealed; the reply is awaited.
    Sealed,
    /// The one reply was accepted; nothing more is sent or accepted.
    Answered,
}

/// The temporary session of an existing device with the temporary device of a
/// linking invitation (state `0x02`, ADR 0025 §2.8.1).
///
/// It seals exactly one message, the provisioning, and accepts exactly one
/// `SignalMessage`, the reply. It has no plain `encrypt`, no store and no
/// export: it is held in memory inside the pending-linking state (§2.8.4) and
/// wiped with it. Holds libsignal session state, which libsignal does not wipe
/// on drop (ADR 0001 section 3, residual risk). No `Debug`, `Clone` or
/// `Serialize`.
pub struct ProvisioningSession {
    session: Session,
    exchange: Exchange,
}

impl ProvisioningSession {
    /// Starts the session from `target` (PQXDH without a one-time prekey).
    ///
    /// `target` is the only way to name the temporary device: it is built
    /// only from a `VerifiedLinkingBundle`, so the bundle's three signature
    /// checks passed on the bytes the session starts from. `own` is the
    /// account identity, `own_keys` the account's keys (`RecordSigner::new`
    /// over the own seed pair), `own_device_id` this device and
    /// `registration_id` its own (spec §3.2). The session is device-bound to
    /// the target's temporary id and device key, trusts only the target's
    /// verified temporary identity key, and remembers the target as the
    /// responder of the CB1 binding (ADR 0025 §2.8.1, amending ADR 0011 §2.6
    /// rule I1).
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::Crypto`] with [`crate::error::CryptoError::InvalidBundle`]
    /// if libsignal refuses the bundle, which a verified target never causes,
    /// [`crate::error::CryptoError::UnpairedIdentityKeys`] if `own_keys` are not
    /// the keys of `own`, or [`crate::error::CryptoError::Internal`].
    pub fn start(
        own: &IdentityPrivateKey,
        own_keys: &AccountKeys,
        own_device_id: DeviceId,
        registration_id: RegistrationId,
        target: &VerifiedLinkingTarget,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ProvisioningError> {
        let own_account = own_account(own, own_keys)?;
        let remote_address = temporary_device_address(
            target.temporary_id(),
            target.device_key(),
            target.device_id(),
        )?;
        let mut session = Session::initiate_at(
            own,
            registration_id,
            protocol_address(&own_account, own_device_id)?,
            remote_address,
            target.public_bundle(),
            clock,
        )?;
        session.initiation = Some(Initiation {
            responder: Responder::from(target),
            own_account,
            own_device: own_device_id,
        });
        session.provenance = Provenance::started_from_linking_target(target);
        Ok(Self {
            session,
            exchange: Exchange::Started,
        })
    }

    /// The provenance of the session, for the tests of this module.
    #[cfg(test)]
    pub(super) const fn provenance_for_tests(
        &self,
    ) -> crate::session::provenance::SessionProvenance {
        self.session.provenance()
    }

    /// Step one of the binding (CB1 rules I1, I2, I4): signs the binding for
    /// the provisioning, with `device_key` as this device's key, which must be
    /// the active holder of its id in `own_devices`.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::AlreadySealed`] once the provisioning was sealed;
    /// [`ProvisioningError::Binding`] with the errors of
    /// `Session::session_binding` (a stale start, an inactive own device).
    pub fn bind(
        &mut self,
        device_key: &DeviceAuthKey,
        own_devices: &VerifiedDeviceList,
    ) -> Result<PendingProvisioning<'_>, ProvisioningError> {
        if self.exchange != Exchange::Started {
            return Err(ProvisioningError::AlreadySealed);
        }
        let pending = self.session.session_binding(device_key, own_devices)?;
        Ok(PendingProvisioning {
            pending,
            exchange: &mut self.exchange,
        })
    }

    /// Opens the reply of the new device (ADR 0025 §2.8.4, A2): a
    /// `SignalMessage` that decrypts on this session's state. The plaintext
    /// comes back wiped on drop. A `PreKeySignalMessage` is refused before
    /// anything is decrypted, and a message that fails leaves the session as it
    /// was, so the wait goes on.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::NotSealed`] before the provisioning was sealed;
    /// [`ProvisioningError::AlreadyAnswered`] after one reply was accepted;
    /// [`ProvisioningError::Crypto`] with the errors of `Session::decrypt`,
    /// [`crate::error::CryptoError::BindingRequired`] for a
    /// `PreKeySignalMessage`.
    pub fn open_reply(
        &mut self,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, ProvisioningError> {
        match self.exchange {
            Exchange::Started => return Err(ProvisioningError::NotSealed),
            Exchange::Answered => return Err(ProvisioningError::AlreadyAnswered),
            Exchange::Sealed => {}
        }
        let plaintext = self.session.decrypt(ciphertext)?;
        self.exchange = Exchange::Answered;
        Ok(plaintext)
    }
}

/// Step one done: the binding for the frame, and the hold on the session until
/// [`PendingProvisioning::seal`] (or a drop, which changes nothing).
pub struct PendingProvisioning<'a> {
    pending: PendingBinding<'a>,
    exchange: &'a mut Exchange,
}

impl PendingProvisioning<'_> {
    /// The CB1 binding to write into the frame (ADR 0011 §2.6, S3).
    #[must_use]
    pub const fn binding(&self) -> &SessionBinding {
        self.pending.binding()
    }

    /// Step two (I3, I4): pads `plaintext` to the full 256 KiB size and seals
    /// it as the one provisioning of this session. Returns the framed
    /// ciphertext.
    ///
    /// # Errors
    ///
    /// [`ProvisioningError::FrameLengthMismatch`] if the frame is shorter than
    /// declared (nothing is sealed); [`ProvisioningError::Binding`] with the
    /// errors of `PendingBinding::seal` (the session is unchanged then).
    pub fn seal(self, plaintext: ProvisioningPlaintext) -> Result<Vec<u8>, ProvisioningError> {
        let padded = plaintext.into_padded()?;
        let ciphertext = padded.seal_first_message(self.pending)?;
        *self.exchange = Exchange::Sealed;
        Ok(ciphertext)
    }
}

impl From<&VerifiedLinkingTarget> for Responder {
    fn from(target: &VerifiedLinkingTarget) -> Self {
        Self {
            party: PartyId::LinkingTemporary(*target.temporary_id()),
            device_id: target.device_id(),
            key: *target.device_key(),
        }
    }
}

#[cfg(test)]
impl ProvisioningSession {
    /// The session, for the tests that seal crafted plaintexts or redirect the
    /// binding.
    pub(super) const fn session_for_tests(&mut self) -> &mut Session {
        &mut self.session
    }

    /// Marks the provisioning as sealed, for the tests that seal through
    /// [`ProvisioningSession::session_for_tests`].
    pub(super) fn mark_sealed_for_tests(&mut self) {
        self.exchange = Exchange::Sealed;
    }
}
