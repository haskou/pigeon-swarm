// SPDX-License-Identifier: AGPL-3.0-only
//! The provisioning port over the SDK's [`AcceptedProvisioning`]: every question
//! the state machine asks of the accepted provisioning, answered here, so the
//! seed, the grants and the temporary session never cross into
//! `pigeon-new-device`.
//!
//! [`SdkProvisioning`] is a unit type that implements the port with every method
//! taking the provisioning by reference. It is not an `impl` on
//! [`AcceptedProvisioning`] itself: a trait impl on a public type is public, and
//! these ports are not part of the SDK's API. The finished reply blob is made
//! here too (the seal, then the clear header of ADR 0025 section 2.8.4, A1), and
//! so is the one lookup of the grant the reply goes to ([`initiator_grant`]).

use std::sync::Arc;

use pigeon_core::{
    envelope::{Envelope, TEMPORARY_SENDER_CLAIM},
    linking::payload::ReceivedCarriedGrant,
};
use pigeon_crypto::{
    clock::Clock,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey as CryptoDeviceAuthPublicKey,
    identity::IdentityPublicKey,
    identity_records::{
        device_list::{RemoteDevice, VerifiedDeviceList},
        fetched::FetchedAnswers,
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{temporary::TemporaryIdentity, verified::LINKING_DEVICE_ID},
    },
    session::send_ready::{R3Outcome, SendReadyConfirmation},
    write_grant::WriteGrant,
};
use pigeon_new_device::{AcceptRounds, LinkingError as PortError, ProvisioningPort, Round};

use super::error_map::port_error;
use crate::identifiers::DeviceAuthPublicKey;
use crate::linking::{
    AcceptedProvisioning, GrantSender, ProvisioningRounds, RoundOutcome,
    new_device_side::new_device::draft::{DeviceDrafter, HeldSeed, SdkDraft},
};

/// The provisioning port of the SDK: a unit type, so it holds nothing.
pub(in crate::linking::new_device_side::new_device) struct SdkProvisioning;

impl ProvisioningPort<AcceptedProvisioning, dyn DeviceDrafter + '_> for SdkProvisioning {
    type Draft = SdkDraft;
    type Seed<'a> = HeldSeed<'a>;
    type Grants = RegisteredGrants;

    fn seed_holder<'a>(&self, provisioning: &'a AcceptedProvisioning) -> HeldSeed<'a> {
        HeldSeed::new(provisioning)
    }

    fn carried_grant_count(&self, provisioning: &AcceptedProvisioning) -> usize {
        provisioning.grants().len()
    }

    fn initiator<'a>(&self, provisioning: &'a AcceptedProvisioning) -> &'a RemoteDevice {
        provisioning.initiator_crypto()
    }

    fn identity_doc<'a>(&self, provisioning: &'a AcceptedProvisioning) -> &'a VerifiedIdentityDoc {
        provisioning.identity_doc_crypto()
    }

    fn device_list<'a>(&self, provisioning: &'a AcceptedProvisioning) -> &'a VerifiedDeviceList {
        provisioning.device_list_crypto()
    }

    fn device_list_bytes<'a>(&self, provisioning: &'a AcceptedProvisioning) -> &'a [u8] {
        provisioning.device_list_bytes()
    }

    fn has_initiator_grant(&self, provisioning: &AcceptedProvisioning) -> bool {
        initiator_grant(provisioning).is_some()
    }

    fn decide_reply(
        &self,
        provisioning: &AcceptedProvisioning,
        answers: &FetchedAnswers,
    ) -> Result<R3Outcome, PortError> {
        provisioning
            .decide_reply(answers)
            .map_err(|error| port_error(error.into()))
    }

    fn seal_confirmed_reply(
        &self,
        provisioning: &mut AcceptedProvisioning,
        temporary_identity_key: &IdentityPublicKey,
        confirmation: SendReadyConfirmation,
        device_key: &CryptoDeviceAuthPublicKey,
        grants: &RegisteredGrants,
    ) -> Result<Vec<u8>, PortError> {
        let ciphertext = provisioning
            .seal_confirmed_reply(
                confirmation,
                &DeviceAuthPublicKey::from_crypto(*device_key),
                grants.as_slice(),
            )
            .map_err(|error| port_error(error.into()))?;
        reply_envelope(temporary_identity_key, ciphertext)
    }

    fn seal_refused_reply(
        &self,
        provisioning: &mut AcceptedProvisioning,
        temporary_identity_key: &IdentityPublicKey,
    ) -> Result<Vec<u8>, PortError> {
        let ciphertext = provisioning
            .seal_refused_reply()
            .map_err(|error| port_error(error.into()))?;
        reply_envelope(temporary_identity_key, ciphertext)
    }

    fn end_session(&self, provisioning: &mut AcceptedProvisioning) {
        provisioning.end_session();
    }
}

/// The grant the reply is put with: the one the provisioning carries for the
/// mailbox of the existing device that sent it, in the public network: the new
/// device is in no list yet, so it can enter no other one. The one lookup of that rule: the
/// check before the dial ([`SdkProvisioning::has_initiator_grant`]) and the put
/// (`ports::reply`) both call it.
pub(super) fn initiator_grant(
    provisioning: &AcceptedProvisioning,
) -> Option<&ReceivedCarriedGrant> {
    let sender = GrantSender::of_crypto_key(
        provisioning.account_id_crypto(),
        provisioning.initiator_crypto().key(),
    );
    provisioning
        .grants()
        .iter()
        .filter(|carried| carried.grant().network_id().is_public())
        .find(|carried| GrantSender::from_carried(carried.sender()) == sender)
}

/// The blob of the reply: the clear header names the temporary identity key,
/// the all-zero claim of a sender with no PQ key, and device 1 (ADR 0025
/// section 2.8.4, A1).
pub(in crate::linking::new_device_side::new_device) fn reply_envelope(
    temporary_identity_key: &IdentityPublicKey,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, PortError> {
    // Device 1 is always a valid id; the error arm is unreachable but typed.
    let sender_device =
        DeviceId::new(LINKING_DEVICE_ID).map_err(|_| PortError::NewDeviceOutOfOrder)?;
    Ok(Envelope {
        sender_identity: *temporary_identity_key,
        sender_claim: TEMPORARY_SENDER_CLAIM,
        sender_device,
        ciphertext,
    }
    .encode())
}

/// The write grants of the mailboxes the reply registered, as the registrar
/// made them, handed to the sealing of the reply and read by nothing else. They
/// hold private write keys, so no `Clone`, `Debug` or `Display`.
pub(in crate::linking::new_device_side::new_device) struct RegisteredGrants(Vec<WriteGrant>);

impl RegisteredGrants {
    /// Holds `grants`, one per network in the order of the networks.
    pub(in crate::linking::new_device_side::new_device) const fn new(
        grants: Vec<WriteGrant>,
    ) -> Self {
        Self(grants)
    }

    /// The grants, for the sealing of the confirmed reply.
    fn as_slice(&self) -> &[WriteGrant] {
        &self.0
    }

    /// How many grants are held (a test reads it).
    #[cfg(test)]
    pub(in crate::linking::new_device_side::new_device) fn len(&self) -> usize {
        self.0.len()
    }
}

/// The rounds of one invitation over the SDK's [`ProvisioningRounds`] (N1 to
/// N6). It holds the first accepted provisioning until a round ends, so it is a
/// secret holder: no `Clone`, `Debug` or `Display`.
#[derive(Default)]
pub(in crate::linking::new_device_side::new_device) struct SdkRounds(ProvisioningRounds);

impl AcceptRounds<AcceptedProvisioning> for SdkRounds {
    fn add_round(
        &mut self,
        identity: &TemporaryIdentity,
        clock: &Arc<dyn Clock>,
        blobs: &[Vec<u8>],
        full: bool,
    ) -> Result<Round<AcceptedProvisioning>, PortError> {
        let outcome = self
            .0
            .add_round(identity, clock, blobs, full)
            .map_err(port_error)?;
        Ok(match outcome {
            RoundOutcome::Waiting => Round::Waiting,
            RoundOutcome::Accepted(provisioning) => Round::Accepted(provisioning),
            RoundOutcome::AnotherDeviceAnswered => Round::AnotherDeviceAnswered,
        })
    }
}

#[cfg(test)]
mod tests;
