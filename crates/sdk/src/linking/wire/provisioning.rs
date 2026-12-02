// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device builds and seals the provisioning (ADR 0025 section
//! 2.8.1 and 2.8.2; step E9 up to the wire).
//!
//! The padded plaintext is one `SecretPayload` (the `ProvisioningPlaintext`):
//! the padding header, the first-message frame of ADR 0011 section 2.6
//! (version, the CB1 binding, the sender's `IdentityDoc` and `DeviceList`) and
//! the payload of [`super::payload`], which carries the grants and the accepted
//! correspondents of the existing device. The seed and the private write keys enter
//! it through the `pigeon-crypto` exits and leave it only encrypted by the
//! libsignal session of a `VerifiedLinkingTarget`. The frame is written here
//! field by field because `pigeon_core::frame::encode` returns a plain `Vec`,
//! which a secret must never pass through; a test reads the result back with
//! `pigeon_core::frame::FrameLayout` so the two layouts cannot drift apart.

use std::sync::Arc;

use pigeon_core::{
    envelope::Envelope,
    frame::{FRAME_OVERHEAD_BYTES, FRAME_VERSION},
};
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, claim::ClaimedPqKeyHash},
    clock::Clock,
    device_auth::DeviceAuthKey,
    error::CryptoError,
    identity_records::{
        device_list::VerifiedDeviceList,
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::{target::VerifiedLinkingTarget, temporary::LINKING_NONCE_BYTES},
    },
    session::linking::{
        initiator::ProvisioningSession,
        plaintext::{MAX_PROVISIONING_FRAME_BYTES, ProvisioningPlaintext},
    },
};
use pigeon_proto::identity_records::{MAX_RECORD_BYTES, NetworkId};

use crate::device_account::DeviceAccount;

use super::{
    LinkingError, SendError,
    grants::{GrantPlan, entry_room, plan_grants_listed},
    payload::{
        CORRESPONDENT_COUNT_BYTES, CarriedGrant, GrantSender, PAYLOAD_HEADER_BYTES, write_payload,
    },
};

/// What the existing device sends from: its account and the records it
/// signed. Borrowed, so the caller keeps the owner of every secret.
#[expect(
    clippy::exhaustive_structs,
    reason = "the borrowed inputs of the provisioning of a device, built by the caller field by field"
)]
pub struct OwnDevice<'a> {
    /// The account of this device. The provisioning reads the seed, the
    /// device id and the registration id from it: the seed is borrowed from
    /// the account and written straight into the sealed
    /// plaintext, never copied, parsed again or held here (ADR 0001 section
    /// 2.5, exit A1; ADR 0025 section 2.8.2). Taking all three from one
    /// account also rules out a device id or registration id of another
    /// account next to this seed.
    pub account: &'a DeviceAccount,
    /// This device's authentication key, which signs the CB1 binding.
    pub device_key: &'a DeviceAuthKey,
    /// The signed `IdentityDoc` bytes, as published.
    pub identity_doc: &'a [u8],
    /// The signed `DeviceList` bytes, as published.
    pub device_list: &'a [u8],
    /// The same `DeviceList` verified: CB1 rule I2 checks this device is active.
    pub verified_device_list: &'a VerifiedDeviceList,
}

impl OwnDevice<'_> {
    /// The sender address of this device's own grants in the payload (ADR
    /// 0025 section 2.8.2: the existing device's own write grants are entries
    /// whose sender is itself): the account's `AccountId` and the
    /// `pigeon-crypto` hash of this device's canonical public key, computed
    /// from the keys held, never read back from stored text.
    ///
    /// # Errors
    ///
    /// [`LinkingError::Crypto`] if a key of the account or the device cannot
    /// be derived, which an honest key never causes.
    pub fn grant_sender(&self) -> Result<GrantSender, LinkingError> {
        Ok(GrantSender::of_crypto_key(
            &self.account.account().account_id()?,
            &self.device_key.public_key()?,
        ))
    }
}

/// A sealed provisioning and what stays on the device.
pub(in crate::linking) struct Sealed {
    /// The blob for `PutIntro`: an envelope around the ciphertext.
    pub(in crate::linking) blob: Vec<u8>,
    /// The session, to read the reply on (state `0x02`, one message sent).
    pub(in crate::linking) session: ProvisioningSession,
    /// The grants that did not fit, in order, for the overflow batches after
    /// step 4 (ADR 0025 section 2.8.6).
    pub(in crate::linking) overflow: Vec<CarriedGrant>,
    /// How many grants the message carries.
    pub(in crate::linking) in_message: usize,
    /// How many grants the provisioning hands over, all together (those of
    /// the networks the `IdentityDoc` lists).
    pub(in crate::linking) total: u32,
    /// How many accepted correspondents the message carries.
    pub(in crate::linking) correspondents_in_message: usize,
    /// How many of the candidates the plan left out for want of room.
    pub(in crate::linking) correspondents_left_out: usize,
}

/// Builds the plaintext and seals it to `target`.
///
/// `correspondents` are the accounts the device accepted (the caller reads them
/// from the profile); the plan carries the longest ascending prefix that fits
/// after the own grants (ADR 0025 section 2.8.2, "Room").
///
/// Only the grants for a network the own `IdentityDoc` lists are carried
/// (ADR 0025 section 2.8.2): the new device refuses a grant for any other
/// network (N2), and the store keeps the grants of networks the account left.
pub(in crate::linking) fn seal_provisioning(
    own: &OwnDevice<'_>,
    target: &VerifiedLinkingTarget,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; ACCOUNT_ID_LEN]>,
    clock: Arc<dyn Clock>,
) -> Result<Sealed, SendError> {
    check_own_record_sizes(own)?;
    let listing = VerifiedIdentityDoc::verify(
        own.identity_doc,
        &own.account.account().account_id()?,
        None,
        None,
    )
    .map_err(|_| SendError::OwnRecordUnusable)?;
    seal_for_networks(
        own,
        target,
        nonce,
        grants,
        correspondents,
        clock,
        listing.network_ids(),
    )
}

/// An own record that is empty or larger than a record may be cannot be in a
/// frame.
fn check_own_record_sizes(own: &OwnDevice<'_>) -> Result<(), SendError> {
    for record in [own.identity_doc, own.device_list] {
        if record.is_empty() || record.len() > MAX_RECORD_BYTES {
            return Err(SendError::OwnRecordUnusable);
        }
    }
    Ok(())
}

/// Seals for the networks `listed`, which the caller took from the own
/// `IdentityDoc`.
fn seal_for_networks(
    own: &OwnDevice<'_>,
    target: &VerifiedLinkingTarget,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; ACCOUNT_ID_LEN]>,
    clock: Arc<dyn Clock>,
    listed: &[NetworkId],
) -> Result<Sealed, SendError> {
    check_own_record_sizes(own)?;
    let identity = own.account.identity()?;
    // The account's own keys, from its seed: the session's own
    // account and the claim of the header both come from them.
    let own_keys = own
        .account
        .account()
        .keys()
        .map_err(|_| CryptoError::Internal)?;
    let mut session = ProvisioningSession::start(
        &identity,
        own_keys,
        own.account.crypto_device_id(),
        own.account.registration_id().to_crypto(),
        target,
        clock,
    )?;
    let fixed = FRAME_OVERHEAD_BYTES + own.identity_doc.len() + own.device_list.len();
    let plan = plan_grants_listed(
        grants,
        correspondents,
        &own.grant_sender()?,
        entry_room(MAX_PROVISIONING_FRAME_BYTES, fixed),
        listed,
    )?;
    let frame_length = fixed + payload_length(&plan);
    let pending = session.bind(own.device_key, own.verified_device_list)?;
    let mut plaintext = ProvisioningPlaintext::new(frame_length)?;
    plaintext.extend_from_slice(&[FRAME_VERSION])?;
    plaintext.extend_from_slice(pending.binding().as_bytes())?;
    for record in [own.identity_doc, own.device_list] {
        // Checked above: at most `MAX_RECORD_BYTES`, so it fits four bytes.
        let length = u32::try_from(record.len()).map_err(|_| SendError::OwnRecordUnusable)?;
        plaintext.extend_from_slice(&length.to_be_bytes())?;
        plaintext.extend_from_slice(record)?;
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "reviewed site (ADR 0001 section 2.5 exit A1, ADR 0025 section 2.8.2): the one read of the seed of the existing device, borrowed and written straight into the sealed plaintext"
    )]
    let seed = own.account.seed();
    write_payload(
        &mut plaintext,
        seed,
        nonce,
        plan.total,
        &plan.in_message,
        &plan.correspondents,
    )?;
    let ciphertext = pending.seal(plaintext)?;
    let envelope = Envelope {
        sender_identity: *own_keys.identity_public_key(),
        sender_claim: ClaimedPqKeyHash::from_bytes(*own_keys.pq_key_hash().as_bytes()),
        sender_device: own.account.crypto_device_id(),
        ciphertext,
    };
    Ok(Sealed {
        blob: envelope.encode(),
        session,
        in_message: plan.in_message.len(),
        total: plan.total,
        overflow: plan.overflow,
        correspondents_in_message: plan.correspondents.len(),
        correspondents_left_out: plan.correspondents_not_carried,
    })
}

/// As [`seal_provisioning`], for the networks `listed` whatever the own
/// `IdentityDoc` lists and without checking that record. It exists so a test
/// can seal what a sender that skips the filter or signs another record would
/// send, to show the new device refuses it (N2); the product never calls it.
#[cfg(test)]
pub(super) fn seal_for_networks_unchecked(
    own: &OwnDevice<'_>,
    target: &VerifiedLinkingTarget,
    nonce: &[u8; LINKING_NONCE_BYTES],
    grants: Vec<CarriedGrant>,
    correspondents: Vec<[u8; ACCOUNT_ID_LEN]>,
    clock: Arc<dyn Clock>,
    listed: &[NetworkId],
) -> Result<Sealed, SendError> {
    seal_for_networks(own, target, nonce, grants, correspondents, clock, listed)
}

/// The bytes of the payload of `plan`: the header, the grant entries, the
/// correspondent count and the correspondents.
fn payload_length(plan: &GrantPlan) -> usize {
    PAYLOAD_HEADER_BYTES
        + plan
            .in_message
            .iter()
            .map(CarriedGrant::entry_len)
            .sum::<usize>()
        + CORRESPONDENT_COUNT_BYTES
        + plan.correspondents.len() * ACCOUNT_ID_LEN
}

#[cfg(test)]
mod tests;
