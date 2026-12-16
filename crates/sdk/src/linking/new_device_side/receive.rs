// SPDX-License-Identifier: AGPL-3.0-only
//! The checks N1 to N6 of the new device on the blobs its invitation returned (ADR 0025 section
//! 2.8.3).
//!
//! [`judge_blob`] runs N1 to N5 on one blob and lets nothing it read out before every check passed:
//! N1 the envelope decodes and libsignal opens the first message for the temporary identity; N2 the
//! frame verifies (`IdentityDoc` of the claimed account, `DeviceList` listing the sender, CB1
//! binding; only then is the plaintext released); N3 the strict payload reader; N4 the invitation
//! nonce; N5 the seed is taken from its slot by `pigeon-crypto`, which checks that it is canonical
//! and the seed of the sender's account.
//!
//! [`ProvisioningRounds`] is N6 over everything the invitation read: failing blobs are dropped; two
//! blobs that pass for two accounts, in one round or two, end the invitation and accept neither,
//! whichever came first; a provisioning is accepted only at the end of a round that processed every
//! blob (a hostile node, or a second device racing the first). The seed stays in the
//! [`AcceptedProvisioning`], wiped on drop.

use std::{marker::PhantomData, sync::Arc};

use crate::identifiers::{
    AccountId as SdkAccountId, RemoteDevice as SdkRemoteDevice,
    VerifiedDeviceList as SdkVerifiedDeviceList, VerifiedIdentityDoc as SdkVerifiedIdentityDoc,
};
use pigeon_core::{
    envelope::{Envelope, EnvelopeError},
    frame::{self, FrameError, FrameLayout},
    linking::payload::{CarriedAccounts, ReceivedCarriedGrant, parse_payload},
};
use pigeon_crypto::{
    account::{ACCOUNT_ID_LEN, AccountId},
    clock::Clock,
    error::{CryptoError, RecordError},
    identity_records::{
        device_list::{RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
        linking_bundle::temporary::TemporaryIdentity,
    },
    seed::Seed,
    session::{
        linking::{
            error::ProvisioningError,
            responder::{BoundProvisioning, UnboundProvisioning},
        },
        peer::SessionPeer,
    },
};

#[cfg(test)]
pub(in crate::linking) use self::seal::SealReplyError;
use crate::linking::LinkingError;
use crate::linking::payload::{PayloadError, payload_error};
use crate::profile::devices::grants::gate::network_listed;

/// The rule of N1 to N5 that refused a blob. No variant carries a key, a seed
/// byte or a blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum BlobRefusal {
    /// N1: the bytes are no envelope.
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    /// N1 and N2: libsignal did not open the first message, the plaintext is
    /// not the 256 KiB canonical padding, or the CB1 binding did not verify.
    #[error(transparent)]
    Open(#[from] ProvisioningError),
    /// N2: the frame is malformed.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// N2: the `IdentityDoc` is not a valid one of the sender's account.
    #[error("the identity document of the provisioning does not verify")]
    IdentityDoc(#[source] RecordError),
    /// N2: the `DeviceList` does not verify under the sender's keys.
    #[error("the device list of the provisioning does not verify")]
    DeviceList(#[source] RecordError),
    /// N2: the sender's device is not the active holder of its id in the list.
    #[error("the sender is not an active device of its own list")]
    SenderNotActive,
    /// N3: the payload breaks the strict reader.
    #[error(transparent)]
    Payload(PayloadError),
    /// N2: a grant names a network the frame's `IdentityDoc` does not list
    /// (ADR 0025 section 2.8.3, table row 3).
    #[error("a grant of the provisioning names a network outside its identity document")]
    GrantNetworkNotInIdentityDoc,
    /// N4: the payload does not carry the nonce of this invitation.
    #[error("the provisioning does not carry the nonce of this invitation")]
    Nonce,
    /// N5: the seed is not the canonical 64 characters.
    #[error("the provisioning seed is not canonical")]
    Seed,
    /// N5: the seed derives another identity key or account than the sender's.
    #[error("the provisioning seed is not the sender's")]
    SeedNotTheSenders,
    /// The key derivation of N5 failed.
    #[error(transparent)]
    Derivation(#[from] DerivationFailed),
}

/// A key derivation failed while a blob was checked (no input is named).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a key could not be derived while checking the provisioning")]
pub(crate) struct DerivationFailed;

impl From<CryptoError> for DerivationFailed {
    fn from(_: CryptoError) -> Self {
        Self
    }
}

/// A provisioning that passed N1 to N5. It owns the decrypted plaintext (the
/// seed and the private write keys), wiped on drop; no `Clone`, `Debug` or
/// `Display`.
pub struct AcceptedProvisioning {
    /// The temporary session; `None` once the one reply was sealed or the
    /// linking ended (ADR 0025 section 2.8.3: the session is wiped after the
    /// reply).
    bound: Option<BoundProvisioning>,
    initiator: RemoteDevice,
    account_id: AccountId,
    seed: Seed,
    grants: Vec<ReceivedCarriedGrant>,
    correspondents: CarriedAccounts,
    total_grants: u32,
    identity_doc_bytes: Vec<u8>,
    device_list_bytes: Vec<u8>,
    identity_doc: VerifiedIdentityDoc,
    device_list: VerifiedDeviceList,
}

/// The permit of the one put a new device makes before it is a device of the
/// account: its linking reply (ADR 0025 section 2.8.4). It has no profile and
/// no observed set yet, so it has no [`SendPermit`](crate::port::SendPermit);
/// this permit stands in for it, made only from the [`AcceptedProvisioning`] that passed N1 to N5.
/// Only `OutboundNode::put` takes it, through `PutPermit`; the sends of an existing device take a
/// `SendPermit` only.
pub struct PreActivationPermit<'a> {
    /// Ties the permit to the borrow of the provisioning the reply answers;
    /// private, so the value is made only by [`PreActivationPermit::for_reply`].
    /// Not a reference to the provisioning itself: the futures of the ports
    /// that hold the permit must stay `Send`.
    provisioning: PhantomData<&'a ()>,
}

impl<'a> PreActivationPermit<'a> {
    /// The permit of the reply to `provisioning`. Visible in `crate::linking`
    /// only, where the one reply of a new device is put.
    #[must_use]
    pub(super) const fn for_reply(_provisioning: &'a AcceptedProvisioning) -> Self {
        Self {
            provisioning: PhantomData,
        }
    }
}

impl AcceptedProvisioning {
    /// The account the provisioning is for (the sender's, which the seed
    /// derives).
    #[must_use]
    pub(crate) const fn account_id_crypto(&self) -> &AccountId {
        &self.account_id
    }

    /// The account the provisioning is for (the sender's, which the seed
    /// derives).
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(self.account_id)
    }

    /// The seed of the account. It leaves through the one exit of ADR 0001
    /// section 2.5, the derivation of the device's keys, and that runs inside
    /// this crate: a front end never holds it (spec section 3.2).
    #[must_use]
    pub(crate) const fn seed(&self) -> &Seed {
        &self.seed
    }

    /// The existing device that sent it, as the verified list names it.
    #[must_use]
    pub(crate) const fn initiator_crypto(&self) -> &RemoteDevice {
        &self.initiator
    }

    /// The existing device that sent it, as the verified list names it.
    #[must_use]
    pub const fn initiator(&self) -> SdkRemoteDevice {
        SdkRemoteDevice::from_crypto(self.initiator)
    }

    /// The grants this message carries, in the payload's order.
    #[must_use]
    pub(crate) fn grants(&self) -> &[ReceivedCarriedGrant] {
        &self.grants
    }

    /// The accounts the existing device had accepted as correspondents, in
    /// the payload's strictly ascending order (N3: canonical, never this
    /// account's own). The activation stores them with the grants; they are
    /// the user's contact graph, so they are neither shown nor logged.
    #[must_use]
    pub fn correspondents(&self) -> &[[u8; ACCOUNT_ID_LEN]] {
        &self.correspondents
    }

    /// Every grant the account held when the provisioning was sent. The ones
    /// that did not fit follow as ordinary messages (ADR 0021 section 2.7).
    #[must_use]
    pub const fn total_grants(&self) -> u32 {
        self.total_grants
    }

    /// The `IdentityDoc` as the sender signed it.
    #[must_use]
    pub fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The `DeviceList` as the sender signed it.
    #[must_use]
    pub fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
    }

    /// The verified `IdentityDoc`.
    #[must_use]
    pub(crate) const fn identity_doc_crypto(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The verified `IdentityDoc`.
    #[must_use]
    pub fn identity_doc(&self) -> SdkVerifiedIdentityDoc {
        SdkVerifiedIdentityDoc::from_crypto(self.identity_doc.clone())
    }

    /// The verified `DeviceList`.
    #[must_use]
    pub(crate) const fn device_list_crypto(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The verified `DeviceList`.
    #[must_use]
    pub fn device_list(&self) -> SdkVerifiedDeviceList {
        SdkVerifiedDeviceList::from_crypto(self.device_list.clone())
    }

    /// Wipes the temporary session and the plaintext it holds. The seed and
    /// the grants stay until the value drops.
    pub(super) fn end_session(&mut self) {
        self.bound = None;
    }
}

/// Runs N1 to N5 on one blob.
///
/// # Errors
///
/// The [`BlobRefusal`] of the first rule the blob breaks.
pub(crate) fn judge_blob(
    identity: &TemporaryIdentity,
    clock: &Arc<dyn Clock>,
    blob: &[u8],
) -> Result<AcceptedProvisioning, BlobRefusal> {
    let envelope = Envelope::decode(blob)?;
    let account_id = envelope
        .sender_claim
        .claimed_account(&envelope.sender_identity);
    let unbound = UnboundProvisioning::open(
        identity,
        &envelope.sender_identity,
        &envelope.sender_claim,
        envelope.sender_device,
        &envelope.ciphertext,
        Arc::clone(clock),
    )?;
    let layout = FrameLayout::locate(unbound.untrusted_frame())?;
    let identity_doc = VerifiedIdentityDoc::verify(
        layout.identity_doc(unbound.untrusted_frame()),
        &account_id,
        None,
        None,
    )
    .map_err(BlobRefusal::IdentityDoc)?;
    let device_list = VerifiedDeviceList::verify(
        layout.device_list(unbound.untrusted_frame()),
        identity_doc.keys(),
        None,
    )
    .map_err(BlobRefusal::DeviceList)?;
    let initiator = device_list
        .active_device(envelope.sender_device)
        .ok_or(BlobRefusal::SenderNotActive)?;
    let peer =
        SessionPeer::new(identity_doc.keys(), &initiator).map_err(ProvisioningError::from)?;
    let binding = frame::binding(unbound.untrusted_frame()).map_err(ProvisioningError::from)?;
    let mut bound = unbound.bind(&peer, &binding)?;
    let read = read_payload(identity, &mut bound, &layout, &account_id, &identity_doc)?;
    let identity_doc_bytes = layout.identity_doc(bound.frame()).to_vec();
    let device_list_bytes = layout.device_list(bound.frame()).to_vec();
    Ok(AcceptedProvisioning {
        initiator: *bound.initiator(),
        bound: Some(bound),
        identity_doc_bytes,
        device_list_bytes,
        account_id,
        seed: read.seed,
        grants: read.grants,
        correspondents: read.correspondents,
        total_grants: read.total_grants,
        identity_doc,
        device_list,
    })
}

/// What N3 to N5 read out of a bound payload.
struct PayloadRead {
    seed: Seed,
    grants: Vec<ReceivedCarriedGrant>,
    correspondents: CarriedAccounts,
    total_grants: u32,
}

/// N3 to N5 on the payload of a bound frame.
fn read_payload(
    identity: &TemporaryIdentity,
    bound: &mut BoundProvisioning,
    layout: &FrameLayout,
    account_id: &AccountId,
    identity_doc: &VerifiedIdentityDoc,
) -> Result<PayloadRead, BlobRefusal> {
    let mut payload = parse_payload(layout.payload(bound.frame()), account_id)
        .map_err(|error| BlobRefusal::Payload(payload_error(error)))?;
    if payload
        .grants()
        .iter()
        .any(|carried| !network_listed(identity_doc.network_ids(), carried.grant().network_id()))
    {
        return Err(BlobRefusal::GrantNetworkNotInIdentityDoc);
    }
    if !identity.nonce_matches(payload.nonce()) {
        return Err(BlobRefusal::Nonce);
    }
    let total_grants = payload.total_grant_count();
    let correspondents = payload.take_correspondents();
    let grants = payload.into_grants();
    // N5 runs in `pigeon-crypto`: the seed is read from its slot, canonical and
    // the seed of the account the binding verified for the sender.
    let seed = bound.take_seed().map_err(seed_refusal)?;
    Ok(PayloadRead {
        seed,
        grants,
        correspondents,
        total_grants,
    })
}

/// The refusal of N5 for what `BoundProvisioning::take_seed` returned.
fn seed_refusal(error: ProvisioningError) -> BlobRefusal {
    match error {
        ProvisioningError::SeedNotCanonical => BlobRefusal::Seed,
        ProvisioningError::SeedNotTheSenders => BlobRefusal::SeedNotTheSenders,
        ProvisioningError::Crypto(_) => BlobRefusal::Derivation(DerivationFailed),
        other => BlobRefusal::Open(other),
    }
}

/// What one read round decided for the invitation (N6).
pub(crate) enum RoundOutcome {
    /// No provisioning can be accepted yet: no blob passed, or the answer was
    /// full and more blobs follow.
    Waiting,
    /// Every blob since the invitation began that passed N1 to N5 names this
    /// one account, and the last answer was not full.
    Accepted(Box<AcceptedProvisioning>),
    /// Blobs of two different accounts passed N1 to N5: the invitation ends and
    /// accepts neither.
    AnotherDeviceAnswered,
}

/// N6 over every read round of one invitation.
///
/// It keeps the first provisioning that passed N1 to N5 until the end of a
/// round that processed every blob, so a second account in a later round is
/// still seen. Once it decided `Accepted` or `AnotherDeviceAnswered` it is
/// over and refuses further rounds.
#[derive(Default)]
pub(crate) struct ProvisioningRounds {
    first: Option<AcceptedProvisioning>,
    over: bool,
}

impl ProvisioningRounds {
    /// Adds the blobs of one read round. `full` says the node may have left
    /// blobs out of the answer (it held the maximum number of blobs or more
    /// than 768 KiB of them), so more may follow (ADR 0025 section 2.8.3, N6).
    ///
    /// # Errors
    ///
    /// [`LinkingError::Ended`] when an earlier round already decided.
    pub(crate) fn add_round(
        &mut self,
        identity: &TemporaryIdentity,
        clock: &Arc<dyn Clock>,
        blobs: &[Vec<u8>],
        full: bool,
    ) -> Result<RoundOutcome, LinkingError> {
        if self.over {
            return Err(LinkingError::Ended);
        }
        for blob in blobs {
            let Ok(accepted) = judge_blob(identity, clock, blob) else {
                continue;
            };
            match &self.first {
                None => self.first = Some(accepted),
                Some(first) if first.account_id_crypto() != accepted.account_id_crypto() => {
                    self.first = None;
                    self.over = true;
                    return Ok(RoundOutcome::AnotherDeviceAnswered);
                }
                Some(_) => {}
            }
        }
        match self.first.take() {
            Some(accepted) if !full => {
                self.over = true;
                Ok(RoundOutcome::Accepted(Box::new(accepted)))
            }
            kept => {
                self.first = kept;
                Ok(RoundOutcome::Waiting)
            }
        }
    }
}

mod seal;
#[cfg(test)]
mod tests;
