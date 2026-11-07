// SPDX-License-Identifier: AGPL-3.0-only
//! One-time prekeys and the batches that publish them to one node (ADR 0014
//! section 2.6, card PS-310).
//!
//! - [`generate_one_time_prekeys`] draws every id at random from the 24-bit
//!   range with the OS generator and never one the device marks as used (rule
//!   4): sequential ids would show a node how many keys the device made and
//!   used, and let an id come back after it was served.
//! - [`sign_prekey_batch`] signs a batch with the device key for one node
//!   (its peer id is in the signed bytes, not in the request) and one
//!   sequence number (rule 3).
//! - The node's check is two calls with its own floor test between them (ADR
//!   0014 section 2.5, "Order for a prekey batch", PS-330), so an unsigned
//!   batch cannot make it decompress 100 curve points:
//!   1. [`VerifiedPrekeyBatch::verify_signature`]: the structural rules the
//!      signed bytes depend on, the account, the writer (the active holder of
//!      the device id in the node's `DeviceListJoin`), then the signature over
//!      the bytes rebuilt with the node's own peer id. It returns a
//!      [`SignedPrekeyBatch`] with the sequence and the body digest, and
//!      without the keys.
//!   2. The node's sequence floor and byte-identical retry test (sections
//!      2.6, 2.9; not in this crate).
//!   3. [`SignedPrekeyBatch::check_key_forms`], only for a batch that will be
//!      stored: it returns the [`VerifiedPrekeyBatch`], the only holder of
//!      the keys. The pool cap and the duplicate ids come after.

use libsignal_protocol::PreKeyId;
use pigeon_proto::directory::limits::MAX_ONE_TIME_PREKEYS_PER_PUBLISH;
use pigeon_proto::directory::{DirectoryEncodingError, OneTimePrekey, PrekeyBatch};
use rand09::Rng;
use sha2::{Digest, Sha256};

use crate::account::AccountId;
use crate::device::DeviceId;
use crate::device_auth::{DeviceAuthKey, DeviceAuthSignature};
use crate::error::DirectoryError;
use crate::identity_records::device_list::RemoteDevice;
use crate::keys::{CurvePublicKey, SIGNATURE_LEN, generate_pair};
use crate::prekeys::{MAX_PREKEY_ID, OneTimePrekeySecret, PrivateOneTimePrekeys};
use crate::random::AbortingRng;
use crate::signature_gate::{Gated, Slot};

/// Draws per key before [`generate_one_time_prekeys`] gives up. A device that
/// marks a fraction `f` of the 2^24 ids as used fails one key with odds
/// `f^64`: below 2^-64 while it uses fewer than half of them.
const MAX_ID_DRAWS_PER_KEY: usize = 64;

/// Generates `count` one-time prekeys: the public halves to publish in a
/// batch and the private halves to keep ([`PrivateOneTimePrekeys`], added to
/// the device's `PrivatePrekeys`).
///
/// Every id is drawn at random from `1..=0xFF_FFFF` (ADR 0014 section 2.6 rule
/// 4), differs from the others of the batch, and is never one for which
/// `is_used` answers `true`: the device answers `true` for every id it still
/// holds or has published.
///
/// # Errors
///
/// [`DirectoryError::Encoding`] for more than
/// [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`] keys (one batch);
/// [`DirectoryError::PrekeyIdsExhausted`] if no unused id was found in
/// 64 draws.
pub fn generate_one_time_prekeys(
    count: usize,
    is_used: &dyn Fn(u32) -> bool,
) -> Result<(Vec<OneTimePrekey>, PrivateOneTimePrekeys), DirectoryError> {
    if count > MAX_ONE_TIME_PREKEYS_PER_PUBLISH {
        return Err(DirectoryEncodingError::TooManyPrekeys {
            count,
            max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
        }
        .into());
    }
    let mut rng = AbortingRng;
    let mut public = Vec::with_capacity(count);
    let mut private = Vec::with_capacity(count);
    for _ in 0..count {
        let id = draw_unused_id(&mut rng, &|id| {
            is_used(id) || public.iter().any(|key: &OneTimePrekey| key.id == id)
        })?;
        let (public_key, private_key) = generate_pair().map_err(|_| DirectoryError::Internal)?;
        public.push(OneTimePrekey {
            id,
            public_key: public_key.serialize(),
        });
        private.push(OneTimePrekeySecret::new(
            PreKeyId::from(id),
            public_key,
            private_key,
        ));
    }
    Ok((public, PrivateOneTimePrekeys(private)))
}

/// One random id in `1..=MAX_PREKEY_ID` for which `is_used` is `false`.
fn draw_unused_id(
    rng: &mut AbortingRng,
    is_used: &dyn Fn(u32) -> bool,
) -> Result<u32, DirectoryError> {
    (0..MAX_ID_DRAWS_PER_KEY)
        .map(|_| rng.random_range(1..=MAX_PREKEY_ID))
        .find(|id| !is_used(*id))
        .ok_or(DirectoryError::PrekeyIdsExhausted)
}

/// What a device signs in one batch: for which account and device, under
/// which sequence number, and the keys.
pub struct PrekeyBatchContent<'keys> {
    /// The device's account.
    pub account_id: &'keys AccountId,
    /// The device's id.
    pub device_id: DeviceId,
    /// Above the node's floor for this device (ADR 0014 section 2.9).
    pub sequence: u64,
    /// 0 to [`MAX_ONE_TIME_PREKEYS_PER_PUBLISH`] keys; zero is a status query.
    pub one_time_prekeys: Vec<OneTimePrekey>,
}

/// Signs `content` with the device's authentication key for the node whose
/// peer id is `node_peer_id` (its bytes, 1 to 255 of them): the batch
/// verifies at that node only.
///
/// # Errors
///
/// [`DirectoryError::Encoding`] for too many keys or a node peer id that is
/// empty or longer than 255 bytes; [`DirectoryError::InvalidKey`] for a key
/// that is not canonical or an id outside `1..=`[`MAX_PREKEY_ID`] (ADR 0014
/// section 2.6 rule 4); [`DirectoryError::Internal`] if libsignal refuses
/// to sign.
pub fn sign_prekey_batch(
    device_key: &DeviceAuthKey,
    node_peer_id: &[u8],
    content: PrekeyBatchContent<'_>,
) -> Result<PrekeyBatch, DirectoryError> {
    check_prekeys(&content.one_time_prekeys)?;
    let mut batch = PrekeyBatch {
        account_id: *content.account_id.as_bytes(),
        device_id: content.device_id.get(),
        sequence: content.sequence,
        one_time_prekeys: content.one_time_prekeys,
        signature: [0; SIGNATURE_LEN],
    };
    let signature = device_key
        .sign(&batch.signed_message(node_peer_id)?)
        .map_err(|_| DirectoryError::Internal)?;
    batch.signature = *signature.as_bytes();
    Ok(batch)
}

/// A batch whose structure, account, writer and node-bound signature were
/// checked (step one of the node's check) but whose key forms were not. It
/// holds the keys back: the only way to get them out is
/// [`SignedPrekeyBatch::check_key_forms`], which the node calls last, for a
/// batch that is going to be stored (ADR 0014 section 2.5, "Order for a
/// prekey batch"). Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPrekeyBatch {
    device: RemoteDevice,
    sequence: u64,
    one_time_prekeys: Vec<OneTimePrekey>,
    body_digest: [u8; 32],
}

/// A batch whose structure, account, writer, node-bound signature and key
/// forms were all checked: the only form in which the keys of a received
/// batch leave this module. Public data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPrekeyBatch {
    device: RemoteDevice,
    sequence: u64,
    one_time_prekeys: Vec<OneTimePrekey>,
    body_digest: [u8; 32],
}

impl VerifiedPrekeyBatch {
    /// Step one of the node's check at the node whose peer id is
    /// `node_peer_id`, for the active device `device` (from the node's
    /// `DeviceListJoin`): the structural rules the signed bytes depend on,
    /// the account, the writer, then the one `XEdDSA` signature over the
    /// bytes rebuilt with the node's own peer id. No key form is checked
    /// here: 100 point decompressions cost far more than the signature, and
    /// anyone can send a batch (ADR 0014 section 2.5, PS-330).
    ///
    /// The node then compares the sequence and the body digest of the result
    /// with its floor (a stale batch and a byte-identical retry end there)
    /// and, for a batch to be stored, calls
    /// [`SignedPrekeyBatch::check_key_forms`].
    ///
    /// # Errors
    ///
    /// [`DirectoryError::Encoding`] for a structural rule (including the node
    /// peer id); [`DirectoryError::WrongAccount`] for another account;
    /// [`DirectoryError::DeviceNotActive`] for another device id;
    /// [`DirectoryError::InvalidSignature`] when the signature does not verify
    /// under `device`'s key over the bytes bound to this node.
    pub fn verify_signature(
        batch: &PrekeyBatch,
        node_peer_id: &[u8],
        device: &RemoteDevice,
    ) -> Result<SignedPrekeyBatch, DirectoryError> {
        Self::verify_signature_with(batch, node_peer_id, device, || Ok(()))
    }

    /// [`Self::verify_signature`] with `slot` asked after the structural rules,
    /// the account and the writer, right before the signature.
    ///
    /// # Errors
    ///
    /// [`Gated::Busy`] when the gate is full, with no signature run; otherwise
    /// [`Gated::Refused`] with the error of [`Self::verify_signature`].
    pub fn verify_signature_gated(
        batch: &PrekeyBatch,
        node_peer_id: &[u8],
        device: &RemoteDevice,
        slot: &mut Slot<'_>,
    ) -> Result<SignedPrekeyBatch, Gated<DirectoryError>> {
        Self::verify_signature_with(batch, node_peer_id, device, || slot.before_signature())
    }

    /// The one body of [`Self::verify_signature`] and
    /// [`Self::verify_signature_gated`].
    fn verify_signature_with<R: From<DirectoryError>>(
        batch: &PrekeyBatch,
        node_peer_id: &[u8],
        device: &RemoteDevice,
        before_signature: impl FnOnce() -> Result<(), R>,
    ) -> Result<SignedPrekeyBatch, R> {
        let message = batch
            .signed_message(node_peer_id)
            .map_err(DirectoryError::from)?;
        if batch.account_id != *device.account_id().as_bytes() {
            return Err(DirectoryError::WrongAccount.into());
        }
        if batch.device_id != device.device_id().get() {
            return Err(DirectoryError::DeviceNotActive.into());
        }
        let signature = DeviceAuthSignature::from_bytes(&batch.signature)
            .map_err(|_| DirectoryError::InvalidSignature)?;
        before_signature()?;
        device
            .key()
            .verify(&message, &signature)
            .map_err(|_| DirectoryError::InvalidSignature)?;
        let encoded = batch.encode().map_err(DirectoryError::from)?;
        #[cfg(feature = "test-support")]
        crate::work_count::record_hashed_bytes(encoded.len());
        Ok(SignedPrekeyBatch {
            device: *device,
            sequence: batch.sequence,
            one_time_prekeys: batch.one_time_prekeys.clone(),
            body_digest: Sha256::digest(encoded).into(),
        })
    }

    /// The device that published the batch.
    #[must_use]
    pub const fn device(&self) -> &RemoteDevice {
        &self.device
    }

    /// The batch's sequence number (the node's floor, ADR 0014 section 2.9).
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The one-time prekeys, in the order they were published. An id may
    /// appear twice, or be in the node's pool already: the node stores it
    /// once and counts the others in `rejected` (ADR 0014 section 2.6).
    #[must_use]
    pub fn one_time_prekeys(&self) -> &[OneTimePrekey] {
        &self.one_time_prekeys
    }

    /// SHA-256 of the canonical encoding of the `PublishPrekeysRequest`,
    /// which is the received body (the decoder refuses any other encoding).
    /// The node stores it with the sequence floor, so a byte-identical retry
    /// of the last batch is answered as applied (ADR 0014 sections 2.6 rule 3,
    /// 2.10: a local comparison value, never sent, so it has no domain).
    #[must_use]
    pub const fn body_digest(&self) -> &[u8; 32] {
        &self.body_digest
    }
}

impl SignedPrekeyBatch {
    /// The device that published the batch.
    #[must_use]
    pub const fn device(&self) -> &RemoteDevice {
        &self.device
    }

    /// The batch's sequence number, to compare with the node's floor.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// The digest of the received body, for the byte-identical retry test
    /// (see [`VerifiedPrekeyBatch::body_digest`]).
    #[must_use]
    pub const fn body_digest(&self) -> &[u8; 32] {
        &self.body_digest
    }

    /// Step two, last: every id in `1..=`[`MAX_PREKEY_ID`] (ADR 0014 section
    /// 2.6 rule 4), then every key in canonical form (type byte and curve
    /// point, ADR 0001 section 2.9). The ids are checked first because that
    /// costs nothing, while the forms cost a point decompression per key. The
    /// node calls it only for a batch that passed the floor and retry test
    /// and is going to be stored.
    ///
    /// # Errors
    ///
    /// [`DirectoryError::InvalidKey`] for the first id out of range, or else
    /// the first key that is not canonical; the whole batch is refused.
    pub fn check_key_forms(self) -> Result<VerifiedPrekeyBatch, DirectoryError> {
        check_prekeys(&self.one_time_prekeys)?;
        Ok(VerifiedPrekeyBatch {
            device: self.device,
            sequence: self.sequence,
            one_time_prekeys: self.one_time_prekeys,
            body_digest: self.body_digest,
        })
    }
}

/// Every id in range, then every key in canonical form. The ids go first so
/// that a batch with a bad id is refused before the first point decompression.
fn check_prekeys(one_time_prekeys: &[OneTimePrekey]) -> Result<(), DirectoryError> {
    check_id_range(one_time_prekeys)?;
    check_key_forms(one_time_prekeys)
}

/// Every id in `1..=MAX_PREKEY_ID` (ADR 0014 section 2.6 rule 4).
fn check_id_range(one_time_prekeys: &[OneTimePrekey]) -> Result<(), DirectoryError> {
    if one_time_prekeys
        .iter()
        .all(|prekey| (1..=MAX_PREKEY_ID).contains(&prekey.id))
    {
        Ok(())
    } else {
        Err(DirectoryError::InvalidKey)
    }
}

/// Every one-time key in canonical form (ADR 0001 section 2.9).
fn check_key_forms(one_time_prekeys: &[OneTimePrekey]) -> Result<(), DirectoryError> {
    for prekey in one_time_prekeys {
        #[cfg(test)]
        decompressions::record();
        CurvePublicKey::from_serialized(&prekey.public_key)
            .map_err(|_| DirectoryError::InvalidKey)?;
    }
    Ok(())
}

/// The counting seam of the tests: how many curve points this thread
/// decompressed through [`check_key_forms`], to prove that a bad id is refused
/// before the first one.
#[cfg(test)]
mod decompressions {
    use std::cell::Cell;

    thread_local! {
        static COUNT: Cell<usize> = const { Cell::new(0) };
    }

    pub(super) fn record() {
        COUNT.with(|count| count.set(count.get() + 1));
    }

    pub(super) fn count() -> usize {
        COUNT.with(Cell::get)
    }
}

#[cfg(test)]
mod tests;
