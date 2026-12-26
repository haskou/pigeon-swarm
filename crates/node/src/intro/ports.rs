// SPDX-License-Identifier: AGPL-3.0-only
//! The ports of the intro service: what it needs from the rest of the node and
//! from `pigeon-crypto`, so that each can be replaced and tested on its own.

use pigeon_crypto::device_auth::DeviceAuthPublicKey;
use pigeon_proto::{
    challenge::ChallengeNonce,
    mailbox_v1::{
        IntroBlobNames, IntroQueueKey,
        limits::{ACCOUNT_ID_BYTES, SIGNATURE_BYTES},
    },
};

/// A collaborator could not answer. Carries no key and no identifier; the
/// service answers `DENIED` and logs only that it happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("an intro collaborator failed")]
pub struct IntroPortError;

/// Port: which devices this node is the intro custodian of (ADR 0021 section
/// 2.7, "Where").
pub trait IntroDevices: Send + Sync {
    /// The device authentication key that is the active holder of `device_id`
    /// in the node's join of the `DeviceList`s **and** whose prekey batch this
    /// node holds, or `None` when the node is not the custodian, the device or
    /// the account is unknown, or the key is revoked. The four cases are not
    /// told apart: the service answers them all `DENIED`.
    ///
    /// # Errors
    /// [`IntroPortError`] when the lookup fails.
    fn custodian_key(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
    ) -> Result<Option<DeviceAuthPublicKey>, IntroPortError>;
}

/// Port: the name of an intro queue, a domain-separated `SHA-256` of the
/// account id and the device id (ADR 0021 section 2.7). Only `pigeon-crypto`
/// may hash, and the domain string is registered in `pigeon-proto`, so the node
/// asks the crypto card for it.
pub trait IntroQueueKeys: Send + Sync {
    /// The queue key of one device.
    fn queue_key(&self, account_id: &[u8; ACCOUNT_ID_BYTES], device_id: u8) -> IntroQueueKey;
}

/// Port: the authorization of a `ReadIntro`: whether `proof` is the proof of
/// the device authentication key `key` for reading the intro queue of this
/// node, this device and the challenge `nonce` (ADR 0021 section 2.7). What is
/// signed, and the signing domain, belong to `pigeon-crypto` and `pigeon-proto`;
/// the node only decides which key is asked
/// and what a refusal answers.
pub trait IntroReadVerifier: Send + Sync {
    /// Whether `proof` authorizes the read of `device_id` of `account_id` under
    /// `nonce`, as a signature of `key`.
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: u8,
        nonce: &ChallengeNonce,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool;
}

/// Port: the authorization of a `ConfirmLinkingIntro` (ADR 0025 section
/// 2.8.3): whether `proof` is the signature of the temporary device key `key`
/// over the confirm of `names` in `queue`, at this node, under the challenge
/// `nonce`. The signed bytes are `LINKING_CONFIRM_DOMAIN` and the fields of
/// [`pigeon_proto::mailbox_v1::node_bound_confirm_fields`]; the node peer id is
/// the implementation's own, never a value from the request. The service decides
/// which key is asked (the linking binding, or the stand-in key) and what a
/// refusal answers.
pub trait LinkingConfirmVerifier: Send + Sync {
    /// Whether `proof` authorizes deleting `names` from `queue` under `nonce`,
    /// as a signature of `key`.
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool;
}

/// Port: the authorization of a `ConfirmIntro` (ADR 0021 section 2.7):
/// whether `proof` is the signature of the device authentication key `key` over
/// the confirm of `names` in `queue`, at this node, under the "intro read"
/// challenge `nonce`. The signed bytes are `INTRO_CONFIRM_DOMAIN` and the fields
/// of [`pigeon_proto::mailbox_v1::node_bound_confirm_fields`]; the node peer id is
/// the implementation's own, never a value from the request, and `queue` is the
/// key the node derived from the account and the device. The service
/// decides which key is asked (the custodian key, or the stand-in key) and
/// what a refusal answers.
pub trait IntroConfirmVerifier: Send + Sync {
    /// Whether `proof` authorizes deleting `names` from `queue` under `nonce`,
    /// as a signature of `key`.
    fn verifies(
        &self,
        key: &DeviceAuthPublicKey,
        queue: &IntroQueueKey,
        nonce: &ChallengeNonce,
        names: &IntroBlobNames,
        proof: &[u8; SIGNATURE_BYTES],
    ) -> bool;
}

/// Port: what else the periodic expiry sweep of the intro queues deletes
/// (`IntroService::expire`, which the node runs on a timer).
///
/// The temporary linking queues end by the node's clock, not by the 30-day blob
/// expiry, and the linking service knows when (ADR 0025 section 2.6.3, "Expiry
/// is swept periodically"). It registers itself here so that the one periodic
/// task of the node reaches the end of a grace with no request at all. The
/// intro service holds the registration weakly: the owner of the registered
/// object decides how long it lives.
pub trait PeriodicExpiry: Send + Sync {
    /// Deletes what has expired by the node's clock. It runs with no lock of the
    /// intro service held, and may call back into the service.
    fn expire_due(&self);
}
