// SPDX-License-Identifier: AGPL-3.0-only
//! Resolving a peer device from the directory of a node: the first step of
//! starting a session with it (ADR 0014 sections 2.5 to 2.7, ADR 0011 section
//! 2.6).
//!
//! [`resolve_peer`] fetches three things and trusts none of them until the
//! verifiers of `pigeon-crypto` have checked them, each against the one before:
//!
//! 1. the `IdentityDoc` of the account: its identity key must hash to the
//!    account the caller asked for, and both signatures must verify (a PQ key
//!    other than the pinned one is refused);
//! 2. the `DeviceList`, verified under the keys of that `IdentityDoc`: the
//!    device must be the **active** holder of its id, which gives the
//!    [`RemoteDevice`];
//! 3. the `DeviceBundle`, verified for that account and that device: the
//!    device key signature, and both prekey signatures under the identity key,
//!    give the [`VerifiedDeviceBundle`]. The optional one-time prekey is
//!    unsigned (ADR 0011 section 2.6, bundle list, point 3); only its key form is checked.
//!
//! The bundle is fetched **last**, because the node removes a one-time prekey
//! from its pool when it hands it out: a record that fails to verify costs no
//! prekey. For the same reason call this only when a session is about to
//! start.
//!
//! A stored contact is enforced through [`PeerPins`]: the pinned PQ key
//! ([`ResolvedPeer::account_keys`] gives the key to pin) and the records held
//! from an earlier resolution. A served record older than the held one is
//! refused, so a node cannot bring a revoked device back with an old signed
//! `DeviceList`; the same record again is accepted, another record signed for
//! the held version is an equivocation (ADR 0014 section 2.9).

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_bundle::VerifiedDeviceBundle,
    error::DirectoryError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{
        AccountKeys,
        device_list::{RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
};
use pigeon_net::directory::RecordKind;
use pigeon_proto::directory::OneTimePrekey;

use crate::{directory::DirectoryClient, error::SdkError, port::DirectoryNode};

mod held;

pub use held::{HeldDeviceList, HeldIdentityDoc};
pub(crate) use held::{verify_device_list, verify_identity_doc};

/// What the caller already holds about a peer and wants enforced.
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerPins<'pinned> {
    /// The ML-DSA-65 identity key pinned for the account when it was first
    /// seen; an `IdentityDoc` that carries another one is refused.
    pub identity_pq: Option<&'pinned IdentityPqPublicKey>,
    /// The `IdentityDoc` held for the account; a served one must be newer, or
    /// the same bytes.
    pub identity_doc: Option<HeldIdentityDoc<'pinned>>,
    /// The `DeviceList` held for the account; a served one must be newer, or
    /// the same bytes. A newer one is joined to it, so no revocation is lost.
    pub device_list: Option<HeldDeviceList<'pinned>>,
}

/// A peer device whose records and bundle were verified. Public data.
#[derive(Clone)]
pub struct ResolvedPeer {
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedDeviceList,
    device_list_bytes: Vec<u8>,
    bundle: VerifiedDeviceBundle,
    one_time_prekey: Option<OneTimePrekey>,
}

impl ResolvedPeer {
    /// The device, as the active holder of its id in the verified list.
    #[must_use]
    pub const fn device(&self) -> &RemoteDevice {
        self.bundle.device()
    }

    /// The verified bundle, to start a session with.
    #[must_use]
    pub const fn bundle(&self) -> &VerifiedDeviceBundle {
        &self.bundle
    }

    /// The one-time prekey the node handed out, key form checked, or `None`.
    /// The node no longer holds it: use it for the session being started.
    #[must_use]
    pub const fn one_time_prekey(&self) -> Option<&OneTimePrekey> {
        self.one_time_prekey.as_ref()
    }

    /// The keys of the account, from its verified `IdentityDoc`: the PQ key a
    /// contact pins.
    #[must_use]
    pub const fn account_keys(&self) -> &AccountKeys {
        self.identity_doc.keys()
    }

    /// The verified `IdentityDoc`, for the version a caller keeps.
    #[must_use]
    pub const fn identity_doc(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The verified `DeviceList`, for the version and the revocations a caller
    /// keeps.
    ///
    /// It holds the revocations of the list the node served **and** of the one
    /// in `pins`. A caller that has a stored contact must therefore pass
    /// `StoredContact::pins` (not [`PeerPins::default`]) to [`resolve_peer`]:
    /// without them a node can serve a newest list that omits a revocation the
    /// contact learned from an older one (ADR 0011 section 2.6, merge list, points 4 and 6),
    /// and the device would resolve as active. With them the held revocations
    /// are joined in and [`Self::device`] is never a device the contact holds
    /// as revoked.
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The signed bytes of the `IdentityDoc` that [`Self::identity_doc`] was
    /// verified from: public data, to hand to `Profile::accept_contact` so the
    /// contact keeps exactly the record that was checked.
    #[must_use]
    pub fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The signed bytes of the `DeviceList` that [`Self::device_list`] was
    /// verified from (the list itself may also carry revocations learned from
    /// the held one): public data, to hand to `Profile::accept_contact`.
    #[must_use]
    pub fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
    }
}

/// Fetches and verifies device `device_id` of `account_id` (from the contact
/// card) through `directory`.
///
/// **Consumes a one-time prekey on the node** when it succeeds or fails at the
/// bundle step: call it when a session with the device is about to start.
///
/// # Errors
/// [`SdkError::Transport`] when a request fails or the node refuses it;
/// [`SdkError::PeerRecord`] when the `IdentityDoc` or the `DeviceList` does not
/// verify (wrong account, bad signature, changed PQ key, non-canonical form,
/// or a version older than the one held in `pins`);
/// [`SdkError::PeerEquivocation`] when a record other than the held one is
/// signed for the held version (a `DeviceList` fork is reported, not
/// resolved: nothing is stored here, so the revocation it may teach is
/// learned by `Profile::accept_contact` from the same bytes, ADR 0011
/// section 2.6, merge list, point 6.1);
/// [`SdkError::PeerBundle`] when the list does not name the device as active
/// (`DeviceNotActive`) or the bundle does not verify (another account or
/// device, a bad signature, a non-canonical key).
pub async fn resolve_peer<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: &AccountId,
    device_id: DeviceId,
    pins: &PeerPins<'_>,
) -> Result<ResolvedPeer, SdkError> {
    let account = *account_id.as_bytes();
    let doc_bytes = directory
        .fetch_record(RecordKind::IdentityDoc, account)
        .await?;
    let identity_doc =
        held::verify_identity_doc(&doc_bytes, account_id, pins.identity_pq, pins.identity_doc)?;
    let list_bytes = directory
        .fetch_record(RecordKind::DeviceList, account)
        .await?;
    let device_list = held::verify_device_list(&list_bytes, identity_doc.keys(), pins.device_list)?;
    let device = device_list
        .active_device(device_id)
        .ok_or(DirectoryError::DeviceNotActive)?;

    let fetched = directory.fetch_bundle(account, device_id.get()).await?;
    let bundle = VerifiedDeviceBundle::verify(&fetched.bundle, identity_doc.keys(), &device)?;
    // The unsigned one-time prekey is checked for its form (id range and
    // canonical key) where the public bundle is built; refuse a bad one now and
    // not when the session starts.
    drop(bundle.public_bundle(fetched.one_time_prekey.as_ref())?);
    Ok(ResolvedPeer {
        identity_doc,
        identity_doc_bytes: doc_bytes,
        device_list,
        device_list_bytes: list_bytes,
        bundle,
        one_time_prekey: fetched.one_time_prekey,
    })
}

#[cfg(test)]
mod tests;
