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
//! ([`ResolvedPeer::account_keys`] gives the key to pin). **The records a
//! contact holds are not a parameter of a resolution**: a public caller that
//! handed `resolve_peer` the held records would resolve under a version floor
//! that refuses a list below the held version before the stale step has taught
//! its revocations (ADR 0011 section 2.6, merge list, points 6.1 and 6.2). The
//! contact rules decide on every received record (`Profile::accept_contact`,
//! and the send path of the profile, which fetches the records, stores what
//! they teach and only then asks for a bundle); a resolution here checks what
//! one node served, alone.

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
use pigeon_proto::directory::OneTimePrekey;

use crate::{
    directory::{DirectoryClient, FetchKind},
    error::SdkError,
    port::DirectoryNode,
};

mod held;

pub(crate) use held::{HeldDeviceList, HeldIdentityDoc, verify_device_list, verify_identity_doc};

/// What the caller already holds about a peer and wants enforced: the pinned
/// post-quantum key. The records of a stored contact are not part of it (see
/// the module documentation).
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerPins<'pinned> {
    /// The ML-DSA-65 identity key pinned for the account when it was first
    /// seen; an `IdentityDoc` that carries another one is refused.
    pub identity_pq: Option<&'pinned IdentityPqPublicKey>,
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
    /// keeps: the list the node served, alone. A caller that has a stored
    /// contact hands the bytes to `Profile::accept_contact`, which joins them
    /// to the contact's revocations (ADR 0011 section 2.6, merge list, points 4
    /// and 6) before anything is sent to the device.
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
/// card) through `directory`. `own` is the account of the caller: the list of
/// the own account is never read as a contact's (it goes through the
/// observation step, ADR 0027 section 2.2), so `account_id` equal to `own` is
/// refused once the list is served.
///
/// **Consumes a one-time prekey on the node** when it succeeds or fails at the
/// bundle step: call it when a session with the device is about to start. A
/// caller that holds a contact does not call it: the send of the profile fetches
/// and stores the records first and asks for the bundle only for the stored
/// contact's device.
///
/// # Errors
/// [`SdkError::Transport`] when a request fails or the node refuses it;
/// [`SdkError::PeerRecord`] when the `IdentityDoc` or the `DeviceList` does not
/// verify (wrong account, bad signature, changed PQ key, non-canonical form);
/// [`SdkError::OwnListAsContactList`] when `account_id` is `own`;
/// [`SdkError::PeerBundle`] when the list does not name the device as active
/// (`DeviceNotActive`) or the bundle does not verify (another account or
/// device, a bad signature, a non-canonical key).
pub async fn resolve_peer<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: &AccountId,
    device_id: DeviceId,
    pins: &PeerPins<'_>,
    own: &AccountId,
) -> Result<ResolvedPeer, SdkError> {
    let account = *account_id.as_bytes();
    let doc_bytes = directory
        .fetch_record(FetchKind::IdentityDoc, account)
        .await?;
    let identity_doc = held::verify_identity_doc(&doc_bytes, account_id, pins.identity_pq, None)?;
    let list_bytes = directory
        .fetch_device_list(account)
        .await?
        .of_contact(own)?;
    let device_list = VerifiedDeviceList::verify(&list_bytes, identity_doc.keys(), None)?;
    let device = device_list
        .active_device(device_id)
        .ok_or(DirectoryError::DeviceNotActive)?;

    let FetchedBundle {
        bundle,
        one_time_prekey,
    } = fetch_verified_bundle(directory, account_id, identity_doc.keys(), &device).await?;
    Ok(ResolvedPeer {
        identity_doc,
        identity_doc_bytes: doc_bytes,
        device_list,
        device_list_bytes: list_bytes,
        bundle,
        one_time_prekey,
    })
}

/// A device bundle that verified for the device a session is about to start with,
/// and the one-time prekey the node handed out with it.
pub(crate) struct FetchedBundle {
    /// The bundle, verified for the account and the device.
    pub(crate) bundle: VerifiedDeviceBundle,
    /// The unsigned one-time prekey, key form checked, or `None`.
    pub(crate) one_time_prekey: Option<OneTimePrekey>,
}

/// Fetches the bundle of `device` of `account_id` and verifies it under `keys`:
/// the one place the SDK asks a node for a bundle, and so the one place a
/// one-time prekey is spent. Callers do it **last** (see the module
/// documentation), after the records that give `device`.
///
/// # Errors
/// [`SdkError::Transport`] when the request fails or the node refuses it;
/// [`SdkError::PeerBundle`] when the bundle does not verify (another account or
/// device, a bad signature, a non-canonical key).
pub(crate) async fn fetch_verified_bundle<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: &AccountId,
    keys: &AccountKeys,
    device: &RemoteDevice,
) -> Result<FetchedBundle, SdkError> {
    let fetched = directory
        .fetch_bundle(*account_id.as_bytes(), device.device_id().get())
        .await?;
    let bundle = VerifiedDeviceBundle::verify(&fetched.bundle, keys, device)?;
    // The unsigned one-time prekey is checked for its form (id range and
    // canonical key) where the public bundle is built; refuse a bad one now and
    // not when the session starts.
    drop(bundle.public_bundle(fetched.one_time_prekey.as_ref())?);
    Ok(FetchedBundle {
        bundle,
        one_time_prekey: fetched.one_time_prekey,
    })
}

#[cfg(test)]
mod tests;
