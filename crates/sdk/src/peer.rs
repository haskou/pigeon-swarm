// SPDX-License-Identifier: AGPL-3.0-only
//! Resolving a peer device from the directory of a node: the first step of
//! starting a session with it (ADR 0014 sections 2.5 to 2.7, ADR 0011 section
//! 2.6).
//!
//! Every resolution of a contact runs through the contact rules of the profile
//! (`Profile::accept_contact`, and the send path of the profile, which fetches
//! the records, stores what they teach, marks an identity change and only then
//! asks for a bundle). This module holds the steps those paths share: the
//! verifiers of a served record against the one held (`verify_identity_doc`,
//! `verify_device_list`) and the one bundle fetch of the SDK
//! (`fetch_verified_bundle`). The version floor of those verifiers is the rule
//! of `pigeon_core::held_record`; here it is called, and its error is mapped to
//! `SdkError`.
//!
//! The bundle is fetched **last**, because the node removes a one-time prekey
//! from its pool when it hands it out: a record that fails to verify costs no
//! prekey. For the same reason the bundle is asked for only when a session is
//! about to start.
//!
//! There is no public resolution of a peer: one that verified what a node
//! served without the contact rules would refuse an identity change of a held
//! contact and mark nothing (spec section 3.2, "Verification"). The resolution
//! of one node's answer, alone, is kept for the tests of the verifiers
//! (`resolve_peer`, test builds only).

use pigeon_crypto::{
    account::AccountId,
    device_bundle::VerifiedDeviceBundle,
    identity_records::{AccountKeys, device_list::RemoteDevice},
};
#[cfg(test)]
use pigeon_crypto::{
    device::DeviceId,
    error::DirectoryError,
    identity_pq::IdentityPqPublicKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
};
use pigeon_proto::directory::OneTimePrekey;

#[cfg(test)]
use crate::directory::{FetchKind, OwnAccount};
use crate::{directory::DirectoryClient, error::SdkError, port::DirectoryNode};

mod held;

pub(crate) use held::{verify_device_list, verify_identity_doc};
pub(crate) use pigeon_core::held_record::{HeldDeviceList, HeldIdentityDoc};

/// What the caller already holds about a peer and wants enforced: the pinned
/// post-quantum key. The records of a stored contact are not part of it (see
/// the module documentation). Test builds only.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PeerPins<'pinned> {
    /// The ML-DSA-87 identity key pinned for the account when it was first
    /// seen; an `IdentityDoc` that carries another one is refused.
    pub(crate) identity_pq: Option<&'pinned IdentityPqPublicKey>,
}

/// A peer device whose records and bundle were verified. Public data. Test
/// builds only.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct ResolvedPeer {
    identity_doc: VerifiedIdentityDoc,
    identity_doc_bytes: Vec<u8>,
    device_list: VerifiedDeviceList,
    device_list_bytes: Vec<u8>,
    bundle: VerifiedDeviceBundle,
    one_time_prekey: Option<OneTimePrekey>,
}

#[cfg(test)]
impl ResolvedPeer {
    /// The device, as the active holder of its id in the verified list.
    #[must_use]
    pub(crate) const fn device(&self) -> &RemoteDevice {
        self.bundle.device()
    }

    /// The verified bundle, to start a session with.
    #[must_use]
    pub(crate) const fn bundle(&self) -> &VerifiedDeviceBundle {
        &self.bundle
    }

    /// The one-time prekey the node handed out, key form checked, or `None`.
    /// The node no longer holds it: use it for the session being started.
    #[must_use]
    pub(crate) const fn one_time_prekey(&self) -> Option<&OneTimePrekey> {
        self.one_time_prekey.as_ref()
    }

    /// The keys of the account, from its verified `IdentityDoc`: the PQ key a
    /// contact pins.
    #[must_use]
    pub(crate) const fn account_keys(&self) -> &AccountKeys {
        self.identity_doc.keys()
    }

    /// The verified `IdentityDoc`, for the version a caller keeps.
    #[must_use]
    pub(crate) const fn identity_doc(&self) -> &VerifiedIdentityDoc {
        &self.identity_doc
    }

    /// The verified `DeviceList`, for the version and the revocations a caller
    /// keeps: the list the node served, alone. A caller that has a stored
    /// contact hands the bytes to `Profile::accept_contact`, which joins them
    /// to the contact's revocations (ADR 0011 section 2.6, merge list, points 4
    /// and 6) before anything is sent to the device.
    #[must_use]
    pub(crate) const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
    }

    /// The signed bytes of the `IdentityDoc` that [`Self::identity_doc`] was
    /// verified from: public data, to hand to `Profile::accept_contact` so the
    /// contact keeps exactly the record that was checked.
    #[must_use]
    pub(crate) fn identity_doc_bytes(&self) -> &[u8] {
        &self.identity_doc_bytes
    }

    /// The signed bytes of the `DeviceList` that [`Self::device_list`] was
    /// verified from (the list itself may also carry revocations learned from
    /// the held one): public data, to hand to `Profile::accept_contact`.
    #[must_use]
    pub(crate) fn device_list_bytes(&self) -> &[u8] {
        &self.device_list_bytes
    }
}

/// Fetches and verifies device `device_id` of `account_id` through
/// `directory`, the answer of one node alone: the `IdentityDoc` (its keys must
/// hash to `account_id`, a PQ key other than the pinned one is refused), then
/// the `DeviceList` under its keys, which must name the device as active, and
/// last the bundle of that device. `own` is the account of the caller: the
/// list of the own account is never read as a contact's (ADR 0027 section
/// 2.2), so `account_id` equal to `own` is refused once the list is served.
///
/// Test builds only (see the module documentation): it runs no contact rule
/// and marks no identity change. **Consumes a one-time prekey on the node**
/// when it succeeds or fails at the bundle step.
///
/// # Errors
/// [`SdkError::Transport`] when a request fails or the node refuses it;
/// [`SdkError::PeerRecord`] when the `IdentityDoc` or the `DeviceList` does not
/// verify (wrong account, bad signature, changed PQ key, non-canonical form);
/// [`SdkError::OwnListAsContactList`] when `account_id` is `own`;
/// [`SdkError::PeerBundle`] when the list does not name the device as active
/// (`DeviceNotActive`) or the bundle does not verify (another account or
/// device, a bad signature, a non-canonical key).
#[cfg(test)]
pub(crate) async fn resolve_peer<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account_id: &AccountId,
    device_id: DeviceId,
    pins: &PeerPins<'_>,
    own: &OwnAccount,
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
