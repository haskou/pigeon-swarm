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
//!    unsigned (ADR 0011 section 2.6 point 3); only its key form is checked.
//!
//! The bundle is fetched **last**, because the node removes a one-time prekey
//! from its pool when it hands it out: a record that fails to verify costs no
//! prekey. For the same reason call this only when a session is about to
//! start.
//!
//! Not done here, because the sdk keeps no contacts yet: the version floor
//! against records held from an earlier resolution (`known_version` of the
//! verifiers) and pinning the PQ key. [`ResolvedPeer::account_keys`] gives the
//! key to pin; [`PeerPins::identity_pq`] takes it back.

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
    prekeys::MAX_PREKEY_ID,
};
use pigeon_net::directory::RecordKind;
use pigeon_proto::directory::OneTimePrekey;

use crate::{directory::DirectoryClient, error::SdkError, port::DirectoryNode};

/// What the caller already holds about a peer and wants enforced.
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
    device_list: VerifiedDeviceList,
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
    #[must_use]
    pub const fn device_list(&self) -> &VerifiedDeviceList {
        &self.device_list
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
/// verify (wrong account, bad signature, changed PQ key, non-canonical form);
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
    let identity_doc = VerifiedIdentityDoc::verify(&doc_bytes, account_id, pins.identity_pq, None)?;
    let list_bytes = directory
        .fetch_record(RecordKind::DeviceList, account)
        .await?;
    let device_list = VerifiedDeviceList::verify(&list_bytes, identity_doc.keys(), None)?;
    let device = device_list
        .active_device(device_id)
        .ok_or(DirectoryError::DeviceNotActive)?;

    let fetched = directory.fetch_bundle(account, device_id.get()).await?;
    let bundle = VerifiedDeviceBundle::verify(&fetched.bundle, identity_doc.keys(), &device)?;
    check_one_time_prekey(&bundle, fetched.one_time_prekey.as_ref())?;
    Ok(ResolvedPeer {
        identity_doc,
        device_list,
        bundle,
        one_time_prekey: fetched.one_time_prekey,
    })
}

/// The unsigned one-time prekey can only be checked for its form: the id in
/// `1..=MAX_PREKEY_ID` (ADR 0014 section 2.6 rule 4) and the key in canonical
/// form. A bad one is refused here and not when the session starts.
fn check_one_time_prekey(
    bundle: &VerifiedDeviceBundle,
    one_time_prekey: Option<&OneTimePrekey>,
) -> Result<(), DirectoryError> {
    if one_time_prekey.is_some_and(|prekey| !(1..=MAX_PREKEY_ID).contains(&prekey.id)) {
        return Err(DirectoryError::InvalidKey);
    }
    bundle.public_bundle(one_time_prekey).map(drop)
}

#[cfg(test)]
mod tests;
