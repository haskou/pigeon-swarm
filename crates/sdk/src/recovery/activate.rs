// SPDX-License-Identifier: AGPL-3.0-only
//! The second half of a recovery: make the profile, list the device, publish
//! its bundle and prekeys (spec section 3.2, flow F08).

use std::path::Path;

use pigeon_core::{
    account::Account,
    device_id::lowest_free_device_id,
    recovery::recovery_bundle,
    registration::{FIRST_VERSION, one_time_prekey_batch},
};
use pigeon_crypto::{clock::Clock, device::DeviceId, device_auth::DeviceAuthKey};

use super::{
    candidate::RecoveryCandidate,
    discard::discard_new_profile,
    error::RecoveryError,
    listing::{Listing, ListingContext, publish_listing},
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identity::{DeviceIdentity, Published},
    port::{DirectoryConnector, DirectoryNode},
    profile::Profile,
};

/// A device that recovered its account: its identity (the account, the profile
/// that keeps its keys), and what the node took. No `Debug`, `Clone` or
/// `Serialize`.
pub struct Recovered {
    /// The identity of this device, ready for `send` and `receive`.
    pub identity: DeviceIdentity,
    /// What the node took of the bundle and the one-time prekeys.
    pub published: Published,
    /// The version of the `DeviceList` that lists this device.
    pub device_list_version: u64,
}

impl RecoveryCandidate {
    /// The device id this device takes: the lowest free id of the fetched
    /// list (ADR 0025 A9; ADR 0011 section 2.6 points 2 and 4).
    ///
    /// # Errors
    /// [`RecoveryError::Sdk`] with `NoFreeDeviceId` when all 127 ids are held.
    pub fn device_id(&self) -> Result<DeviceId, RecoveryError> {
        lowest_free_device_id(self.listed()).map_err(|error| SdkError::from(error).into())
    }

    /// Activates this device: creates the profile at `database_path` under
    /// `password` with the device id chosen once, signs `DeviceList` v+1 that
    /// lists the device and publishes it (on `STALE` it joins what the node
    /// serves and signs again above the floor), then publishes the bundle and
    /// `one_time_prekeys` one-time prekeys.
    ///
    /// The profile is made **after** the account was found (see
    /// [`begin_recovery`](super::begin_recovery)) and **before** the first
    /// request, because the device key and the registration id of the records
    /// are the profile's. A path that already holds a profile is refused before
    /// anything is derived. Argon2id runs for about a second and uses 256 MiB.
    ///
    /// # The profile after an error
    /// One fact decides, never the error variant (ADR 0025 2.8.4, the recovery
    /// paragraph): whether the profile **kept a `DeviceList`** of this
    /// recovery, which it does, with the unconfirmed mark, before the first
    /// request that carries one leaves. Before that (the profile cannot be
    /// made, no room for the publication, the connection fails, the first list
    /// cannot be signed or kept) nothing left the device: the profile this call
    /// made is **removed** and the same path can be used again. From it on
    /// every failure (a refusal, a `CONFLICT`, a `STALE` that never ends, a
    /// taken device id after a `STALE`, an answer lost on the wire, a list the
    /// node does not serve back, the bundle, the prekeys) **keeps the
    /// profile**: a node may hold a list that lists its key, and removing the
    /// profile would list a key without a holder. A new recovery on that path
    /// then fails with `ProfileError::AlreadyExists`; the next start runs
    /// [`finish`](Self::finish) (the listing is unconfirmed) or
    /// [`resume`](Self::resume) (it is confirmed and the bundle is missing),
    /// and the profile cannot be opened as an identity until then.
    ///
    /// # One caller per path
    /// The profile is created exclusively: a path that holds a profile is
    /// refused with `ProfileError::AlreadyExists` without opening it, and the
    /// key file is created with `pigeon_platform::key_files::create_new_atomically`,
    /// of which exactly one concurrent call succeeds (each call writes a
    /// temporary file of its own). Of two calls that race on one path only one
    /// makes a profile; the other fails with `AlreadyExists` before it holds a
    /// handle, so it can never remove the profile of the winner.
    ///
    /// # Errors
    /// [`RecoveryError::Profile`] when the profile cannot be made;
    /// [`RecoveryError::DeviceIdTaken`], [`RecoveryError::DeviceListConflict`]
    /// [`RecoveryError::VersionFloorNotReached`] and
    /// [`RecoveryError::StaleNotConfirmed`] from the publication of the list; [`RecoveryError::Sdk`] for the transport, the list that is not
    /// served back, the bundle and the prekeys.
    pub async fn activate<C: DirectoryConnector>(
        self,
        connector: &C,
        database_path: &Path,
        password: &[u8],
        one_time_prekeys: usize,
        clock: &dyn Clock,
    ) -> Result<Recovered, RecoveryError> {
        Profile::check_new(database_path, password)?;
        let device_id = self.device_id()?;
        let profile =
            Profile::create_with_seed_as_device(database_path, password, &self.seed, device_id)?;
        match self
            .register(connector, &profile, one_time_prekeys, clock)
            .await
        {
            Ok(registered) => Ok(Recovered {
                identity: DeviceIdentity::from_parts(registered.account, profile)?,
                published: registered.published,
                device_list_version: registered.device_list_version,
            }),
            Err(error) => {
                if !a_list_may_have_left(&profile) {
                    discard_new_profile(profile, database_path);
                }
                Err(error)
            }
        }
    }

    /// Everything `activate` sends for the profile it made: the list, then the
    /// bundle and the prekeys.
    async fn register<C: DirectoryConnector>(
        self,
        connector: &C,
        profile: &Profile,
        one_time_prekeys: usize,
        clock: &dyn Clock,
    ) -> Result<Registered, RecoveryError> {
        profile
            .check_room_for_publication(one_time_prekeys)
            .map_err(SdkError::from)?;
        let listing = Listing {
            devices: self.listed().clone(),
            version_floor: self.list_version(),
        };
        let account = Account::for_device(
            self.seed,
            profile.device_id(),
            profile.device().registration_id(),
        );
        let node = connector.connect_directory(&self.node_address).await?;
        let mut directory = DirectoryClient::new(node);
        let device_key = profile.device().auth_key();

        let device_list_version = publish_listing(
            &mut directory,
            &ListingContext {
                account: &account,
                account_id: &self.account_id,
                keys: self.identity_doc.keys(),
                device_key,
                profile,
                identity_doc_bytes: &self.identity_doc_bytes,
            },
            listing,
        )
        .await?;

        // The listing is confirmed from here on (`publish_listing` cleared the
        // mark on a verified served list), and the list is at the node: every
        // error keeps the profile.
        let published = publish_device_keys(
            &mut directory,
            &account,
            device_key,
            profile,
            one_time_prekeys,
            clock,
        )
        .await?;
        Ok(Registered {
            account,
            published,
            device_list_version,
        })
    }
}

/// Whether a request with a list of the recovery may have left the device: the
/// profile kept one (the keep comes before the request). A profile whose records
/// cannot be read is treated as having kept them: nothing is ever removed on
/// doubt.
fn a_list_may_have_left(profile: &Profile) -> bool {
    profile.has_kept_records().unwrap_or(true)
}

/// What a finished registration hands back to `activate`.
struct Registered {
    account: Account,
    published: Published,
    device_list_version: u64,
}

/// Publishes the bundle and the one-time prekeys of the device. The node takes
/// the bundle only after a list that names the device is stored (ADR 0014
/// section 2.4), so this goes after the list.
pub(super) async fn publish_device_keys<N: DirectoryNode>(
    directory: &mut DirectoryClient<N>,
    account: &Account,
    device_key: &DeviceAuthKey,
    profile: &Profile,
    one_time_prekeys: usize,
    clock: &dyn Clock,
) -> Result<Published, RecoveryError> {
    // A removed device publishes no bundle (ADR 0027 section 2.4).
    profile.refuse_sending_when_removed()?;
    let mut bundle = recovery_bundle(account, device_key, clock).map_err(SdkError::from)?;
    let claims = profile.prekey_id_claims().map_err(SdkError::from)?;
    let batch = one_time_prekey_batch(
        account,
        device_key,
        &mut bundle.private_prekeys,
        &directory.node_peer_id(),
        FIRST_VERSION,
        one_time_prekeys,
        &|id| claims.is_used(id),
    );
    claims.finish().map_err(SdkError::from)?;
    let batch = batch.map_err(SdkError::from)?;
    // Sealed and stored before the first byte of the bundle leaves.
    profile
        .keep_private_prekeys(&bundle.private_prekeys)
        .map_err(SdkError::from)?;
    directory.publish_bundle(bundle.device_bundle).await?;
    let receipt = directory.publish_prekeys(batch).await?;
    Ok(Published {
        account_id: *account.account_id().map_err(SdkError::from)?.as_bytes(),
        one_time_prekeys_stored: receipt.stored,
        one_time_prekeys_rejected: receipt.rejected,
        private_prekeys: bundle.private_prekeys,
    })
}
