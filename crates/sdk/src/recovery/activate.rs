// SPDX-License-Identifier: AGPL-3.0-only
//! The second half of a recovery: make the profile, list the device, publish
//! its bundle and prekeys (spec section 3.2, flow F08).

use std::path::Path;

use pigeon_core::{account::Account, device_id::lowest_free_device_id};
use pigeon_crypto::{clock::Clock, device::DeviceId as CryptoDeviceId};

use super::{
    TypedSeedProof,
    candidate::RecoveryCandidate,
    discard::discard_new_profile,
    error::RecoveryError,
    listing::{ListingContext, publish_listing},
    publication::{KeysRequest, publish_device_keys, to_publish},
};
use crate::{
    directory::DirectoryClient,
    error::SdkError,
    identifiers::DeviceId,
    identity::{DeviceIdentity, Published},
    port::{DirectoryConnector, NetworkEntry},
    profile::Profile,
};

/// A device that recovered its account: its identity (the account, the profile
/// that keeps its keys), and what the node took. No `Debug`, `Clone` or
/// `Serialize`.
#[non_exhaustive]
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
    /// list (ADR 0025 A9; ADR 0011 section 2.6, merge list, points 2 and 4).
    ///
    /// # Errors
    /// [`RecoveryError::Sdk`] with `NoFreeDeviceId` when all 127 ids are held.
    pub fn device_id(&self) -> Result<DeviceId, RecoveryError> {
        self.crypto_device_id().map(DeviceId::from_crypto)
    }

    /// As [`RecoveryCandidate::device_id`], as the lower crates hold the id.
    fn crypto_device_id(&self) -> Result<CryptoDeviceId, RecoveryError> {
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
    /// anything is derived. The profile is made in the environment the
    /// recovery was begun in ([`begin_recovery_in`](super::begin_recovery_in));
    /// at the product cost Argon2id runs for about a second and uses 256 MiB.
    ///
    /// The first-run choice for the new profile is the one of that environment
    /// (`ProfileEnvironment::with_first_run_choice`, ADR 0008 section 2.3 rule 3):
    /// with `FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`, a T0 or T1
    /// set-up that the security chip or the OS credential store cannot serve now,
    /// and that wrote nothing but, on T1, the record of its attempt, makes a T2 profile instead.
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
    /// [`resume`](Self::resume) (it is confirmed and the bundle is missing).
    /// While the listing is unconfirmed the profile cannot be opened as an
    /// identity; once it is confirmed it opens, and
    /// [`Profile::restore_standing`](crate::Profile::restore_standing) says
    /// that its keys are not published.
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
    /// [`RecoveryError::Profile`] when the profile cannot be made (with
    /// `FirstRunChoice::FollowSelection` also for a key store that cannot
    /// answer now, `ProfileError::key_store_class`);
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
        // The check and the creation run in the environment the recovery was
        // begun in, with its first-run choice.
        Profile::check_new_in(database_path, password, &self.environment)?;
        let device_id = self.crypto_device_id()?;
        // The profile is made exclusively.
        let profile = Profile::create_with_seed_as_device(
            database_path,
            password,
            &self.seed,
            device_id,
            &self.environment,
        )?;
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
                    discard_new_profile(profile);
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
        // Before the node is reached: a batch that cannot be published is
        // refused while nothing has left the device.
        let what = to_publish(profile, one_time_prekeys)?;
        let proof = TypedSeedProof {
            account_id: self.account_id,
            grant: self.grant,
        };
        let account = Account::for_device(
            self.seed,
            profile.crypto_device_id(),
            profile.signer().registration_id(),
        );
        let node = connector
            .connect_directory(NetworkEntry::public(), &self.node_address)
            .await?;
        let mut directory = DirectoryClient::new(node);
        let device_key = profile.signer().public_key().map_err(SdkError::from)?;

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
            proof,
            &self.list,
        )
        .await?;

        // The listing is confirmed from here on (`publish_listing` cleared the
        // mark on a verified served list), and the list is at the node: every
        // error keeps the profile.
        let published = publish_device_keys(
            &mut directory,
            profile,
            what,
            &KeysRequest {
                account: &account,
                keys: self.identity_doc.keys(),
                node_address: &self.node_address,
                clock,
            },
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
