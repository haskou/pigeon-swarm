// SPDX-License-Identifier: AGPL-3.0-only
//! Activation: the draft is stored and becomes a [`Profile`] (ADR 0025 section
//! 2.8.5).
//!
//! [`MemoryDrafter::activate`] is the one entry: it takes the [`Linked`] of
//! `NewDeviceLinking::wait` and nothing else about the account (seed and device
//! id come from it, never the caller, so no activation precedes the verified
//! listing or picks the id) and refuses, draft intact, unless the live draft is
//! the one `Linked` holds, the verified `DeviceList` lists its key as active at
//! that id, every carried grant names a network of the account, and the own
//! records verify and are the listing that listed the device.
//!
//! Order: 1 lock the path, clear leftovers; 2 staging database; 3 key file,
//! exclusively; 4 one synced rename (steps 1 to 4: `stage`); 5 erase the draft,
//! open with the password alone. A failure of steps 2 to 4 removes what the
//! call made; if a removal fails too the error is [`ActivationError::Leftover`]
//! and the next activation at the path removes the same leftovers. After a
//! failed sync of step 4 the database is there, so its key file is kept:
//! `Leftover`, and the profile opens with the password. What a failed
//! activation leaves at rest after a wipe: ADR 0025 R19.

use std::{fs, io, path::Path};

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{account::AccountId, seed::Seed};
use pigeon_platform::{profile_lock::ProfileLock, target_gate::TargetRefused};
use pigeon_store::key_files::{FileSystem, PlatformFiles};

// The facts live in their own module; the tests of the draft reach them here.
pub(crate) use super::linked_facts::LinkedFacts;
use super::{
    carried,
    drafter::MemoryDrafter,
    kept_records,
    secrets::{Secrets, locked},
    stage::{ProfileContent, write_profile},
};
use crate::error::{RecordCause, StoreCause};
use crate::{
    linking::Linked,
    profile::{
        Profile, ProfileError, devices::own_observation::ActivationLists, environment::Environment,
    },
};

/// Why a draft was not activated. No variant carries a key, the password or
/// the seed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ActivationError {
    /// The draft was erased (or never made): there is nothing to activate.
    #[error("the draft holds nothing to activate")]
    Erased,
    /// The live draft of the drafter is not the draft the linking holds (a
    /// draft of another drafter, or a draft that a newer one replaced).
    /// Nothing was written and the draft is intact.
    #[error("the live draft is not the draft of the linking")]
    NotTheLinkedDraft,
    /// The verified `DeviceList` does not list the draft's device key as
    /// active at the device id of the linking, or the signed bytes the linking
    /// holds for it are not that list (they verify to another list, with another
    /// version or other entries, or to one that does not list the key as active
    /// at the id). Nothing was written and the draft is intact.
    #[error("the verified listing does not list the key of the draft at this device id")]
    NotListed,
    /// The seed is not the one of the account the draft was made for.
    #[error("the seed is not the account of the draft")]
    SeedMismatch,
    /// A grant the provisioning carried names a network the account's
    /// `IdentityDoc` does not list (ADR 0021 section 2.5, "its network must be
    /// one that the receiver is in"). Nothing was written and the draft is
    /// intact.
    #[error("a carried grant names a network the account does not list")]
    GrantNetworkNotListed,
    /// The `IdentityDoc` of the provisioning, or the `DeviceList` that listed
    /// the device, does not verify as the account's own record (the document
    /// for the account of the seed, the list under the document's keys). The
    /// device keeps these bytes as its own records, so it keeps none that do
    /// not verify. Nothing was written and the draft is intact.
    #[error("the records of the linking do not verify as the account's own records")]
    OwnRecordsInvalid(#[source] RecordCause),
    /// Something is already at this path (or another creator took it first).
    /// Nothing of it was changed.
    #[error("a profile already exists at this path")]
    AlreadyExists,
    /// This build runs on a native target the platform does not admit yet
    /// (`pigeon_platform::target_gate`): the profile lock refused before the
    /// path was looked at again, nothing was written and the draft is intact.
    /// Prints the one line of the refusal, no path.
    #[error(transparent)]
    TargetRefused(TargetRefused),
    /// A step failed. The files this call made are removed and the draft is
    /// intact.
    #[error("the profile could not be written")]
    Step(#[source] StoreCause),
    /// A step failed and the files it made could not all be removed. The
    /// draft is intact; the next activation at this path removes the
    /// leftovers first.
    #[error("the profile could not be written and a leftover could not be removed")]
    Leftover(#[source] StoreCause),
    /// The key protection of the new profile could not be set up (ADR 0008
    /// section 2.3 rule 3): the security chip or the OS credential
    /// store cannot answer now or refused the set-up before anything was written
    /// but, on T1, the record of its attempt, or the re-wrap of the draft failed. Nothing of the profile
    /// was written and the draft is intact: retry, or link again with a drafter
    /// whose environment carries the password-only choice.
    /// `ProfileError::key_store_class` tells retry from restore.
    #[error("the key protection of the profile could not be set up")]
    KeyProtection(#[source] ProfileError),
    /// The profile is written and the draft is erased, but opening it failed
    /// (or it holds another device id than the listing gave). Open it with
    /// `Profile::open_or_create_as_device_in`.
    #[error("the profile is written but could not be opened")]
    NotOpened(#[source] ProfileError),
    /// The profile is renamed into place but the sync of its directory failed: it is the
    /// profile of a listed device, and the draft is erased. Open it with
    /// `Profile::open_or_create_as_device_in`.
    #[error("the profile is written but its directory could not be synced")]
    WrittenUnsynced(#[source] StoreCause),
}

impl ActivationError {
    /// Whether the profile is written when this error is returned: it is the profile of a listed
    /// device, so a caller tells its user to open it again and never to revoke the device (ADR
    /// 0025 R19). Every other error ends before the write or removes what the call made.
    #[must_use]
    pub const fn profile_written(&self) -> bool {
        match self {
            Self::NotOpened(_) | Self::WrittenUnsynced(_) => true,
            Self::Erased
            | Self::NotTheLinkedDraft
            | Self::NotListed
            | Self::SeedMismatch
            | Self::GrantNetworkNotListed
            | Self::OwnRecordsInvalid(_)
            | Self::AlreadyExists
            | Self::TargetRefused(_)
            | Self::Step(_)
            | Self::Leftover(_)
            | Self::KeyProtection(_) => false,
        }
    }
}

/// The two things activation asks of the platform, so a test can make either
/// fail: the file system and the stat of the database path.
pub(crate) struct Ports<'a> {
    pub(crate) files: &'a dyn FileSystem,
    /// Reads the metadata of an entry without following a link.
    pub(crate) stat: &'a dyn Fn(&Path) -> io::Result<fs::Metadata>,
}

fn platform_stat(path: &Path) -> io::Result<fs::Metadata> {
    fs::symlink_metadata(path)
}

impl MemoryDrafter {
    /// Writes the live draft to the store at `database_path` and opens the
    /// profile (see the module documentation for the single entry, the order
    /// and what a failure leaves). The seed and the device id are those of
    /// `linked`, the result of `NewDeviceLinking::wait`.
    ///
    /// The first-run choice for the new profile is the one of the environment
    /// the drafter was made in (`ProfileEnvironment::with_first_run_choice`, ADR
    /// 0008 section 2.3 rule 3): with
    /// `FirstRunChoice::PasswordOnlyIfStoreCannotAnswer`, a T0 or T1
    /// set-up that the security chip or the OS credential store cannot serve now,
    /// and that wrote nothing but, on T1, the record of its attempt, writes the draft's password-only profile instead.
    ///
    /// Argon2id runs once more for about a second, to open the profile like on
    /// any start, so call it on a blocking thread.
    ///
    /// # Errors
    ///
    /// [`ActivationError`]; with `NotTheLinkedDraft`, `NotListed`, `Erased`,
    /// `SeedMismatch` and `AlreadyExists` nothing was written; with
    /// `FirstRunChoice::FollowSelection` also [`ActivationError::KeyProtection`]
    /// for a store that cannot answer.
    pub fn activate(
        &self,
        linked: &Linked,
        database_path: &Path,
    ) -> Result<Profile, ActivationError> {
        self.activate_in(&LinkedFacts::of(linked), database_path, &platform_ports())
    }

    /// As [`MemoryDrafter::activate`] over the given facts and ports, so a test
    /// can state a listing and make a file operation fail.
    pub(crate) fn activate_in(
        &self,
        facts: &LinkedFacts<'_>,
        database_path: &Path,
        ports: &Ports<'_>,
    ) -> Result<Profile, ActivationError> {
        let shared = self.live_items().ok_or(ActivationError::Erased)?;
        let written = {
            let mut secrets = locked(&shared);
            let password = secrets.password.clone().ok_or(ActivationError::Erased)?;
            check_listing(&secrets, facts)?;
            check_seed(&secrets, facts.seed)?;
            carried::check_networks(facts.grants, facts.networks)?;
            let own_records = kept_records::verify(&secrets.account_id, facts)?;
            let content = ProfileContent {
                secrets: &secrets,
                device_id: facts.device_id,
                seed: facts.seed,
                grants: facts.grants,
                correspondents: facts.correspondents,
                records: &facts.records(),
                lists: ActivationLists {
                    provisioning: facts.provisioning_list,
                    activation: facts.activation_list,
                },
                own_records: &own_records,
            };
            let written = write_profile(
                &content,
                database_path,
                ports,
                self.environment(),
                &self.slots().leftovers,
            );
            match written {
                Ok(lock) => {
                    // Every key is on disk: the memory copies go.
                    secrets.erase();
                    Ok((password, lock))
                }
                // The profile is renamed into place: it is a listed device's, so the draft goes
                // as after a success and no retry is offered.
                Err(error @ ActivationError::WrittenUnsynced(_)) => {
                    secrets.erase();
                    Err(error)
                }
                Err(error) => return Err(error),
            }
        };
        self.slots().release(&shared);
        let (password, lock) = written?;
        open_activated_in(database_path, &password, facts, lock, self.environment())
    }
}

/// The ports of a product activation: the platform file system and the stat of
/// the path without following a link.
fn platform_ports() -> Ports<'static> {
    Ports {
        files: &PlatformFiles,
        stat: &platform_stat,
    }
}

/// Step 5 in the default environment of an open, for the unit tests of this
/// crate (see [`open_activated_in`]).
#[cfg(test)]
pub(super) fn open_activated(
    database_path: &Path,
    password: &str,
    facts: &LinkedFacts<'_>,
    lock: ProfileLock,
) -> Result<Profile, ActivationError> {
    open_activated_in(
        database_path,
        password,
        facts,
        lock,
        crate::profile::environment::ProfileEnvironment::for_open().environment(),
    )
}

/// Step 5, the open: never creates (a database gone between the rename and the open is an error,
/// not a fresh profile as the first device), opens with the password alone like on any start, and
/// checks the id the profile holds; after a crash between step 4 and this open the profile reopens
/// the same way. `lock` is the profile lock of `database_path` that steps 1 to 4 held; the profile
/// keeps it, so no other handle takes it in between.
/// `environment` is the one of the draft, which wrote the key file: the
/// profile keeps its Argon2id cost.
pub(super) fn open_activated_in(
    database_path: &Path,
    password: &str,
    facts: &LinkedFacts<'_>,
    lock: ProfileLock,
    environment: &Environment,
) -> Result<Profile, ActivationError> {
    let profile = Profile::open_with_lock_in(database_path, password.as_bytes(), lock, environment)
        .map_err(ActivationError::NotOpened)?;
    let account_id = account_of(facts.seed)?;
    profile
        .check_account(&account_id)
        .map_err(ActivationError::NotOpened)?;
    if profile.crypto_device_id() == facts.device_id {
        Ok(profile)
    } else {
        Err(ActivationError::NotOpened(ProfileError::DeviceIdMismatch))
    }
}

/// The live draft is the linked draft, and the verified listing lists its key
/// as active at the device id.
fn check_listing(secrets: &Secrets, facts: &LinkedFacts<'_>) -> Result<(), ActivationError> {
    let live_key = secrets
        .device_key
        .as_ref()
        .ok_or(ActivationError::Erased)?
        .public_key()
        .map_err(|_| ActivationError::NotTheLinkedDraft)?;
    if live_key != facts.offered_key {
        return Err(ActivationError::NotTheLinkedDraft);
    }
    if facts.listed_key == Some(live_key) {
        Ok(())
    } else {
        Err(ActivationError::NotListed)
    }
}

fn check_seed(secrets: &Secrets, seed: &Seed) -> Result<(), ActivationError> {
    if account_of(seed)? == secrets.account_id {
        Ok(())
    } else {
        Err(ActivationError::SeedMismatch)
    }
}

/// The account id of `seed`, the one of both its keys; a seed whose keys
/// cannot be derived is a seed mismatch.
fn account_of(seed: &Seed) -> Result<AccountId, ActivationError> {
    let keys = seed_account_keys(seed).map_err(|_| ActivationError::SeedMismatch)?;
    Ok(*keys.account_id())
}
