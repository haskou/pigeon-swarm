// SPDX-License-Identifier: AGPL-3.0-only
//! Activation: the draft is written to the store and becomes a [`Profile`]
//! (ADR 0025 section 2.8.5, "Success is activation"; ADR 0014 section 2.4,
//! linking order). Until this runs nothing of the draft is on disk.
//!
//! # The one entry
//!
//! [`MemoryDrafter::activate`] takes the [`Linked`] that
//! `NewDeviceLinking::wait` returned, and nothing else about the account: the
//! seed and the device id come from it, never from the caller. So a draft
//! cannot be activated after `ReplyOutcome::Sent` and before the verified
//! listing (there is no `Linked` yet), nor under a device id the caller chose.
//! Before anything is read or written it also refuses, with nothing changed
//! and the draft intact, unless the live draft is the one `Linked` holds
//! ([`ActivationError::NotTheLinkedDraft`]) and the verified `DeviceList` lists
//! that draft's device key as active at that id ([`ActivationError::NotListed`]),
//! and unless every grant the provisioning carried names a network of the
//! account ([`ActivationError::GrantNetworkNotListed`]).
//! It is the single entry that PS-699 (N8) hooks into. The device publishes its
//! bundle and one-time prekeys afterwards, with
//! [`publish_new_device_keys`](super::publish_new_device_keys): listing first,
//! bundle after (ADR 0025 section 2.8.5).
//!
//! # Order, and what a failure leaves
//!
//! 1. A path that holds anything (a database file, a directory, a link, and
//!    any entry whose state cannot be read) is refused, with
//!    [`ActivationError::AlreadyExists`] when it is there and
//!    [`ActivationError::Step`] when the stat failed; nothing is read, written
//!    or removed. An entry that cannot be inspected is never taken for a path
//!    that is free, because step 1 then removes the key file next to it.
//!    Otherwise the profile lock of the path is taken (cards PS-865, PS-866:
//!    the key file and the staging database are created, renamed and removed
//!    only under it), the path is looked at again under the lock, and the
//!    leftovers of an earlier activation that did not finish are removed: a
//!    key file without a database, and a staging database. A creator in
//!    flight in another process holds the same lock, so its key file is never
//!    taken for a leftover. Before step 5 no profile exists, so none of those
//!    can be a profile. The lock is held from here to the end: the open of
//!    step 5 is handed it and the profile keeps it, so no other handle takes
//!    it in between (holder decision SL-HOLD865, finding E7).
//! 2. The database is built **under a staging name** (`<database>.creating`):
//!    the device id, the account binding with the seed sealed under the root
//!    key in one transaction (PS-826), the device state (`store_new`, the
//!    same device key the reply offered), then for each mailbox `create`,
//!    `load` and, for each node that accepted the version, `mark_registered`
//!    with the **loaded** value (an in-memory mailbox is refused by the
//!    store, `OwnMailboxNotStored`); last, in one transaction, the two records
//!    of the linking (the version of the listing that listed the device, and,
//!    when the provisioning announced more grants than it carried, the count
//!    of the overflow, ADR 0025 section 2.8.6) and the grants the
//!    provisioning carried under the store rules of ADR 0021 section 2.5 (the
//!    `carried` module and `profile::activation_records`). `store_new` and
//!    `create` have no transaction form, so the staging database is the unit
//!    of atomicity: a failure in any of these steps leaves a staging file and
//!    nothing else.
//! 3. The key file is created exclusively. A failure leaves the staging file;
//!    losing the race to another creator is [`ActivationError::AlreadyExists`]
//!    and leaves that creator's key file alone.
//! 4. One rename moves the staging database to the database path, never onto
//!    a database file. A failure leaves the key file and the staging file.
//! 5. The draft is erased (every key is on disk now), the password the drafter
//!    held is dropped, and the profile is opened like on any start, with the
//!    password alone (as [`Profile::open`], the sealed seed of step 2, with
//!    the lock of step 1), never created: a database that is gone between the
//!    rename and the open is an error, not a fresh profile as the first device.
//!    After a crash between step 4 and this open the profile reopens the same
//!    way.
//!
//! On a failure of steps 2 to 4 the files this call made are removed, the
//! draft is intact, and the same call can be made again. If a removal fails
//! too the error is [`ActivationError::Leftover`]: the next activation at the
//! path removes the same leftovers in step 1.
//!
//! # Residual
//!
//! When both removals fail, and after a crash between steps 3 and 4, the key
//! file and the staging database stay on disk. Together they are the whole
//! profile (the root key, the device key `K`, the mailbox keys and the account
//! binding) under the password, until the next activation at that path removes
//! them. A wipe of the draft in memory cannot remove them: after such a
//! failure a wipe leaves a profile at rest that no listing admitted. The
//! attacker needs the files and the password; the files are owner-only and the
//! password is Argon2id-protected (ADR 0002). It is a residual for ADR 0025
//! section 2.8.5, not a fixed property.

use std::{fs, io, path::Path};

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::{DEVICE_ADDRESS_HASH_LEN, DeviceAuthPublicKey},
    identity_records::device_list::VerifiedDeviceList,
    seed::Seed,
};
use pigeon_platform::profile_lock::{LockError, ProfileLock};
use pigeon_proto::identity_records::NetworkId;
use pigeon_store::{
    error::StoreError,
    key_files::{FileSystem, KeyFiles, PlatformFiles},
};

use super::{
    carried,
    drafter::MemoryDrafter,
    secrets::{Secrets, locked},
    stage::build,
};
use crate::{
    linking::{Linked, ReceivedCarriedGrant},
    profile::{Profile, ProfileError, activation_records::ActivationRecords},
};

/// Why a draft was not activated. No variant carries a key, the password or
/// the seed.
#[derive(Debug, thiserror::Error)]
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
    /// active at the device id of the linking. Nothing was written and the
    /// draft is intact.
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
    /// Something is already at this path (or another creator took it first).
    /// Nothing of it was changed.
    #[error("a profile already exists at this path")]
    AlreadyExists,
    /// A step failed. The files this call made are removed and the draft is
    /// intact.
    #[error("the profile could not be written")]
    Step(#[source] StoreError),
    /// A step failed and the files it made could not all be removed. The
    /// draft is intact; the next activation at this path removes the
    /// leftovers first.
    #[error("the profile could not be written and a leftover could not be removed")]
    Leftover(#[source] StoreError),
    /// The profile is written and the draft is erased, but opening it failed
    /// (or it holds another device id than the listing gave). Open it with
    /// `Profile::open_or_create_as_device`.
    #[error("the profile is written but could not be opened")]
    NotOpened(#[source] ProfileError),
}

/// What the verified linking states about the activation. Built from a
/// [`Linked`] only (outside the tests of this module).
pub(crate) struct LinkedFacts<'a> {
    pub(crate) seed: &'a Seed,
    pub(crate) device_id: DeviceId,
    /// The device key of the draft the linking holds.
    pub(crate) offered_key: DeviceAuthPublicKey,
    /// The key the verified listing has active at `device_id`, if any.
    pub(crate) listed_key: Option<DeviceAuthPublicKey>,
    /// The grants the provisioning carried.
    pub(crate) grants: &'a [ReceivedCarriedGrant],
    /// The networks of the account's `IdentityDoc` of the provisioning.
    pub(crate) networks: &'a [NetworkId],
    /// The version of the `DeviceList` that listed the device.
    pub(crate) listed_version: u64,
    /// The `DeviceList` of the provisioning frame, verified at N2: the first
    /// observed set of the profile (ADR 0027 section 2.6).
    pub(crate) provisioning_list: &'a VerifiedDeviceList,
    /// The `DeviceList` that lists the device, observed at activation with the
    /// device's own key as the exempt listing.
    pub(crate) activation_list: &'a VerifiedDeviceList,
    /// The sender device key hash of the device that sent the provisioning
    /// (ADR 0025 section 2.8.2): the only device whose overflow batches count.
    pub(crate) initiator: [u8; DEVICE_ADDRESS_HASH_LEN],
    /// Every grant the account held when the provisioning was sent
    /// (`total_grant_count`); more than `grants` means an overflow follows.
    pub(crate) total_grants: u32,
}

impl<'a> LinkedFacts<'a> {
    fn of(linked: &'a Linked) -> Self {
        let device_id = linked.device_id();
        Self {
            seed: linked.provisioning().seed(),
            device_id,
            offered_key: *linked.draft().device_key(),
            listed_key: linked
                .device_list()
                .active_device(device_id)
                .map(|device| *device.key()),
            grants: linked.provisioning().grants(),
            networks: linked.provisioning().identity_doc().network_ids(),
            listed_version: linked.device_list().version(),
            provisioning_list: linked.provisioning().device_list(),
            activation_list: linked.device_list(),
            initiator: linked
                .provisioning()
                .initiator()
                .key()
                .device_address_hash(),
            total_grants: linked.provisioning().total_grants(),
        }
    }

    /// The records the activation writes next to the grants.
    fn records(&self) -> ActivationRecords {
        ActivationRecords::of(
            self.listed_version,
            self.initiator,
            self.total_grants,
            self.grants.len(),
        )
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
    /// Argon2id runs once more for about a second, to open the profile like on
    /// any start, so call it on a blocking thread.
    ///
    /// # Errors
    ///
    /// [`ActivationError`]; with `NotTheLinkedDraft`, `NotListed`, `Erased`,
    /// `SeedMismatch` and `AlreadyExists` nothing was written.
    pub fn activate(
        &self,
        linked: &Linked,
        database_path: &Path,
    ) -> Result<Profile, ActivationError> {
        self.activate_in(
            &LinkedFacts::of(linked),
            database_path,
            &Ports {
                files: &PlatformFiles,
                stat: &platform_stat,
            },
        )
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
        let (password, lock) = {
            let mut secrets = locked(&shared);
            let password = secrets.password.clone().ok_or(ActivationError::Erased)?;
            check_listing(&secrets, facts)?;
            check_seed(&secrets, facts.seed)?;
            carried::check_networks(facts.grants, facts.networks)?;
            let lock = write_profile(&secrets, database_path, facts, ports)?;
            // Every key is on disk: the memory copies go.
            secrets.erase();
            (password, lock)
        };
        self.slots().release(&shared);
        open_activated(database_path, &password, facts, lock)
    }
}

/// Step 5, the open: never creates, and checks the id the profile holds.
/// `lock` is the profile lock of `database_path` that steps 1 to 4 held; the
/// profile keeps it (card PS-866: no other handle takes it in between).
pub(super) fn open_activated(
    database_path: &Path,
    password: &str,
    facts: &LinkedFacts<'_>,
    lock: ProfileLock,
) -> Result<Profile, ActivationError> {
    let profile = Profile::open_with_lock(database_path, password.as_bytes(), lock)
        .map_err(ActivationError::NotOpened)?;
    let account_id = account_of(facts.seed)?;
    profile
        .check_account(&account_id)
        .map_err(ActivationError::NotOpened)?;
    if profile.device_id() == facts.device_id {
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

/// The account id of `seed`; a seed whose identity cannot be derived is a
/// seed mismatch.
fn account_of(seed: &Seed) -> Result<AccountId, ActivationError> {
    let identity = seed.identity().map_err(|_| ActivationError::SeedMismatch)?;
    let public = identity
        .public_key()
        .map_err(|_| ActivationError::SeedMismatch)?;
    Ok(AccountId::of(&public))
}

/// The first half of step 1: only a path that is certainly free goes on.
fn refuse_anything_at(
    database_path: &Path,
    stat: &dyn Fn(&Path) -> io::Result<fs::Metadata>,
) -> Result<(), ActivationError> {
    match stat(database_path) {
        Ok(_) => Err(ActivationError::AlreadyExists),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ActivationError::Step(StoreError::from(error))),
    }
}

/// Steps 1 to 4 of the module documentation. Returns the profile lock of
/// `database_path`, held since before the path was looked at again, for the
/// open of step 5.
fn write_profile(
    secrets: &Secrets,
    database_path: &Path,
    facts: &LinkedFacts<'_>,
    ports: &Ports<'_>,
) -> Result<ProfileLock, ActivationError> {
    refuse_anything_at(database_path, ports.stat)?;
    // Every file of the new profile is written and removed under its lock
    // (cards PS-865, PS-866), and the path is looked at again once it is held.
    let mut lock = ProfileLock::acquire(database_path).map_err(lock_failure)?;
    refuse_anything_at(database_path, ports.stat)?;
    let key_files = KeyFiles::new(database_path, ports.files).map_err(ActivationError::Step)?;
    key_files
        .clear_incomplete_creation(&mut lock)
        .map_err(ActivationError::Leftover)?;
    match build(
        secrets,
        database_path,
        (facts.device_id, facts.seed),
        (facts.grants, &facts.records()),
        (facts.provisioning_list, facts.activation_list),
        (&key_files, &mut lock),
    ) {
        Ok(()) => Ok(lock),
        // Another creator's key file is theirs; only the staging file is ours.
        Err(StoreError::AlreadyExists) => {
            key_files
                .remove_staging(&mut lock)
                .map_err(ActivationError::Leftover)?;
            Err(ActivationError::AlreadyExists)
        }
        Err(error) => match key_files.clear_incomplete_creation(&mut lock) {
            Ok(()) => Err(ActivationError::Step(error)),
            Err(leftover) => {
                tracing::warn!(%leftover, "a file of an activation that failed could not be removed");
                Err(ActivationError::Leftover(error))
            }
        },
    }
}

/// The activation error of a profile lock that could not be taken: a held lock
/// means another handle has a profile at the path open, or is making one.
fn lock_failure(error: LockError) -> ActivationError {
    match error {
        LockError::AlreadyHeld => ActivationError::AlreadyExists,
        LockError::Io(error) => ActivationError::Step(StoreError::from(error)),
    }
}
