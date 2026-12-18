// SPDX-License-Identifier: AGPL-3.0-only
//! The one signer of the account's own `DeviceList` (ADR 0025 section 2.8.4, A9; ADR 0014 sections
//! 2.4 and 2.9; ADR 0027 section 2.3).
//!
//! Every own list goes through [`sign_own_list`], and the set it signs over is a [`VerifiedJoin`]
//! that only [`VerifiedOwnList`]s can build: bytes that verified under the account's keys with no
//! held list joined in. A hand-edited `DeviceSet`, the output of
//! `VerifiedDeviceList::with_trusted_revocations` and a list learned from a `STALE` answer cannot
//! reach the signer. The join has no way to add or revoke, no `Default`, no `From` and no mutable
//! access; the change is the closed [`OwnListChange`], paired with a unit of the act that may sign
//! it ([`GrantedChange`]).
//! The floor is the highest version among the lists of the join, so no caller can sign below a list
//! it holds, and the signer carries the unknown capabilities and extensions of the base into the
//! new list (spec §3.10.3, writer carry-forward). Construction is pure: nothing is sent or stored.
//! The caller keeps the bytes it publishes and signs one version once (a second signature is a
//! fork, ADR 0014 section 2.9). Notes: ADR 0011 section 2.6.7, `own_list.rs`.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    account::AccountId,
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    error::RecordError,
    identity_records::{
        AccountKeys, RecordSigner,
        device_list::{
            DeviceSet, DeviceStatus, VerifiedDeviceList,
            observation::intended::{IntendedDeviceList, ListIntent},
        },
    },
};

pub use self::granted::{
    ChangeOfAnotherAct, GrantedChange, PasswordListChange, TypedSeedListChange,
};
use crate::{account::Account, device_id::lowest_free_device_id, error::CoreError};

pub mod adoption;
mod granted;
pub mod offered;
pub mod standing;

/// A `DeviceList` of the account that verified under the account's keys with
/// no held list joined in, with the exact bytes that verified. Public data.
///
/// The bytes and the list cannot disagree: [`VerifiedOwnList::verify`] is the
/// only maker, and the list is read from the bytes.
#[derive(Clone, Debug)]
pub struct VerifiedOwnList {
    bytes: Vec<u8>,
    list: VerifiedDeviceList,
}

impl VerifiedOwnList {
    /// Verifies `bytes` under `keys`, the account's keys, by the rules a
    /// receiver applies, with no held list (so no entry of another list is
    /// joined in).
    ///
    /// # Errors
    /// The [`RecordError`] of the first check that fails.
    pub fn verify(bytes: Vec<u8>, keys: &AccountKeys) -> Result<Self, RecordError> {
        let list = VerifiedDeviceList::verify(&bytes, keys, None)?;
        Ok(Self { bytes, list })
    }

    /// The bytes as they verified, for the observation step and the keep.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The verified list.
    #[must_use]
    pub const fn list(&self) -> &VerifiedDeviceList {
        &self.list
    }

    /// The version of the list.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.list.version()
    }

    /// The devices of the list.
    #[must_use]
    pub const fn devices(&self) -> &DeviceSet {
        self.list.devices()
    }
}

/// The join of verified own lists of one account: every entry and every
/// tombstone of every list, and the highest version among them. Public data.
///
/// Only [`VerifiedJoin::of`] builds one, from [`VerifiedOwnList`]s. It has no
/// method that adds or revokes and no `Default`, `From`, `Clone`, `DerefMut`
/// or `AsMut`, so the set a signer receives is the join of lists that
/// verified, and nothing else.
#[derive(Debug)]
pub struct VerifiedJoin {
    account_id: AccountId,
    devices: DeviceSet,
    version_floor: u64,
    inputs: Vec<VerifiedDeviceList>,
}

impl VerifiedJoin {
    /// The join of `lists`, all lists of `account_id`.
    ///
    /// # Errors
    /// [`CoreError::Record`] with `InvalidJoinState` for no list at all and
    /// with `WrongAccount` for a list of another account, or when the join
    /// holds more keys than a list names.
    pub fn of(account_id: &AccountId, lists: &[&VerifiedOwnList]) -> Result<Self, CoreError> {
        if lists.is_empty() {
            return Err(RecordError::InvalidJoinState.into());
        }
        let mut devices = DeviceSet::new();
        let mut version_floor = 0;
        for own in lists {
            if own.list.account_id() != account_id {
                return Err(RecordError::WrongAccount.into());
            }
            devices = devices.merge(own.devices())?;
            version_floor = version_floor.max(own.version());
        }
        Ok(Self {
            account_id: *account_id,
            devices,
            version_floor,
            inputs: lists.iter().map(|own| own.list.clone()).collect(),
        })
    }

    /// The joined devices.
    #[must_use]
    pub const fn devices(&self) -> &DeviceSet {
        &self.devices
    }

    /// The highest version among the lists of the join: a list that follows
    /// it is signed one above (ADR 0014 section 2.9).
    #[must_use]
    pub const fn version_floor(&self) -> u64 {
        self.version_floor
    }

    /// The account of the join.
    #[must_use]
    pub const fn account_id(&self) -> &AccountId {
        &self.account_id
    }
}

/// What a signed own list changes in its join, besides the tombstones of the
/// offered keys. Closed: a new kind of change is a new variant, reviewed
/// here. The view a publication plans with; it is signed only as the
/// [`PasswordListChange`] or [`TypedSeedListChange`] of a [`GrantedChange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnListChange {
    /// Nothing: the join signed again (reconcile, and the rounds of a
    /// recovery that finishes or gives up with the key listed as it is).
    Rejoin,
    /// Lists a linked device's permanent key under the lowest free id of the
    /// join (ADR 0025 2.8.4, A9). Strict: a key the join knows in any state
    /// (active, standby or revoked) is refused, so a key an earlier, failed
    /// linking offered is never listed again by a new one.
    ListLinked(DeviceAuthPublicKey),
    /// Lists the recovering device's key under the device id of the account
    /// (flow F08, ADR 0025 2.8.4 point 1). Strict like
    /// [`OwnListChange::ListLinked`].
    ListRecovering(DeviceAuthPublicKey),
    /// Lists again, as it is, the key that an earlier round of this same
    /// publication listed and kept: adds nothing and records the key as the
    /// listed one. The caller names the key and the id from the list it kept
    /// (not from a list a node served). Refused unless the key is active under
    /// exactly `device_id` and no other key that is not revoked carries that
    /// id, so a sibling that took the id ends the publication instead of being
    /// shadowed by this signature (ADR 0011 section 2.6, merge list, point 4).
    ListedAgain {
        /// The key the earlier round listed.
        key: DeviceAuthPublicKey,
        /// The id the earlier round gave it.
        device_id: DeviceId,
    },
    /// Revokes a key of another device the user chose (spec section 3.2). The
    /// revocation is the intended change of the operation: the list records
    /// it, so the keep raises no notice for it (ADR 0027 section 2.3, row
    /// "Revoking a device").
    RevokeChosen(DeviceAuthPublicKey),
    /// Revokes this device's own key because the user removes this device
    /// (spec section 3.2; a standby device does it, spec section 3.10.4 point
    /// 4). Recorded as the intended change as [`OwnListChange::RevokeChosen`]
    /// is (ADR 0027 section 2.3, row "A standby device revoking its own key"),
    /// and a change of its own so that the keep of a recovery's revocation
    /// cannot carry it.
    RemoveThisDevice(DeviceAuthPublicKey),
    /// Revokes this device's own key in the rounds of a recovery that gives up
    /// or finds the key shared: the typed seed is its proof, and the list
    /// records no intended change (ADR 0025 2.8.4 point 2).
    RevokeOwn(DeviceAuthPublicKey),
}

impl OwnListChange {
    /// The key whose revocation this change records as the intended change of
    /// the operation, if it is one the user confirmed.
    const fn intended_revocation(self) -> Option<DeviceAuthPublicKey> {
        match self {
            Self::RevokeChosen(key) | Self::RemoveThisDevice(key) => Some(key),
            Self::Rejoin
            | Self::ListLinked(_)
            | Self::ListRecovering(_)
            | Self::ListedAgain { .. }
            | Self::RevokeOwn(_) => None,
        }
    }
}

/// An own `DeviceList` just signed: the exact bytes to keep, with the change
/// its signer recorded. Not `Clone`. Its bytes leave only through the keep,
/// as the kept list it makes of [`SignedOwnList::into_intended`].
#[derive(Debug)]
pub struct SignedOwnList {
    intended: IntendedDeviceList,
    device_id: Option<DeviceId>,
}

impl SignedOwnList {
    /// The signed list with the change that was intended (ADR 0027 section
    /// 2.3), to read.
    #[must_use]
    pub const fn intended(&self) -> &IntendedDeviceList {
        &self.intended
    }

    /// The signed list by value, for the keep that stores it and turns it
    /// into the kept list that is published.
    #[must_use]
    pub fn into_intended(self) -> IntendedDeviceList {
        self.intended
    }

    /// The version of the signed list: one above the floor of its join.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.intended.version()
    }

    /// The id a listed key was given, for [`OwnListChange::ListLinked`],
    /// [`OwnListChange::ListRecovering`] and [`OwnListChange::ListedAgain`] (the
    /// id it already held); `None` for the other changes.
    #[must_use]
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }
}

/// Signs the own `DeviceList` one above the floor of `join`, with `offered`
/// revoked and the change of `granted` applied, and records as the intended change of the
/// operation the listing of the key a list change adds, the tombstones of
/// `offered`, the keys of earlier linkings that did not settle (the failure
/// rule of A9), and the key a revocation the user confirmed revokes
/// ([`OwnListChange::RevokeChosen`], [`OwnListChange::RemoveThisDevice`]).
/// Nothing else of the join is recorded: what another device changed raises
/// its notice (ADR 0027 section 2.3).
///
/// Every call signs afresh and spends the unit of `granted`, one signature of
/// the [`ListingGrant`](pigeon_crypto::identity_records::listing_grant::ListingGrant)
/// that a password confirmation or a typed seed gave (ADR 0028 section 2.2
/// rule 2), paired by type with a change that act may sign; the caller keeps
/// the bytes before they leave and does not call this again for one version.
///
/// # Errors
/// [`CoreError::Record`] with `WrongAccount` when `join` is not a join of
/// `account`'s lists or the unit is of another account (both checked before
/// anything is signed), `VersionExhausted`
/// when the floor is `u64::MAX`, `UnknownDevice` when a key to revoke or to
/// list again is not in the join, `DeviceIdTaken` when another active key
/// holds the id of a recovering device or shares the id of a key listed again,
/// `DeviceKeyKnown` for a key a list change adds that the join knows in any
/// state and for a key listed again that is revoked, on standby or active
/// under another id, `DeviceListFull` at the cap of entries;
/// [`CoreError::NoFreeDeviceId`] when
/// every id has an active holder; [`CoreError::Crypto`] when a key cannot be
/// derived.
pub fn sign_own_list(
    account: &Account,
    join: &VerifiedJoin,
    offered: &[DeviceAuthPublicKey],
    granted: GrantedChange,
) -> Result<SignedOwnList, CoreError> {
    let change = granted.change();
    if account.account_id()? != join.account_id {
        return Err(RecordError::WrongAccount.into());
    }
    let version = join
        .version_floor
        .checked_add(1)
        .ok_or(RecordError::VersionExhausted)?;
    let mut devices = join.devices.clone();
    for key in offered {
        devices.revoke(key)?;
    }
    let (listed, device_id) = apply(account, &mut devices, change, join.version_floor)?;
    let intended_revocations: Vec<DeviceAuthPublicKey> = offered
        .iter()
        .copied()
        .chain(change.intended_revocation())
        .collect();
    let identity = account.identity()?;
    let identity_pq = account.identity_pq()?;
    let signer = RecordSigner::new(&identity, &identity_pq)?;
    let replaces: Vec<&VerifiedDeviceList> = join.inputs.iter().collect();
    let intent = ListIntent {
        listed: listed.as_ref(),
        revoked: &intended_revocations,
    };
    let intended = match granted {
        GrantedChange::Password(_, unit) => {
            signer.own_device_list(unit, version, &devices, &intent, &replaces)
        }
        GrantedChange::TypedSeed(_, unit) => {
            signer.own_device_list(unit, version, &devices, &intent, &replaces)
        }
    }?;
    Ok(SignedOwnList {
        intended,
        device_id,
    })
}

/// Applies `change` to `devices`; returns the key it listed, if any, and the
/// id the key was given. An addition at the cap compacts under `base_version`,
/// the highest version of the join (spec §3.10.4 point 7.4); a revocation
/// never compacts.
fn apply(
    account: &Account,
    devices: &mut DeviceSet,
    change: OwnListChange,
    base_version: u64,
) -> Result<(Option<DeviceAuthPublicKey>, Option<DeviceId>), CoreError> {
    match change {
        OwnListChange::Rejoin => Ok((None, None)),
        OwnListChange::ListLinked(key) => {
            let device_id = lowest_free_device_id(devices)?;
            devices.add_compacting(device_id, key, base_version)?;
            Ok((Some(key), Some(device_id)))
        }
        OwnListChange::ListRecovering(key) => {
            let device_id = account.device_id();
            devices.add_compacting(device_id, key, base_version)?;
            Ok((Some(key), Some(device_id)))
        }
        OwnListChange::ListedAgain { key, device_id } => {
            check_listed_again(devices, &key, device_id)?;
            Ok((Some(key), Some(device_id)))
        }
        OwnListChange::RevokeChosen(key)
        | OwnListChange::RemoveThisDevice(key)
        | OwnListChange::RevokeOwn(key) => {
            devices.revoke(&key)?;
            Ok((None, None))
        }
    }
}

/// Whether `key` may be listed again under `device_id`: it is active under
/// exactly that id and no other key that is not revoked carries the id.
fn check_listed_again(
    devices: &DeviceSet,
    key: &DeviceAuthPublicKey,
    device_id: DeviceId,
) -> Result<(), RecordError> {
    match devices.status(key) {
        None => return Err(RecordError::UnknownDevice),
        Some(DeviceStatus::Active(listed)) if listed == device_id => {}
        Some(_) => return Err(RecordError::DeviceKeyKnown),
    }
    let mut without_key = devices.clone();
    without_key.revoke(key)?;
    if without_key.active_key(device_id).is_some() {
        return Err(RecordError::DeviceIdTaken(device_id.get()));
    }
    Ok(())
}

/// `change` with one unit of a grant for `account` of the act that may sign
/// it (the password act when both may), as the unit tests play the act of the
/// person that gave the grant. Each call plays a new act, so a test signs as
/// many lists as it likes.
///
/// # Errors
/// [`CoreError::Crypto`] when the identity key of `account` cannot be derived.
#[cfg(test)]
pub(crate) fn granted_for_tests(
    account: &Account,
    change: OwnListChange,
) -> Result<GrantedChange, CoreError> {
    use pigeon_crypto::identity_records::listing_grant::ListingGrant;
    let identity = account.identity()?.public_key()?;
    let used_up = CoreError::Crypto(pigeon_crypto::error::CryptoError::Internal);
    if let Ok(password) = PasswordListChange::try_from(change) {
        let unit = ListingGrant::for_tests(&identity).take().ok_or(used_up)?;
        return Ok(GrantedChange::Password(password, unit));
    }
    let typed_seed = TypedSeedListChange::try_from(change).map_err(|_| used_up)?;
    let unit = ListingGrant::for_tests(&identity).take().ok_or(used_up)?;
    Ok(GrantedChange::TypedSeed(typed_seed, unit))
}

#[cfg(test)]
mod tests;
