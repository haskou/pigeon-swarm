// SPDX-License-Identifier: AGPL-3.0-only
//! The pairing of a listing unit with the changes its act may sign (ADR 0028
//! section 2.2 rule 2).
//!
//! A unit of a password grant signs only a [`PasswordListChange`]: the lists of
//! a linking, a revocation the user confirmed and reconcile. A unit of a typed
//! seed grant signs only a [`TypedSeedListChange`]: the lists of a recovery from
//! the seed. [`GrantedChange`] pairs them, so [`super::sign_own_list`] refuses
//! any other pairing when the caller compiles. [`OwnListChange`] stays the one
//! view the planner of a publication works with; the two `TryFrom`s turn it
//! into the change of one act and refuse a change of the other act, so a
//! caller that holds the wrong grant signs nothing.

use pigeon_crypto::{
    device::DeviceId,
    device_auth::DeviceAuthPublicKey,
    identity_records::listing_grant::{ListingUnit, PasswordAct, TypedSeedAct},
};

use super::OwnListChange;

/// An own-list change that a password confirmed again may sign: as the
/// variants of the same name of [`OwnListChange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordListChange {
    /// As [`OwnListChange::Rejoin`]: reconcile, and a revocation that settles
    /// by the join.
    Rejoin,
    /// As [`OwnListChange::ListLinked`]: step four of a linking.
    ListLinked(DeviceAuthPublicKey),
    /// As [`OwnListChange::ListedAgain`]: a later round of the same linking.
    ListedAgain {
        /// The key the earlier round listed.
        key: DeviceAuthPublicKey,
        /// The id the earlier round gave it.
        device_id: DeviceId,
    },
    /// As [`OwnListChange::RevokeChosen`].
    RevokeChosen(DeviceAuthPublicKey),
    /// As [`OwnListChange::RemoveThisDevice`].
    RemoveThisDevice(DeviceAuthPublicKey),
}

/// An own-list change that a seed typed in full may sign: as the variants of
/// the same name of [`OwnListChange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypedSeedListChange {
    /// As [`OwnListChange::Rejoin`]: a recovery that finishes or gives up with
    /// the key listed as it is.
    Rejoin,
    /// As [`OwnListChange::ListRecovering`]: the listing of a recovery.
    ListRecovering(DeviceAuthPublicKey),
    /// As [`OwnListChange::ListedAgain`]: a later round of the same recovery.
    ListedAgain {
        /// The key the earlier round listed.
        key: DeviceAuthPublicKey,
        /// The id the earlier round gave it.
        device_id: DeviceId,
    },
    /// As [`OwnListChange::RevokeOwn`].
    RevokeOwn(DeviceAuthPublicKey),
}

/// A change with the unit that signs it, of the act that may sign it. The one
/// input of [`super::sign_own_list`]: a pairing of a unit with a change of the
/// other act does not compile.
#[must_use = "a granted change is spent by the one list it signs"]
pub enum GrantedChange {
    /// A change of a password grant, with a unit of that grant.
    Password(PasswordListChange, ListingUnit<PasswordAct>),
    /// A change of a typed seed grant, with a unit of that grant.
    TypedSeed(TypedSeedListChange, ListingUnit<TypedSeedAct>),
}

impl GrantedChange {
    /// The change, in the one view the signer applies.
    #[must_use]
    pub const fn change(&self) -> OwnListChange {
        match self {
            Self::Password(change, _) => change.as_change(),
            Self::TypedSeed(change, _) => change.as_change(),
        }
    }
}

/// The refusal of a `TryFrom<OwnListChange>`: the change is one the other act
/// signs. Nothing is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the change is not one the act of this grant may sign")]
pub struct ChangeOfAnotherAct(pub OwnListChange);

impl PasswordListChange {
    /// The same change in the view of [`OwnListChange`].
    #[must_use]
    pub const fn as_change(self) -> OwnListChange {
        match self {
            Self::Rejoin => OwnListChange::Rejoin,
            Self::ListLinked(key) => OwnListChange::ListLinked(key),
            Self::ListedAgain { key, device_id } => OwnListChange::ListedAgain { key, device_id },
            Self::RevokeChosen(key) => OwnListChange::RevokeChosen(key),
            Self::RemoveThisDevice(key) => OwnListChange::RemoveThisDevice(key),
        }
    }
}

impl TypedSeedListChange {
    /// The same change in the view of [`OwnListChange`].
    #[must_use]
    pub const fn as_change(self) -> OwnListChange {
        match self {
            Self::Rejoin => OwnListChange::Rejoin,
            Self::ListRecovering(key) => OwnListChange::ListRecovering(key),
            Self::ListedAgain { key, device_id } => OwnListChange::ListedAgain { key, device_id },
            Self::RevokeOwn(key) => OwnListChange::RevokeOwn(key),
        }
    }
}

impl TryFrom<OwnListChange> for PasswordListChange {
    type Error = ChangeOfAnotherAct;

    /// The change of a password grant; a recovery change is refused.
    fn try_from(change: OwnListChange) -> Result<Self, Self::Error> {
        match change {
            OwnListChange::Rejoin => Ok(Self::Rejoin),
            OwnListChange::ListLinked(key) => Ok(Self::ListLinked(key)),
            OwnListChange::ListedAgain { key, device_id } => {
                Ok(Self::ListedAgain { key, device_id })
            }
            OwnListChange::RevokeChosen(key) => Ok(Self::RevokeChosen(key)),
            OwnListChange::RemoveThisDevice(key) => Ok(Self::RemoveThisDevice(key)),
            OwnListChange::ListRecovering(_) | OwnListChange::RevokeOwn(_) => {
                Err(ChangeOfAnotherAct(change))
            }
        }
    }
}

impl TryFrom<OwnListChange> for TypedSeedListChange {
    type Error = ChangeOfAnotherAct;

    /// The change of a typed seed grant; a linking or a revocation the user
    /// confirmed with the password is refused.
    fn try_from(change: OwnListChange) -> Result<Self, Self::Error> {
        match change {
            OwnListChange::Rejoin => Ok(Self::Rejoin),
            OwnListChange::ListRecovering(key) => Ok(Self::ListRecovering(key)),
            OwnListChange::ListedAgain { key, device_id } => {
                Ok(Self::ListedAgain { key, device_id })
            }
            OwnListChange::RevokeOwn(key) => Ok(Self::RevokeOwn(key)),
            OwnListChange::ListLinked(_)
            | OwnListChange::RevokeChosen(_)
            | OwnListChange::RemoveThisDevice(_) => Err(ChangeOfAnotherAct(change)),
        }
    }
}

#[cfg(test)]
mod tests;
