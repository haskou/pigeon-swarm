// SPDX-License-Identifier: AGPL-3.0-only
//! The closed set of operations that publish the own `DeviceList`, each with
//! the witness of its own gate carried by type.

use pigeon_core::{account::Account, own_list::VerifiedOwnList};
use pigeon_crypto::{
    account::AccountId, device::DeviceId, device_auth::DeviceAuthPublicKey,
    identity_records::AccountKeys, local_protection::MonotonicClock,
};

use crate::{
    linking::{Deadline, OfferedListing},
    profile::SpentAuthorization,
    recovery::TypedSeedProof,
};

/// What every publication acts for: the account, its keys and the exact
/// `IdentityDoc` bytes the lists are kept with. Borrowed from the caller.
pub(crate) struct OwnListSubject<'a> {
    /// The account of this device, with its seed.
    pub(crate) account: &'a Account,
    /// Its id.
    pub(crate) account_id: &'a AccountId,
    /// The account's keys, from the verified `IdentityDoc` the lists verify
    /// under.
    pub(crate) keys: &'a AccountKeys,
    /// The `IdentityDoc` bytes as published, kept with every list.
    pub(crate) identity_doc_bytes: &'a [u8],
}

/// The window of a linking: the monotonic clock and the deadline of the
/// pending linking (LV10). No request starts at or after it.
pub(crate) struct LinkingWindow<'a> {
    /// The clock the deadline is read from, after the list is kept.
    pub(crate) clock: &'a dyn MonotonicClock,
    /// The deadline of the pending linking.
    pub(crate) deadline: Deadline,
}

/// The witness of the keep of a revocation the user confirmed (ADR 0027
/// section 2.3, rows "Revoking a device" and "A standby device revoking its
/// own key"): it names the one key the keep may find revoked as
/// the intended change of the operation, besides the failure-rule tombstones.
///
/// Only [`OwnListOperation::spend`] makes one, from the [`SpentAuthorization`]
/// the operation carries; the fields are private, and it has no `Debug`,
/// `Clone`, `Copy` or `Default`, so a received path and a signing path that
/// skipped the password confirmation cannot pass one to the keep.
pub(crate) struct RevocationWitness {
    revokes: Revokes,
}

/// Which key the witness stands for.
enum Revokes {
    /// The key of another device the user chose.
    Sibling(DeviceAuthPublicKey),
    /// The own key of the profile: the user removes this device.
    ThisDevice,
}

impl RevocationWitness {
    /// Spends `spent` for `subject` and makes the witness of the revocation of
    /// `revokes`.
    fn spend(
        spent: SpentAuthorization,
        subject: &OwnListSubject<'_>,
        revokes: Revokes,
    ) -> Result<Self, super::OwnListError> {
        spend_authorization(spent, subject)?;
        Ok(Self { revokes })
    }

    /// The key the revocation revokes: the chosen key of another device, or
    /// `own_key`, the device key of this profile.
    pub(crate) const fn key<'a>(
        &'a self,
        own_key: &'a DeviceAuthPublicKey,
    ) -> &'a DeviceAuthPublicKey {
        match &self.revokes {
            Revokes::Sibling(key) => key,
            Revokes::ThisDevice => own_key,
        }
    }

    /// Whether this is the removal of this device.
    pub(crate) const fn removes_this_device(&self) -> bool {
        matches!(self.revokes, Revokes::ThisDevice)
    }

    /// A witness for the unit tests of the keep: the revocation of `key`, or
    /// of this device's own key for `None`. The product has no such call.
    #[cfg(test)]
    pub(crate) fn for_test(key: Option<DeviceAuthPublicKey>) -> Self {
        Self {
            revokes: key.map_or(Revokes::ThisDevice, Revokes::Sibling),
        }
    }
}

/// What a publication of the own `DeviceList` does.
pub(crate) enum OwnListOperation<'a> {
    /// Step four of a linking: lists the key of `offered`, inside the LV10
    /// window. `fetched` is the list just fetched and `held` the one the
    /// device already held (ADR 0025 A9). The witness is the one only step
    /// four makes.
    Linking {
        /// The key the list offers, made by step four only.
        offered: &'a OfferedListing,
        /// The window the requests stay in.
        window: LinkingWindow<'a>,
        /// The list just fetched.
        fetched: &'a VerifiedOwnList,
        /// The list the device held before.
        held: &'a VerifiedOwnList,
    },
    /// Revokes the key of another device the user chose.
    DeviceRevocation(SpentAuthorization, DeviceAuthPublicKey),
    /// Revokes this device's own key (the user removes this device).
    OwnKeyRevocation(SpentAuthorization),
    /// A recovery from the seed lists its device. `first` is the list the
    /// candidate fetched.
    RecoveryListing {
        /// The typed seed.
        proof: TypedSeedProof,
        /// The device key to list.
        device_key: DeviceAuthPublicKey,
        /// The list the node served when the recovery began.
        first: &'a VerifiedOwnList,
    },
    /// A recovery that finished: reads the served list, decides and settles
    /// the key.
    RecoveryFinish(TypedSeedProof),
    /// A recovery that gives up: always ends with its key revoked.
    RecoveryGiveUp(TypedSeedProof),
    /// Reconcile, behind the gate of spec section 3.2: publishes the join of
    /// the served list, the lists in `received` and the kept list unless
    /// nothing is left to sign. Adds nothing but the offered tombstones.
    Reconcile {
        /// The authorization the caller spent for this account and device.
        spent: SpentAuthorization,
        /// The lists of the account the caller received that verify.
        received: &'a [VerifiedOwnList],
    },
}

/// How a publication ended when it took or settled a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OwnListOutcome {
    /// The node took a list this publication signed (or, for a linking whose
    /// answer was lost, serves one that lists the key).
    Published {
        /// The version of the list the node took.
        version: u64,
        /// The id a listed key was given (linking and recovery listing).
        device_id: Option<DeviceId>,
    },
    /// Nothing was published: the node already serves what the operation
    /// wants (reconcile with nothing left to sign; a revocation of a key the
    /// served list shows revoked, when no offered key is recorded, the served
    /// list holds the devices of the join and the kept list is the served one
    /// or older: otherwise the join is signed).
    Settled {
        /// The version of the served list.
        version: u64,
    },
    /// The recovery's listing is confirmed on a verified served list.
    Confirmed {
        /// The version of that list.
        list_version: u64,
    },
    /// A verified served list shows the recovering key revoked.
    KeyRevoked,
}

/// The state of an operation after its witness was spent: what the rounds
/// need and nothing that could be used to skip the gate.
pub(super) enum Work<'a> {
    Linking {
        offered: &'a OfferedListing,
        window: LinkingWindow<'a>,
    },
    /// A revocation the user confirmed, of another device or of this one.
    Revoke(RevocationWitness),
    Listing {
        device_key: DeviceAuthPublicKey,
    },
    Finish,
    GiveUp,
    Reconcile,
}

impl<'a> OwnListOperation<'a> {
    /// Spends the witness of the operation for `subject`.
    pub(super) fn spend(
        self,
        subject: &OwnListSubject<'_>,
    ) -> Result<(Work<'a>, Vec<VerifiedOwnList>), super::OwnListError> {
        match self {
            Self::Linking {
                offered,
                window,
                fetched,
                held,
            } => Ok((
                Work::Linking { offered, window },
                vec![fetched.clone(), held.clone()],
            )),
            Self::DeviceRevocation(spent, key) => {
                let witness = RevocationWitness::spend(spent, subject, Revokes::Sibling(key))?;
                Ok((Work::Revoke(witness), Vec::new()))
            }
            Self::OwnKeyRevocation(spent) => {
                let witness = RevocationWitness::spend(spent, subject, Revokes::ThisDevice)?;
                Ok((Work::Revoke(witness), Vec::new()))
            }
            Self::RecoveryListing {
                proof,
                device_key,
                first,
            } => {
                spend_proof(proof, subject)?;
                Ok((Work::Listing { device_key }, vec![first.clone()]))
            }
            Self::RecoveryFinish(proof) => {
                spend_proof(proof, subject)?;
                Ok((Work::Finish, Vec::new()))
            }
            Self::RecoveryGiveUp(proof) => {
                spend_proof(proof, subject)?;
                Ok((Work::GiveUp, Vec::new()))
            }
            Self::Reconcile { spent, received } => {
                spend_authorization(spent, subject)?;
                Ok((Work::Reconcile, received.to_vec()))
            }
        }
    }
}

/// Spends `spent` for `subject`: it must have been spent for the account and
/// the device id of the publication.
fn spend_authorization(
    spent: SpentAuthorization,
    subject: &OwnListSubject<'_>,
) -> Result<(), super::OwnListError> {
    if spent.consume_for(subject.account_id, subject.account.device_id()) {
        Ok(())
    } else {
        Err(super::OwnListError::WrongWitness)
    }
}

/// Spends `proof` for `subject`: it must have been made for the same account.
fn spend_proof(
    proof: TypedSeedProof,
    subject: &OwnListSubject<'_>,
) -> Result<(), super::OwnListError> {
    if proof.spend_for(subject.account_id) {
        Ok(())
    } else {
        Err(super::OwnListError::WrongWitness)
    }
}
