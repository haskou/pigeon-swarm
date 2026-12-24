// SPDX-License-Identifier: AGPL-3.0-only
//! Recovering an identity on a new device with the seed (flow F08, identity part; spec sections 3.2
//! and 3.5; ADR 0011 section 2.6; ADR 0014 sections 2.4 and 2.9; ADR 0025 A9).
//!
//! Two steps, in this order, so a mistyped seed leaves nothing behind:
//! 1. [`RecoverySeed::parse`] derives the account from the typed seed with no network, and
//!    [`RecoverySeed::find`] fetches and verifies its `IdentityDoc` and `DeviceList`; neither writes
//!    to disk ([`begin_recovery`] is both in one call). A typo ends in
//!    [`RecoveryError::NoIdentity`]; a missing `DeviceList` is refused
//!    ([`RecoveryError::DeviceListMissing`]): no device id can be chosen safely.
//! 2. [`RecoveryCandidate::activate`] makes the profile with the lowest free id of the verified
//!    list, signs `DeviceList` v+1 with the new key, and publishes it, the bundle and the prekeys.
//!
//! A recovery whose own `DeviceList` may have reached a node keeps its profile **unconfirmed** (ADR
//! 0025 section 2.8.4): `resume` sends the same signed bytes again, `finish` and `give_up` settle
//! it behind the [`GateResult`]. A publication stuck beyond the re-sign window leaves by
//! [`RecoveryCandidate::give_up_stuck_publication`] (ADR 0014 section 2.13), and a device that was
//! removed before its keys went out by [`RecoveryCandidate::delete_removed_device_profile`].
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::{
    account::AccountId,
    identity_records::listing_grant::{ListingGrant, TypedSeedAct},
};

mod activate;
mod candidate;
pub(crate) mod discard;
mod error;
mod finish;
mod gate;
mod listing;
mod publication;
mod removed;
mod resume;
mod seed;

#[cfg(test)]
mod tests;

/// The proof that the person typed the recovery seed of the account: the
/// recovery makes one when it holds the seed it parsed, and nothing outside
/// `crate::recovery` can (the tuple field is private), so the publication of
/// the lists of a recovery cannot be asked for by any other code. It holds the account it was made
/// for and the listing grant of the typed seed ([`ListingGrant::of_typed_seed`], ADR 0028 section
/// 2.2 rule 2), and no seed. No `Debug`, `Clone`, `Copy` or `Default`.
#[must_use = "a proof of the typed seed is consumed by the publication it gates"]
pub(crate) struct TypedSeedProof {
    account_id: AccountId,
    grant: ListingGrant<TypedSeedAct>,
}

impl TypedSeedProof {
    /// Spends the proof for a publication of `account_id`: the grant of the
    /// typed seed when the proof was made for that account, `None` otherwise.
    pub(crate) fn spend_for(self, account_id: &AccountId) -> Option<ListingGrant<TypedSeedAct>> {
        (self.account_id == *account_id).then_some(self.grant)
    }

    /// A proof for tests that publish the lists of a recovery on a profile of
    /// their own. The product has no such call.
    #[cfg(test)]
    pub(crate) fn for_test(account: &pigeon_core::account::Account) -> Self {
        Self {
            account_id: account.account_id().expect("the test account has an id"),
            grant: crate::test_support::signing::listing_grant(account),
        }
    }
}

pub use crate::profile::own_records::MAX_LISTING_ATTEMPTS;
pub use crate::profile::{ProfileRemoved, RemovalPreview};
pub use activate::Recovered;
pub use candidate::{RecoveryCandidate, begin_recovery, begin_recovery_in};
pub use error::RecoveryError;
pub use finish::{Finish, Removal, StuckExit};
pub use gate::GateResult;
pub use seed::{FindRefused, RecoverySeed};
