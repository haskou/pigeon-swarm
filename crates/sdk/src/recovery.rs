// SPDX-License-Identifier: AGPL-3.0-only
//! Recovering an identity on a new device with the seed (flow F08, identity
//! part; spec sections 3.2 and 3.5; ADR 0011 section 2.6; ADR 0014 sections 2.4
//! and 2.9; ADR 0025 A9; card PS-026).
//!
//! Two steps, in this order, so a mistyped seed leaves nothing behind:
//!
//! 1. [`begin_recovery`] derives the account from the typed seed, fetches its
//!    `IdentityDoc` and `DeviceList` from the node and verifies both under the
//!    keys of the seed. It writes nothing to disk. A seed with a typo derives
//!    another account, no node holds its `IdentityDoc`, and the answer is
//!    [`RecoveryError::NoIdentity`]: there is no empty account and no profile.
//!    A node that holds the `IdentityDoc` but not the `DeviceList` is refused
//!    too ([`RecoveryError::DeviceListMissing`]): without the list no device id
//!    can be chosen safely.
//!    The [`RecoveryCandidate`] shows the derived [`AccountId`] so the user can
//!    check it before going on (the safety number belongs to F09, PS-027).
//! 2. [`RecoveryCandidate::activate`] makes the profile with the device id
//!    chosen once as the lowest free id of the verified list, signs
//!    `DeviceList` v+1 that keeps every entry and lists the new device key,
//!    publishes it first, then the device bundle and the one-time prekeys.
//!    `STALE` (another device published meanwhile) is answered by reading the
//!    list the node serves, joining it, and signing again above the version of
//!    the list the node serves (ADR 0014 section 2.9).
//!
//! 3. [`RecoveryCandidate::resume`] goes on with a recovery that stopped after
//!    the node took `DeviceList` v+1 (a lost answer, a list not served back, a
//!    stop before or in the middle of the bundle step): the kept profile is
//!    opened, the bundle and the one-time prekeys are published, and no
//!    `DeviceList` is signed, so the device keeps its id and the list is not
//!    published twice (card PS-693). The signed bundle and batch are kept in
//!    the profile before the first request of the step, so a step that had
//!    started is finished by sending the same bytes again (card PS-738). A
//!    kept profile whose list the node does not hold is the gated finishing and
//!    giving up below, not this call.
//! 4. A recovery that ended after a `DeviceList` of its own may have reached a
//!    node keeps its profile, marked **unconfirmed** (ADR 0025 2.8.4, the
//!    recovery paragraph, card PS-733), and the profile does not open as an
//!    identity until the mark is cleared. [`RecoveryCandidate::finish`] and
//!    [`RecoveryCandidate::give_up`] settle it behind the [`GateResult`] of
//!    the password or presence check, on the list a node serves.
//!
//! 5. A profile whose listing is confirmed, or a linked device's, can keep a
//!    publication that a node answers `STALE` with a floor beyond the re-sign
//!    window (a profile restored from a backup, whose key went on in another
//!    copy): nothing of it can be signed again and no gate reaches it.
//!    [`RecoveryCandidate::preview_stuck_publication`] shows the user what the
//!    exit would remove ([`RemovalPreview`]), and
//!    [`RecoveryCandidate::give_up_stuck_publication`] gives the key up under the
//!    same gate and removes the profile, after it proved the refusal again at the
//!    node of the kept publication (ADR 0014 section 2.9; spec section 3.8.9).
//!    The user then recovers again on the same path, with a fresh key.
//!
//! The account state and the history are recovered from the swarms by a later
//! card (PS-684). Module graph: `error`, `fetch`, `gate` ← `candidate` ←
//! `listing` ← `discard` ← `publication` ← `activate` ← `resume` ← `finish`.
//!
//! [`AccountId`]: pigeon_crypto::account::AccountId
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use pigeon_crypto::account::AccountId;

mod activate;
mod candidate;
pub(crate) mod discard;
mod error;
mod fetch;
mod finish;
mod gate;
mod listing;
mod publication;
mod resume;

#[cfg(test)]
mod tests;

/// The proof that the person typed the recovery seed of the account: the
/// recovery makes one when it holds the seed it parsed, and nothing outside
/// `crate::recovery` can (the tuple field is private), so the publication of
/// the lists of a recovery cannot be asked for by any other code (card PS-816,
/// H3). It holds the account it was made for and no seed. No `Debug`, `Clone`,
/// `Copy` or `Default`.
#[must_use = "a proof of the typed seed is consumed by the publication it gates"]
pub(crate) struct TypedSeedProof(AccountId);

impl TypedSeedProof {
    /// Spends the proof for a publication of `account_id`.
    pub(crate) fn spend_for(self, account_id: &AccountId) -> bool {
        self.0 == *account_id
    }

    /// A proof for tests that publish the lists of a recovery on a profile of
    /// their own. The product has no such call.
    #[cfg(test)]
    pub(crate) const fn for_test(account_id: AccountId) -> Self {
        Self(account_id)
    }
}

pub use crate::profile::RemovalPreview;
pub use crate::profile::own_records::MAX_LISTING_ATTEMPTS;
pub use activate::Recovered;
pub use candidate::{RecoveryCandidate, begin_recovery, begin_recovery_in};
pub use error::RecoveryError;
pub use finish::{Finish, Removal, StuckExit};
pub use gate::GateResult;
