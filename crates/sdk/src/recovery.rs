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
//!    stop before the bundle): the kept profile is opened, the bundle and the
//!    one-time prekeys are published, and nothing is signed, so the device
//!    keeps its id and the list is not published twice (card PS-693). A kept
//!    profile whose list the node does not hold is the gated finishing and
//!    giving up of ADR 0025 (card PS-733), not this call.
//!
//! The account state and the history are recovered from the swarms by a later
//! card (PS-684). Module graph: `error`, `fetch` ← `candidate` ← `listing` ←
//! `discard` ← `activate` ← `resume`.
//!
//! [`AccountId`]: pigeon_crypto::account::AccountId

mod activate;
mod candidate;
mod discard;
mod error;
mod fetch;
mod listing;
mod resume;

#[cfg(test)]
mod tests;

pub use crate::profile::own_records::MAX_LISTING_ATTEMPTS;
pub use activate::Recovered;
pub use candidate::{RecoveryCandidate, begin_recovery};
pub use error::RecoveryError;
