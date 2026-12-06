// SPDX-License-Identifier: AGPL-3.0-only
//! The one publication of the account's own `DeviceList` (ADR 0025 section 2.8.4, A9; ADR 0014
//! sections 2.4 and 2.9; ADR 0027). [`publish_own_device_list`] is the one path that signs, keeps
//! and sends an own list (linking, recovery, reconcile, revocation) and the only caller of
//! `pigeon_core::own_list::sign_own_list`; `clippy.toml` bans the signer elsewhere.
//!
//! A round, always in this order and in one piece of code: the base of the next list from the kept
//! list and every verified list seen (`Profile::next_list_base`, the only floor, so a list is never
//! signed again at a version that may have reached a node); the operation decides (settle, or sign
//! one change); a removed device signs nothing, and at most `MAX_LISTING_ATTEMPTS` lists are signed
//! (ADR 0025 LV15); sign, keep the exact bytes in the profile, and only then send; a merge request
//! (`STALE`, `CONFLICT`) is believed only as far as a served verified list shows ([`proof`]).
//!
//! The operations ([`OwnListOperation`]) are a closed set that carries the witness of its own gate
//! by type. [`publish_noting_the_keep`] adds whether a keep returned `Ok` (spec section 3.2, "A
//! revocation that no node confirmed"). Further reasoning: ADR 0025 section 2.15.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

mod endings;
mod engine;
mod error;
mod fetch;
mod operation;
mod plan;
mod proof;
mod sent;

pub(crate) use endings::served_shows_revoked;
pub(crate) use engine::{publish_noting_the_keep, publish_own_device_list};
pub(crate) use error::{OwnListError, PublishFailure};
pub(crate) use fetch::fetch_served;
pub(crate) use operation::{
    LinkingWindow, OwnListOperation, OwnListOutcome, OwnListSubject, RevocationWitness,
};

#[cfg(test)]
mod tests;
