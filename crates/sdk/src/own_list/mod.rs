// SPDX-License-Identifier: AGPL-3.0-only
//! The one publication of the account's own `DeviceList` (ADR 0025 section
//! 2.8.4, A9; ADR 0014 sections 2.4 and 2.9; ADR 0027; card PS-816).
//!
//! [`publish_own_device_list`] replaces the four loops that used to sign, keep
//! and send an own list: the linking on the existing device, the recovery's
//! listing, the recovery's rounds that finish or give up, and reconcile. A
//! revocation of a device and of the own key uses it as well. It is the only
//! place of the SDK that calls the one core signer
//! (`pigeon_core::own_list::sign_own_list`); `clippy.toml` bans the signer and
//! the two `RecordSigner` methods behind it everywhere else, and
//! `tests/clippy_disallowed.rs` proves the ban fires for every spelling.
//!
//! **A round**, always in this order (the order is one piece of code, not four
//! copies of it):
//!
//! 1. the base of the next list is built from the list this device kept and
//!    every verified list seen so far ([`Profile::next_list_base`]); the floor
//!    exists nowhere else, so a list is never signed again at a version that
//!    may have reached a node;
//! 2. the operation decides: settle (sign nothing), or sign one change;
//! 3. a removed device signs nothing, and at most [`MAX_LISTING_ATTEMPTS`]
//!    lists are signed in one publication (ADR 0025 LV15), whatever refusals
//!    come between and whatever the operation becomes on the way;
//! 4. sign; keep the exact bytes in the profile (the unsettled offered keys
//!    and the rotation mark are written in the same transaction); only then
//!    read the deadline of the linking window and send;
//! 5. an answer that asks for a merge (`STALE`, `CONFLICT`) is believed only as
//!    far as a verified list that a node serves shows it ([`proof`]);
//! 6. a revocation or a reconcile whose request got no answer is read from one
//!    fetch of the served list (`endings::learn_kept_result`): signing and
//!    sending nothing again, it ends with the list taken when the served list
//!    shows what the call wanted.
//!
//! [`publish_noting_the_keep`] is the same publication with one more fact in its
//! error: whether a keep of the call returned `Ok`, set in the engine right
//! after the keep (spec section 3.2, "A revocation that no node confirmed").
//!
//! The operations ([`OwnListOperation`]) are a closed set with the witness of
//! their own gate carried by type: one signer cannot collapse the gates of
//! PS-401 into one.
//!
//! [`Profile::next_list_base`]: crate::profile::Profile
//! [`MAX_LISTING_ATTEMPTS`]: crate::profile::own_records::MAX_LISTING_ATTEMPTS
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

mod endings;
mod engine;
mod error;
mod fetch;
mod operation;
mod plan;
mod proof;
mod sent;

pub(crate) use engine::{publish_noting_the_keep, publish_own_device_list};
pub(crate) use error::{OwnListError, PublishFailure};
pub(crate) use fetch::fetch_served;
pub(crate) use operation::{
    LinkingWindow, OwnListOperation, OwnListOutcome, OwnListSubject, RevocationWitness,
};

#[cfg(test)]
mod tests;
