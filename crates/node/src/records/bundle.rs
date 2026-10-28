// SPDX-License-Identifier: AGPL-3.0-only
//! The device bundle and one-time prekey store (ADR 0014 sections 2.5 to 2.7
//! and 2.10, card PS-351): what a node keeps of the static part of each
//! device's bundle and of its one-time prekeys, and how it hands them out.
//!
//! **The writer is the active holder of the device id**, from the node's join
//! of the account (`DeviceListStore::active_device`). A join that cannot be read
//! back ([`RecordStoreError::CorruptJoin`]) refuses every write and every fetch
//! of the account, with that error: a writer is never authorized from state
//! that cannot be trusted. The authorization is asked **before** the store's
//! transaction opens, for the reason of `AccountKeyLookup` (two stores that lock
//! each other would wait for each other), and **asked again inside the
//! transaction** (`authority`): a revocation that commits in between, and a new
//! holder of the id that writes after it, would otherwise let the old write
//! replace the new holder's row or floor. The writer key stored with every row
//! remains the last line: a fetch compares it with the active key.
//!
//! The order of a bundle (section 2.5): size and structure, the account, the
//! writer, the device key's `XEdDSA` signature and the two prekey signatures
//! (`VerifiedDeviceBundle::verify`), then, in the transaction, the version
//! against the floor. A prekey batch follows the order of section 2.5 "Order
//! for a prekey batch" (PS-330): structure, account and writer, the one
//! signature, the sequence floor and the byte-identical retry, and only then
//! the key forms ([`prekeys::batch`](super::prekeys)).
//!
//! A fetch hands out the oldest one-time prekey and deletes it in the same
//! transaction (`fetch`); the rate limits decide whether it may be handed
//! out at all (section 2.7). The tables belong to this module and
//! [`prekeys`](super::prekeys); revoked keys are purged by [`BundlePurge`]
//! through the `DeviceList` write, and an account's rows are deleted by
//! `IdentityDocStore::remove_account`, both in the transaction that removes
//! the authority for them. [`SqliteBundleStore::custodian_key`] answers which
//! devices this node is the intro custodian of (PS-515), from the read
//! connections only.

mod authority;
mod custodian;
mod fetch;
mod purge;
mod schema;
mod store;

#[cfg(test)]
mod custodian_progress_tests;
#[cfg(test)]
mod fetch_tests;
#[cfg(test)]
mod floor_tests;
#[cfg(test)]
mod publish_tests;
#[cfg(test)]
mod purge_tests;
#[cfg(test)]
mod removal_tests;
#[cfg(test)]
pub(in crate::records) mod test_support;

use std::time::Instant;

use pigeon_crypto::device::DeviceId;
use pigeon_proto::directory::OneTimePrekey;
use pigeon_proto::identity_records::ACCOUNT_ID_BYTES;

use super::RecordStoreError;
use super::prekeys::PrekeyPublishOutcome;
use super::refusal::Refusal;
use crate::connection_gate::SourcePrefix;

pub use purge::BundlePurge;
pub(super) use schema::{create_tables, delete_account};
pub use store::SqliteBundleStore;

/// What the node answers to a published device bundle (ADR 0014 section 2.2).
/// Each variant is one wire answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "every outcome is an answer to the publisher"]
pub enum BundlePublishOutcome {
    /// The bundle is stored: the version now served (`PublishBundleResponse`).
    Accepted {
        /// The version now stored.
        version: u64,
    },
    /// The bundle is byte-identical to the stored one: answered as applied,
    /// nothing changed (section 2.9, the device's own retry).
    Identical {
        /// The version stored.
        version: u64,
    },
    /// `STALE` with `current`: the version is at or below the floor, or equal
    /// to it with other bytes. Said only to a peer that signed with the device
    /// key (the signature is checked before the floor, section 2.5 step 5).
    Stale {
        /// The floor, the version the node holds.
        current: u64,
    },
    /// The bundle is refused: unknown account, writer not active, or invalid.
    Refused(Refusal),
}

/// What a fetch of a device's bundle gives (`FetchBundleResponse`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "a fetch is answered"]
pub enum BundleFetchOutcome {
    /// The bundle, as stored, with a one-time prekey if one was handed out.
    /// **Every reason to hand out none gives this same shape** (an exhausted
    /// pool, a requester over its limit, an unknown requester, a device that
    /// never published a pool): ADR 0014 section 2.11.
    Served {
        /// The stored `DeviceBundle`, canonical, unchanged.
        bundle: Vec<u8>,
        /// The one-time prekey handed out, deleted from the pool.
        one_time_prekey: Option<OneTimePrekey>,
    },
    /// `NOT_FOUND`: the device has no bundle written by its active holder.
    NotFound,
}

/// Port: the device bundles and one-time prekeys of the accounts on this node.
pub trait BundleStore: Send + Sync {
    /// Applies ADR 0014 sections 2.5, 2.6 and 2.9 to a received
    /// `DeviceBundle` (`PublishBundle`).
    ///
    /// # Errors
    /// [`RecordStoreError`] when the database, the key lookup or the writer
    /// authorization fails, or a stored row is corrupt. Nothing was changed.
    fn publish_bundle(&self, record: &[u8]) -> Result<BundlePublishOutcome, RecordStoreError>;

    /// Applies ADR 0014 sections 2.5 (the order of PS-330), 2.6 and 2.9 to a
    /// received `PublishPrekeysRequest` (`PublishPrekeys`).
    ///
    /// # Errors
    /// As [`BundleStore::publish_bundle`].
    fn publish_prekeys(&self, request: &[u8]) -> Result<PrekeyPublishOutcome, RecordStoreError>;

    /// The bundle of device `device_id` of `account_id` and, if the rate limits
    /// of section 2.7 allow, the oldest one-time prekey of its pool, deleted in
    /// the same transaction (`FetchBundle`). `requester` is the source prefix of
    /// the connection as the gate cut it; `None` (a connection with no IP
    /// source) is never given a one-time prekey. `now` is the time of the
    /// request, for the limits.
    ///
    /// # Errors
    /// As [`BundleStore::publish_bundle`]. Nothing was handed out and nothing
    /// was charged to the limits.
    fn fetch_bundle(
        &self,
        account_id: &[u8; ACCOUNT_ID_BYTES],
        device_id: DeviceId,
        requester: Option<SourcePrefix>,
        now: Instant,
    ) -> Result<BundleFetchOutcome, RecordStoreError>;
}
