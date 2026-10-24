// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queues of the node (ADR 0021 section 2.7, card PS-499): how a
//! stranger's first message reaches a device through its custodian node.
//!
//! - [`limits`]: the validated budget, reserve, caps, expiry and rates.
//! - [`limiter`]: the three buckets that gate `ReserveIntro`.
//! - [`ledger`]: the in-memory accounting, with the per-prefix share.
//! - [`store`]: the blobs on disk, without any source prefix.
//! - [`service`]: the handlers of `ReserveIntro`, `PutIntro` and `ReadIntro`, the
//!   confirm, the expiry and the purge.
//! - [`ports`], [`purge`]: what the service needs and gives.
//!
//! Not wired yet: that is card PS-515 ("Node: wire `/pigeon/mailbox/1` intro
//! requests to `IntroService`"), which owns the `/pigeon/mailbox/1` protocol
//! handler that calls this service, the production [`ports::IntroDevices`],
//! [`ports::IntroQueueKeys`] and [`ports::IntroReadVerifier`] adapters, the
//! combined [`IntroPurge`] + bundle-purge hook with a re-purge after a join
//! commit, the periodic call of [`IntroService::expire`], and the
//! `open_linking_queue`/`close_linking_queue` calls from PS-024.

pub mod ledger;
pub mod limiter;
pub mod limits;
pub mod ports;
pub mod purge;
pub mod service;
pub mod store;

#[cfg(test)]
mod ledger_tests;
#[cfg(test)]
mod limiter_tests;
#[cfg(test)]
mod limits_tests;

pub use ledger::QueueKind;
pub use limits::{IntroLimits, IntroLimitsError, IntroSettings};
pub use purge::IntroPurge;
pub use service::{IntroPorts, IntroService, PutOutcome, ReadOutcome, Requester, ReserveOutcome};
pub use store::{IntroBlobId, IntroStore, IntroStoreError, StoredIntroBlob};
