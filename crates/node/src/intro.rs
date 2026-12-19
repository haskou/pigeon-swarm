// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queues of the node (ADR 0021 section 2.7): how a stranger's first message reaches
//! a device through its custodian node.
//!
//! - [`limits`], [`limiter`], [`ledger`], `unknown_share`, `earmark`: the validated budget and
//!   caps, the buckets that gate `ReserveIntro`, and the in-memory accounting.
//! - [`store`] and [`blob_name`]: the blobs on disk without any source prefix, and the name a
//!   read gives each blob and a confirm takes back (ADR 0025 section 2.8.3).
//! - [`service`], [`ports`], [`adapters`], [`purge`], [`sweep`], [`wiring`]: the handlers and
//!   what they need, the purge of a revoked key's queue, the periodic expiry and the opening.
//!
//! A named blob is deleted only by `ConfirmIntro` or `ConfirmLinkingIntro`, after the device
//! key's proof. The linking service opens a temporary queue with `open_linking_queue` (only the
//! witness of a verified bundle) and alone closes one (`close_linking_queue` is crate-private).
//!
//! [`wiring::IntroWiring::open`]: it opens a temporary queue with

pub mod adapters;
pub mod blob_name;
mod earmark;
pub mod ledger;
pub mod limiter;
pub mod limits;
pub mod ports;
pub mod purge;
pub mod service;
pub mod store;
pub mod sweep;
pub(crate) mod unknown_share;
pub mod wiring;

#[cfg(test)]
mod earmark_tests;
#[cfg(test)]
mod ledger_restart_tests;
#[cfg(test)]
mod ledger_subcap_tests;
#[cfg(test)]
mod ledger_tests;
#[cfg(test)]
mod limiter_tests;
#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod store_policy_tests;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod unknown_share_tests;

pub use earmark::EARMARK_BYTES;
pub use ledger::QueueKind;
pub use limits::{IntroLimits, IntroLimitsError, IntroSettings};
pub use purge::{CombinedPurge, IntroPurge, IntroPurgeAlreadyBound};
pub use service::{
    ConfirmOutcome, IntroBlob, IntroPorts, IntroService, IntroSetupError, LinkingReserveFull,
    PutOutcome, ReadOutcome, Requester, ReserveOutcome,
};
pub use store::{IntroBlobId, IntroStore, IntroStoreError, StoredIntroBlob};
