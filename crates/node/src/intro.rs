// SPDX-License-Identifier: AGPL-3.0-only
//! The intro queues of the node (ADR 0021 section 2.7, card PS-499): how a
//! stranger's first message reaches a device through its custodian node.
//!
//! - [`limits`]: the validated budget, reserve, caps, expiry and rates.
//! - [`limiter`]: the three buckets that gate `ReserveIntro`.
//! - [`ledger`]: the in-memory accounting, with the per-prefix share and the
//!   per-(prefix, queue) sub-cap.
//! - `unknown_share`: what a restart counts for the blobs whose writer is not
//!   known, and how it scales the allowances down.
//! - `earmark`: the 256 KiB of the linking reserve each live temporary queue holds.
//! - [`store`]: the blobs on disk, without any source prefix.
//! - [`service`]: the handlers of `ReserveIntro`, `PutIntro`, `ReadIntro`,
//!   `ConfirmIntro` and `ConfirmLinkingIntro`, the expiry and the purge.
//! - [`blob_name`]: the name a read gives each blob and a confirm takes back
//!   (ADR 0025 section 2.8.3).
//! - [`ports`]: what the service needs.
//! - [`adapters`]: the production implementations of the ports.
//! - [`purge`]: the purge of a revoked key's queue, and the one hook that joins it
//!   with the bundle purge.
//! - [`sweep`]: the periodic expiry task and its validated interval.
//! - [`wiring`]: opens the service with the production adapters; `main` and the
//!   end-to-end tests both call it.
//!
//! The requests reach the service through `crate::mailbox_v1`. The temporary
//! queue of device linking is confirmed by `ConfirmLinkingIntro`
//! ([`IntroService::confirm_linking`], ADR 0025 section 2.8.3), a device's own
//! intro queue by `ConfirmIntro` ([`IntroService::confirm_intro`], ADR 0021
//! section 2.7); both verify the device key's proof before they delete, and
//! there is no other way to delete a named blob. The linking
//! service (`crate::linking`) gets the service from
//! [`wiring::IntroWiring::open`]: it opens a temporary queue with
//! `open_linking_queue`, which takes only the witness of a verified bundle, and
//! it alone closes one (`close_linking_queue` is crate-private).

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
mod unknown_share;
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
