// SPDX-License-Identifier: AGPL-3.0-only
//! The one place that decides how a profile's root key is protected (ADR 0008
//! sections 2.3, 2.7 and 2.10; card PS-959, holder notes SL-HOLD-PS959,
//! SL-HOLD-PS959-r2 and SL-HOLD-PS959-r3, which wins where they differ).
//!
//! Private to the crate, and the only product caller in it of the crypto
//! functions that create, unlock and re-wrap a root key, of the T1 store's
//! `available` and `prepare_locator`, and of the attempt-list steps of the store
//! (`KeyFiles::record_attempt`, `create_t1`, `create_staging_database_for_attempt`
//! and `clean_up_attempts`). The bans of `crates/sdk/clippy.toml` hold every other
//! site out, so no later path of the crate can write a lower tier than the
//! selection gives, or remove an item of the credential store (holder H13).
//!
//! - [`plan`]: the tier of a first run (rule 3), with the explicit choice of the
//!   caller ([`FirstRunChoice`]) and the tier a key file names ([`KeyProtection`]);
//! - [`set_up`]: the key files of a new profile, and of a linked device at its
//!   activation, in the order of ADR 0008 section 2.10: the name is prepared, its
//!   record made durable, then the item stored, then the locator and the key
//!   file written, all under one borrow of the profile lock;
//! - [`staged`]: the one staged creation of a profile, for the identity, a
//!   recovery and a link: the staging database, its records, the key file, the
//!   promotion and the undoing of a failure, in the order of spec section 3.15.7;
//! - [`unlock`]: the dispatch of an unlock by the kind of the key file (section
//!   2.7 rule 4);
//! - [`change`]: the change of the local password, dispatched by the same kind
//!   byte (card PS-023, flow F05): the one product caller of `change_password` and
//!   `change_password_with_factor`;
//! - [`clean_up`]: the one clean-up of the attempt list, after a successful
//!   unlock, before a T1 record and after each clearing of an incomplete
//!   creation, and that one clearing, for a creation and an activation alike;
//! - [`class`]: what the user is told (section 2.3 rule 1): retry or restore;
//! - [`remove_anyway`]: the confirmed forgetting of the unanswered attempts of a
//!   profile path whose key store is gone (spec section 3.15.7, "Remove anyway"):
//!   the only product caller of `KeyFiles::remove_anyway`,
//!   `KeyFiles::remove_anyway_preview` and of the confirmation value.
//!
//! The SDK never removes an item itself: the item of a set-up that failed is
//! named by its attempt entry, and the next clean-up at that path removes it. A
//! key file that names the item makes it live, so the clean-up drops its entry
//! and never removes it (holder SL-HOLD-PS959-r3 H9).

// The negative control of the ban on `draft_root_key`, a crate-private function
// that no example can reach: compiled only for the tests with the
// `lint-negative-controls` feature, which only `tests/key_protection_bans.rs`
// turns on, on the command line.
#[cfg(all(test, feature = "lint-negative-controls"))]
mod ban_control;
mod change;
mod class;
mod clean_up;
mod plan;
mod remove_anyway;
mod set_up;
mod staged;
mod unlock;

pub(super) use change::change_password;
#[cfg(test)]
pub(super) use change::rewrap_root_key;
pub use class::{KeyStoreClass, SetUpRefusal};
pub(super) use clean_up::clean_up_key_store;
#[cfg(test)]
pub(crate) use clean_up::clean_up_under_lock;
pub(crate) use clean_up::{
    Clearing, ClearingError, clear_a_leftover_key_file, clear_incomplete_creation, find_a_leftover,
};
pub(super) use plan::check_first_run;
pub use plan::{FirstRunChoice, KeyProtection};
pub use remove_anyway::{ForgetError, ForgetOutcome, ForgetReport, forget_key_store_attempts};
pub(crate) use set_up::{DraftKeys, begin_linked_t1, draft_root_key, write_new_key_files};
pub(crate) use staged::{Failed, KeyFileTier, Left, NewKeys, StagedFailure, create_staged};
pub(super) use unlock::unlock_root_key;
