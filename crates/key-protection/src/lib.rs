// SPDX-License-Identifier: AGPL-3.0-only
//! The key protection of a profile (ADR 0008 sections 2.3, 2.7 and 2.10; spec
//! section 3.15.7): the one place that decides how the root key of a profile is
//! protected, and the only holder of the root key itself.
//!
//! The root key lives behind [`handle::RootKeyHandle`]: its owner performs the
//! operations that use it and never obtains the key. This crate is the only
//! product caller of the crypto functions that create, unlock and re-wrap a root
//! key, of the security chip, of the T1 store's `available` and `prepare_locator`, and of the
//! attempt-list steps of the key files; one crate depends on it (ADR 0004
//! section 3, ADR 0028 section 2.5.5). A key file that names the
//! failed set-up's item makes it live, so its entry is dropped, never the item.
//!
//! The crate re-exports no item of a lower crate, and no public item names the
//! root key (`public_items.txt`, held by `tests/it/public_inventory.rs`).

pub mod binding;
mod by_kind;
pub mod change;
pub mod class;
pub mod clean_up;
pub mod confirm;
mod create;
pub mod draft;
pub mod error;
mod existing;
pub mod handle;
pub mod held_lock;
pub mod open;
pub mod password;
pub mod plan;
pub mod ports;
pub mod remove_anyway;
pub mod security_chip;
pub mod set_up;
pub mod staged;
pub mod t1_store;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod tier;
