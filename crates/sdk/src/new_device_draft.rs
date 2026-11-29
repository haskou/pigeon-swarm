// SPDX-License-Identifier: AGPL-3.0-only
//! The in-memory draft of a new device (ADR 0025 section 2.8.5, "Wipe"): the implementation of the
//! ports of [`linking::DeviceDrafter`](crate::linking::DeviceDrafter) over memory, and the
//! activation that writes it to the store.
//!
//! A new device that is linking makes its profile before it is active: the root
//! key (hedged with the account's seed, ADR 0013 row 3), the database key, the
//! permanent device authentication key (hedged with the new `HK`, ADR 0013 row
//! 9), the registration id and the keys of the mailboxes it registers for the
//! reply. [`MemoryDrafter`] holds all of it **in memory only**, behind one lock:
//!
//! - nothing is on disk before [`MemoryDrafter::activate`]; the state machine of
//!   the new device's linking is in `pigeon-new-device`, which has no store or
//!   platform edge (`[direction]` of `metadata_check.py`) and a clippy ban on the file system (ADR
//!   0004 section 12), and the sdk linking files are held by the disk scan of
//!   `linking::wire::source_tests`, which is why this code lives here and not under
//!   `linking`;
//! - [`MemoryDraft::erase`](crate::linking::DeviceDraft::erase) drops every
//!   item (each is a zeroizing type) and a dropped draft erases itself too;
//! - the mailbox keys are kept sealed under the in-memory root key, as the
//!   store keeps them, so the vault can hand out an owned mailbox on every
//!   `load` without copying a secret; the vault, the draft and the drafter share
//!   the one lock, so a clone of the vault that outlives the draft finds
//!   nothing in it and refuses every call (`KeyFileError::NoProfile`).
//!
//! Activation ([`MemoryDrafter::activate`]): the database is built under a
//! staging name, the key file is created exclusively, and one rename publishes
//! the profile, so a failure at any step leaves either nothing or files that
//! this call removes again.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

mod activate;
mod carried;
mod drafter;
mod kept_records;
mod leftovers;
mod linked_facts;
mod publish;
mod secrets;
mod stage;
mod vault;

pub use self::{
    activate::ActivationError,
    drafter::{MemoryDraft, MemoryDrafter},
    leftovers::{LeftoverClass, LeftoverFiles, LeftoverReport},
    publish::{PublishKeysError, PublishedKeys, publish_new_device_keys, resume_new_device_keys},
};
pub use crate::profile::environment::DraftEnvironment;

#[cfg(test)]
mod tests;
