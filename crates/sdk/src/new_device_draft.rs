// SPDX-License-Identifier: AGPL-3.0-only
//! The in-memory draft of a new device (ADR 0025 section 2.8.5, "Wipe"): the
//! ports of [`linking::DeviceDrafter`](crate::linking::DeviceDrafter) over
//! memory, and the activation that writes it to the store.
//!
//! A new device that is linking makes its profile before it is active: the root
//! key (hedged with the seed, ADR 0013 row 3), the database key, the permanent
//! device authentication key (hedged with the new `HK`, ADR 0013 row 9), the
//! registration id and the keys of the mailboxes it registers for the reply.
//! [`MemoryDrafter`] holds all of it **in memory only**, behind one lock:
//! nothing is on disk before [`MemoryDrafter::activate`], and
//! [`MemoryDraft::erase`](crate::linking::DeviceDraft::erase) drops every
//! zeroizing item (ADR 0025 section 2.15 has the lock, vault and scan reasons).
//! Activation builds the database under a staging name, creates the key file
//! exclusively and publishes the profile by one rename, so a failure leaves
//! nothing or files that this call removes again.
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

pub(crate) use self::publish::resume_new_device_keys;
pub use self::{
    activate::ActivationError,
    drafter::{MemoryDraft, MemoryDrafter},
    leftovers::{LeftoverClass, LeftoverFiles, LeftoverReport},
    publish::{PublishKeysError, PublishedKeys, publish_new_device_keys},
};
pub use crate::profile::environment::ProfileEnvironment;

#[cfg(test)]
mod tests;
