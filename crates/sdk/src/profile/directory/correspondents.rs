// SPDX-License-Identifier: AGPL-3.0-only
//! The accepted correspondents of ADR 0021 section 2.5: the accounts this
//! device started a conversation with, replied to, or added as a contact. Only
//! their active devices are sent a write grant (`devices/grants/send.rs`); a stranger
//! whose first message was never answered gets none.
//!
//! The set is written only by a user action, through
//! [`Profile::add_correspondent`] and [`Profile::accept_correspondent`] (the
//! latter also seals the grants, so it is in `devices/grants/send.rs`). No
//! send and no receive path writes it (ADR 0021 section 2.5): a received first
//! message makes its sender a contact, never a correspondent. The set is kept
//! by `pigeon_store::correspondents`.
//!
//! The whole set is read by one enumeration (`grantees.rs`), which the rotation
//! of a mailbox and the linking provisioning share. The two other
//! responsibilities that read it have a file each: `carried.rs` hands the set
//! to a device of the same account (the linking carrier), and `fanout.rs` keeps
//! the fan-out state of a linked device. The test plants of the fan-out records
//! are in `fanout_plants.rs`.

use pigeon_crypto::account::AccountId;
use pigeon_store::correspondents;

use crate::{error::SdkError, profile::Profile};

impl Profile {
    /// Makes `peer` an accepted correspondent: the user started a conversation
    /// with it, replied to it, or added it as a contact. Adding an account
    /// that already is one changes nothing. Sends nothing.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed` for a stored record that
    /// is not the one the store writes (it is not overwritten), `Sqlite`.
    pub fn add_correspondent(&self, peer: &AccountId) -> Result<(), SdkError> {
        correspondents::add(&self.database, peer)?;
        Ok(())
    }

    /// Whether `peer` is an accepted correspondent.
    ///
    /// # Errors
    /// [`SdkError::Store`]: `CorrespondentMalformed`, `Sqlite`; a malformed
    /// record is never read as "not a correspondent".
    pub fn is_correspondent(&self, peer: &AccountId) -> Result<bool, SdkError> {
        Ok(correspondents::contains(&self.database, peer)?)
    }
}

mod carried;
mod fanout;
#[cfg(test)]
mod fanout_plants;

#[cfg(test)]
mod blob_probe;
#[cfg(test)]
mod tests;
