// SPDX-License-Identifier: AGPL-3.0-only
//! The end of the use of one network on this device: one body that takes the own mailbox out of use
//! and ends what waits in that network, in the caller's transaction (ADR 0021 section 2.6.2, "The
//! end of the use of a network").
//!
//! The families, each changed by the module that owns its names: the own mailbox, which rests with
//! its key, and its write keys and registered records, which go; the admission tokens; the unsent
//! texts; the pending, queued and awaiting copies, which end in a state of the delivery table; the
//! owed acknowledgements, which are settled. What stays: contacts, history, seen ids, sessions,
//! received grants, prekeys, the signed records of the account and the record of the networks that
//! have not taken the newest revocation. No node is asked. The caller opens the transaction, so a
//! failure in any family rolls back every other.

use pigeon_core::outbox::settings::OutboxSettings;
use pigeon_proto::identity_records::NetworkId;

use crate::database::Transaction;
use crate::revocation_unreached::{self, UnreachedError};
use crate::{admission_tokens, outbox, own_mailboxes, seen_messages};

/// Whether the use of a network ends while the newest revocation of the account has not reached it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a closed choice: the caller refuses or goes on"
)]
pub enum WhenRevocationWaits {
    /// The end is refused and nothing is written.
    Refuse,
    /// The use ends. The record of the revocation stays as it is.
    GoOn,
}

/// What [`end_network_in`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "a closed set of outcomes: a caller handles each one"
)]
pub enum NetworkEnd {
    /// This device does not use the network. Nothing was written.
    NotInUse,
    /// The newest revocation has not reached the network, or it is not known whether it has. Nothing
    /// was written.
    RevocationWaits {
        /// The record that says which networks it has not reached cannot be read.
        record_unreadable: bool,
    },
    /// The use of the network ended.
    Ended(EndedNetwork),
}

/// What the end of the use of a network took away and left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "the counts of one end, read by the caller"
)]
pub struct EndedNetwork {
    /// The unsent texts of the network that were deleted.
    pub unsent_texts: usize,
    /// The pending, queued and awaiting copies of the network that ended.
    pub copies: usize,
    /// The networks this device still uses.
    pub networks_left: usize,
    /// The newest revocation has not reached the network, or that is not known.
    pub revocation_waits: bool,
}

/// Ends the use of `network` on this device at `now` (unix seconds), in the caller's transaction.
/// Its work is bounded by the caps of the outbox and of the set of seen message ids.
///
/// # Errors
///
/// [`UnreachedError::Store`]: a store failure, and
/// [`MailboxError::OwnMailboxMalformed`](crate::error::MailboxError::OwnMailboxMalformed) for an own
/// mailbox that does not decode or that rests in the network already. The caller returns the error
/// from its closure, which rolls every write back.
pub fn end_network_in(
    transaction: &Transaction<'_>,
    settings: &OutboxSettings,
    network: &NetworkId,
    when_revocation_waits: WhenRevocationWaits,
    now: u64,
) -> Result<NetworkEnd, UnreachedError> {
    if !own_mailboxes::is_in_use_in(transaction, network)? {
        return Ok(NetworkEnd::NotInUse);
    }
    let (revocation_waits, record_unreadable) = match revocation_unreached::load_in(transaction) {
        Ok(networks) => (networks.contains(network), false),
        // Not known is not "none waits".
        Err(UnreachedError::Malformed) => (true, true),
        Err(other) => return Err(other),
    };
    if revocation_waits && when_revocation_waits == WhenRevocationWaits::Refuse {
        return Ok(NetworkEnd::RevocationWaits { record_unreadable });
    }
    own_mailboxes::rest_in(transaction, network)?;
    admission_tokens::discard_network_in(transaction, network)?;
    let unsent_texts = outbox::delete_unsent_of_network_in(transaction, network)?;
    let copies = outbox::end_copies_of_network_in(transaction, settings, network, now)?;
    seen_messages::settle_network_in(transaction, network)?;
    Ok(NetworkEnd::Ended(EndedNetwork {
        unsent_texts,
        copies,
        networks_left: own_mailboxes::count_in(transaction)?,
        revocation_waits,
    }))
}

#[cfg(test)]
mod tests;
