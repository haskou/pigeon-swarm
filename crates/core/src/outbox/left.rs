// SPDX-License-Identifier: AGPL-3.0-only
//! What the outbox still holds for one account after a send or a resend, as one pure value:
//! how many copies and kept texts still need a node, how many copies a node took and nothing
//! acknowledged yet, and when the next attempt may be made (ADR 0021 section 2.6.2, "What is
//! left").
//!
//! The caller reads the rows and the in-memory waits and passes them in; this module counts and
//! picks the earliest time. A copy with nothing to do before its wait ends is never reported as
//! settled: a caller stops only when [`Left::is_empty`].

/// One device address that holds copies to send (queued copies and kept texts): how many, and
/// the time in unix milliseconds at which a resend may try the address again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressToSend {
    /// The copies and kept texts of the address that no node took; at least 1.
    pub copies: usize,
    /// When the address may be tried again, in unix milliseconds: its wait end, or now.
    pub due_ms: u64,
}

/// One copy a node took that awaits its acknowledgement: when it may be sealed again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwaitingCopy {
    /// When the wait before its re-seal ends, in unix milliseconds
    /// ([`OutboxSettings::reseal_due_ms`](super::settings::OutboxSettings::reseal_due_ms)).
    pub reseal_due_ms: u64,
    /// When the address of the copy may be tried again, in unix milliseconds: a re-seal is an
    /// attempt on the address, so it waits for it too.
    pub address_due_ms: u64,
}

impl AwaitingCopy {
    /// The earliest time a resend may seal this copy again: after both waits.
    fn due_ms(&self) -> u64 {
        self.reseal_due_ms.max(self.address_due_ms)
    }
}

/// What is left for one account: the counts of the stored rows and the earliest time a resend
/// has something to do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Left {
    to_send: usize,
    awaiting: usize,
    next_attempt_ms: Option<u64>,
}

impl Left {
    /// The value for `to_send`, the addresses that hold copies or kept texts, and `awaiting`,
    /// the copies that wait for their acknowledgement. An address with no copy counts for
    /// nothing and sets no time.
    #[must_use]
    pub fn of(to_send: &[AddressToSend], awaiting: &[AwaitingCopy]) -> Self {
        let holding = to_send.iter().filter(|address| address.copies > 0);
        let send_times = holding.clone().map(|address| address.due_ms);
        let ack_times = awaiting.iter().map(AwaitingCopy::due_ms);
        Self {
            to_send: holding.fold(0, |sum, address| sum.saturating_add(address.copies)),
            awaiting: awaiting.len(),
            next_attempt_ms: send_times.chain(ack_times).min(),
        }
    }

    /// The copies and kept texts that no node took yet.
    #[must_use]
    pub const fn to_send(&self) -> usize {
        self.to_send
    }

    /// The copies a node took that no acknowledgement answered yet.
    #[must_use]
    pub const fn awaiting(&self) -> usize {
        self.awaiting
    }

    /// The earliest time, in unix milliseconds, at which a resend has something to do: an
    /// address with copies to send may be tried, or a copy awaiting its acknowledgement may be
    /// sealed again. A time not after now means the waits are over, not that a resend moves the
    /// copy: a kept text or a copy held by a closed send gate, or one of a network other than the
    /// drained one, is due at once and stays left, and so does a copy that is due early
    /// ([`OutboxSettings::is_due_early`](super::settings::OutboxSettings::is_due_early)) and past
    /// its age limit, until its own wait has passed. `None` when nothing is left.
    #[must_use]
    pub const fn next_attempt_ms(&self) -> Option<u64> {
        self.next_attempt_ms
    }

    /// Whether nothing is left: no copy to send and none awaiting its acknowledgement.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.to_send == 0 && self.awaiting == 0
    }
}

#[cfg(test)]
mod tests;
