// SPDX-License-Identifier: AGPL-3.0-only
//! The one way a node sends an answer on a request-response protocol: a
//! [`CountingSender`] sends it and counts the answers that could not be sent.
//!
//! A failed `send_response` means the requester went away before the answer was
//! ready, and a peer can cause one with every request it opens (it closes its
//! stream before the answer is ready). So the failure is never returned: it is
//! only counted, and the owner of the sender writes the count as one summary
//! line a minute (spec section 4.5, "Streams per connection"). No caller can
//! log the failure, skip it or count it wrongly, because the result of a send
//! never leaves [`CountingSender::send`] and a count cannot be set from outside.

use libp2p::request_response::{self, ResponseChannel};

/// Sends answers on one protocol and counts those that could not be sent.
#[derive(Debug, Default)]
pub struct CountingSender {
    not_sent: u64,
}

impl CountingSender {
    /// A sender that has counted nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sends `response` on `channel` through `behaviour` and counts the answer
    /// when the requester went away before it could be sent. This is the only
    /// send path of the type, and it returns nothing.
    pub fn send<C>(
        &mut self,
        behaviour: &mut request_response::Behaviour<C>,
        channel: ResponseChannel<C::Response>,
        response: C::Response,
    ) where
        C: request_response::Codec + Send + Clone + 'static,
    {
        let sent = behaviour.send_response(channel, response);
        self.count(&sent);
    }

    /// Counts one answer that could not be sent: `sent` is what the swarm
    /// returned for it, and an `Err` means the requester went away.
    fn count<T>(&mut self, sent: &Result<(), T>) {
        if sent.is_err() {
            self.not_sent = self.not_sent.saturating_add(1);
        }
    }

    /// The answers that could not be sent since the last call, and starts the
    /// count again from zero.
    pub fn take_not_sent(&mut self) -> u64 {
        std::mem::take(&mut self.not_sent)
    }
}

#[cfg(test)]
mod tests;
