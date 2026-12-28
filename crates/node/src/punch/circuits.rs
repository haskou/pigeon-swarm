// SPDX-License-Identifier: AGPL-3.0-only
//! The state of one relayed connection and of its punch. Each has an instance of the library
//! of its own: one instance for all of them would keep entries for connections that are long
//! gone. The instance hears of its connection and of the failure of its own dials and of
//! nothing else, so it goes away whole with this state.

use std::collections::VecDeque;

use libp2p::{
    Multiaddr, PeerId, dcutr,
    swarm::{ConnectionId, DialError, dial_opts::DialOpts},
};
use pigeon_net::dial_filter::DialPolicy;

use super::addresses::{AddressRefusal, check_named};

/// The most exchanges, each with one dial, for one relayed connection. Each end counts for
/// itself.
pub(super) const MOST_TRIES: u8 = 3;

/// A relayed connection from its security handshake to the result of its punch.
pub(super) struct Circuit {
    pub(super) peer: PeerId,
    /// Whether the peer asked for the connection. That end opens each exchange.
    pub(super) was_asked: bool,
    /// Whether this node had an address to name when the connection opened: the library
    /// names the same ones in every exchange.
    pub(super) has_address: bool,
    pub(super) library: dcutr::Behaviour,
    /// The relayed connection is closed or being closed: nothing new starts.
    pub(super) is_over: bool,
    /// The direct connection of the punch, from its dial until it failed, closed or proved
    /// itself.
    direct: Option<ConnectionId>,
    /// Dials that wait for the end of the one before. The dials of both ends end at the same
    /// moment, so the next exchange can be a little early.
    waiting: VecDeque<DialOpts>,
    dials: u8,
    /// What the peer named in the first exchange.
    first: Option<Vec<Multiaddr>>,
}

impl Circuit {
    /// A connection with `peer` that is open now.
    pub(super) const fn new(
        peer: PeerId,
        was_asked: bool,
        has_address: bool,
        library: dcutr::Behaviour,
    ) -> Self {
        Self {
            peer,
            was_asked,
            has_address,
            library,
            is_over: false,
            direct: None,
            waiting: VecDeque::new(),
            dials: 0,
            first: None,
        }
    }

    /// Nothing new starts from now on.
    pub(super) fn end(&mut self) {
        self.is_over = true;
        self.waiting.clear();
    }

    /// The library wants to dial. Nothing after the end.
    pub(super) fn wants(&mut self, dial: DialOpts) {
        if !self.is_over {
            self.waiting.push_back(dial);
        }
    }

    /// The dial to start now, one at a time.
    pub(super) fn next_dial(&mut self) -> Option<DialOpts> {
        if self.direct.is_some() {
            return None;
        }
        let dial = self.waiting.pop_front()?;
        self.direct = Some(dial.connection_id());
        self.dials += 1;
        Some(dial)
    }

    /// Whether `connection` is the direct one of this punch.
    pub(super) fn owns(&self, connection: ConnectionId) -> bool {
        self.direct == Some(connection)
    }

    /// Whether the direct connection may still open or prove itself.
    pub(super) const fn waits(&self) -> bool {
        self.direct.is_some()
    }

    /// The direct connection failed, closed or proved itself.
    pub(super) const fn settled(&mut self) {
        self.direct = None;
    }

    /// Whether another try may follow the dial that failed with `error`. A dial that a rule of
    /// this node refused is the last one.
    pub(super) const fn may_try_again(&self, error: &DialError) -> bool {
        !self.is_over && self.dials < MOST_TRIES && !matches!(error, DialError::Denied { .. })
    }

    /// Judges what the peer named for the dial that starts. A later try names only addresses
    /// of the first one.
    ///
    /// # Errors
    /// The [`AddressRefusal`] of the first rule that one address breaks.
    pub(super) fn check(
        &mut self,
        named: &[Multiaddr],
        policy: DialPolicy,
        own: &[Multiaddr],
    ) -> Result<(), AddressRefusal> {
        check_named(named, self.peer, policy, own)?;
        let first = self.first.get_or_insert_with(|| named.to_vec());
        if named.iter().all(|address| first.contains(address)) {
            Ok(())
        } else {
            Err(AddressRefusal::NotOfTheFirstTry)
        }
    }
}

#[cfg(test)]
mod tests;
