// SPDX-License-Identifier: AGPL-3.0-only
//! The bytes of the objects that one network serves in 24 hours. A block is paid whole or not
//! given, and what is refused costs nothing.

use std::time::Instant;

use libp2p::PeerId;

use super::{Day, PeerShares, SourceShares};
use crate::connection_gate::SourceKeys;

/// A peer, a source prefix and all forwarded paths together have one of so many parts of the
/// day each, and one part is kept for the listed peers.
const PARTS_OF_A_DAY: u64 = 8;

/// What a request costs the shares of a stranger at least, whatever the answer is. The first
/// blocks of the answer are paid with it.
const LEAST_CHARGE: u64 = 64 * 1024;

/// Who pays for an answer.
#[derive(Clone, Copy)]
pub(crate) enum Payer {
    /// A peer that the owner lists: it has no share, only the day ends it.
    Listed(PeerId),
    /// Any other peer. It pays from its own share and from the one of its source.
    Stranger {
        /// The peer that was proven.
        peer: PeerId,
        /// Where it connects from; `None` for the one share of all forwarded paths.
        source: Option<SourceKeys>,
    },
}

impl Payer {
    /// The peer that asks.
    pub(crate) const fn peer(&self) -> PeerId {
        match self {
            Self::Listed(peer) | Self::Stranger { peer, .. } => *peer,
        }
    }
}

/// A request that was admitted, with what is left of its first payment. It belongs to one
/// answer.
pub(crate) struct ServedRequest {
    payer: Payer,
    prepaid: u64,
}

/// The buckets of one network.
pub(crate) struct ServedBytes {
    day: Day,
    /// The end of the day that only listed peers get.
    kept: u64,
    peers: PeerShares,
    sources: SourceShares,
}

impl ServedBytes {
    /// Full buckets for `day` bytes. An eighth of them is kept when `has_listed_peers`.
    pub(crate) fn new(day: u64, has_listed_peers: bool, now: Instant) -> Self {
        let part = day / PARTS_OF_A_DAY;
        Self {
            day: Day::new(day, now),
            kept: if has_listed_peers { part } else { 0 },
            peers: PeerShares::new(part),
            sources: SourceShares::new(part, day),
        }
    }

    /// Admits a request of `payer` that finds room for the least charge everywhere, and takes
    /// that charge from its shares. The day pays for blocks only. `None` over any limit.
    pub(crate) fn admit(&mut self, payer: Payer, now: Instant) -> Option<ServedRequest> {
        let has_room =
            self.day_has(payer, LEAST_CHARGE, now) && self.charge_shares(payer, LEAST_CHARGE, now);
        has_room.then_some(ServedRequest {
            payer,
            prepaid: LEAST_CHARGE,
        })
    }

    /// Pays for a whole block of `len` bytes of `request`, or for nothing.
    #[must_use = "a block that is not paid must not be sent"]
    pub(crate) fn take_block(
        &mut self,
        request: &mut ServedRequest,
        len: u64,
        now: Instant,
    ) -> bool {
        let prepaid = request.prepaid.min(len);
        let is_paid = self.day_has(request.payer, len, now)
            && self.charge_shares(request.payer, len - prepaid, now);
        if is_paid {
            self.day.charge(len, now);
            request.prepaid -= prepaid;
        }
        is_paid
    }

    /// Whether the day has `bytes` for `payer`.
    fn day_has(&self, payer: Payer, bytes: u64, now: Instant) -> bool {
        let kept = match payer {
            Payer::Listed(_) => 0,
            Payer::Stranger { .. } => self.kept,
        };
        self.day.left(now) >= bytes.saturating_add(kept)
    }

    /// Takes `bytes` from both shares of `payer`, or nothing when one of them has fewer.
    fn charge_shares(&mut self, payer: Payer, bytes: u64, now: Instant) -> bool {
        let Payer::Stranger { peer, source } = payer else {
            return true;
        };
        let left = self.peers.left(&peer, now);
        if left.min(self.sources.left(source, now)) < bytes {
            return false;
        }
        self.peers.charge(peer, bytes, now);
        self.sources.charge(source, bytes, now);
        true
    }
}

#[cfg(test)]
mod tests;
