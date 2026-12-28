// SPDX-License-Identifier: AGPL-3.0-only
//! Which paths a target takes from its forwarders (ADR 0040 section 2.6). It is
//! asked three times: when a stream is negotiated, before a byte of it is read; with
//! the frame, in which the forwarder names the requester; and when the inner
//! handshake proved who that is.
//!
//! What is held is counted anew each time, from the places that still live. There are
//! at most 32 for each link.

use std::{
    collections::HashSet,
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use libp2p::{PeerId, swarm::ConnectionId};
use pigeon_net::forwarding::{ForwardingLimits, ForwardingSettings};
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind};

use crate::connection_gate::below;

/// The time in which a link brings its `deliveries_per_minute`.
const MINUTE: Duration = Duration::from_secs(60);

/// The place of one path at the target, from the negotiation of its stream until
/// this is dropped.
#[derive(Debug)]
pub struct Delivery {
    link: ConnectionId,
    place: Arc<()>,
}

impl Delivery {
    /// The connection on which the path came.
    #[must_use]
    pub const fn link(&self) -> ConnectionId {
        self.link
    }
}

/// What the target knows of the requester of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Requester {
    /// Nothing: the frame is not there yet.
    Unknown,
    /// The name that the forwarder gave.
    Named(PeerId),
    /// The peer that the handshake proved.
    Proven(PeerId),
}

/// A path that this node holds, or held until a moment ago.
#[derive(Debug)]
struct Path {
    link: ConnectionId,
    place: Weak<()>,
    requester: Requester,
}

impl Path {
    /// Whether it is a path of `link` whose requester, as far as it is known, is not in
    /// `listed`.
    #[deny(clippy::wildcard_enum_match_arm)]
    fn is_of_a_stranger(&self, link: ConnectionId, listed: &HashSet<PeerId>) -> bool {
        match self.requester {
            Requester::Unknown => false,
            Requester::Named(peer) | Requester::Proven(peer) => {
                self.link == link && !listed.contains(&peer)
            }
        }
    }
}

/// A connection over which this node takes paths.
#[derive(Debug)]
struct Link {
    connection: ConnectionId,
    /// When its rate has its whole burst again; `None` before the first delivery.
    full_at: Option<Instant>,
}

impl Link {
    /// Takes one delivery of the rate at `now`, when there is one.
    fn take_delivery(&mut self, settings: &ForwardingSettings, now: Instant) -> bool {
        // The limits are checked: a minute has at least 6 deliveries.
        let of_one = MINUTE / settings.deliveries_per_minute;
        let full_at = self.full_at.map_or(now, |full_at| full_at.max(now)) + of_one;
        let is_in_the_rate = full_at <= now + of_one * settings.delivery_burst;
        if is_in_the_rate {
            self.full_at = Some(full_at);
        }
        is_in_the_rate
    }
}

/// Gives out the places of the paths that end at this node.
#[derive(Debug)]
pub struct TargetAdmission {
    settings: ForwardingSettings,
    listed: HashSet<PeerId>,
    /// The paths of a link that peers outside `listed` can have.
    for_strangers: u32,
    links: Vec<Link>,
    paths: Vec<Path>,
}

impl TargetAdmission {
    /// No link yet. One path of each link is kept for the peers in `listed`.
    #[must_use]
    pub fn new(limits: &ForwardingLimits, listed: HashSet<PeerId>) -> Self {
        let settings = *limits.settings();
        let kept = limits.kept_for_listed(!listed.is_empty());
        Self {
            settings,
            listed,
            // One path is kept only when a link has more than one.
            for_strangers: settings.paths_per_link.saturating_sub(kept),
            links: Vec::new(),
            paths: Vec::new(),
        }
    }

    /// `connection` is a link of this node from now on: it holds a reservation
    /// there, or it dialed it to a listed peer. Returns whether it is one: a link
    /// that is told again keeps its one place, and another one needs a free place.
    pub fn link_opened(&mut self, connection: ConnectionId) -> bool {
        if self.is_link(connection) {
            return true;
        }
        let has_place = below(self.links.len(), self.settings.links);
        if has_place {
            self.links.push(Link {
                connection,
                full_at: None,
            });
        }
        has_place
    }

    /// `connection` is no link any more.
    pub fn link_closed(&mut self, connection: ConnectionId) {
        self.links.retain(|link| link.connection != connection);
    }

    /// Whether this node takes paths over `connection`.
    #[must_use]
    pub fn is_link(&self, connection: ConnectionId) -> bool {
        self.links.iter().any(|link| link.connection == connection)
    }

    /// A place for a stream that came on `connection`, before anything is read
    /// from it.
    ///
    /// # Errors
    /// [`HopCode::TargetUnavailable`]: no link, the paths of the link, its delivery
    /// rate, in this order.
    pub fn arrive(&mut self, connection: ConnectionId, now: Instant) -> Result<Delivery, HopCode> {
        self.forget_ended();
        let held = self.paths.iter().filter(|path| path.link == connection);
        let has_room = below(held.count(), self.settings.paths_per_link);
        let mut links = self.links.iter_mut();
        let link = links.find(|link| link.connection == connection);
        let is_taken = link.is_some_and(|link| has_room && link.take_delivery(&self.settings, now));
        if !is_taken {
            return Err(HopCode::TargetUnavailable);
        }
        let place = Arc::new(());
        self.paths.push(Path {
            link: connection,
            place: Arc::downgrade(&place),
            requester: Requester::Unknown,
        });
        Ok(Delivery {
            link: connection,
            place,
        })
    }

    /// The requester that `frame` names. The name is a claim of the forwarder: it
    /// refuses early and uses up nothing of the named peer.
    ///
    /// # Errors
    /// [`HopCode::TargetUnavailable`]: the kind of the frame, the paths that the
    /// named peer proved, the place kept for listed peers, in this order.
    pub fn named(&mut self, delivery: &mut Delivery, frame: &HopFrame) -> Result<PeerId, HopCode> {
        let named = PeerId::from_bytes(&frame.peer).map_err(|_| HopCode::TargetUnavailable)?;
        let is_taken =
            frame.kind == HopKind::Delivery && self.takes(delivery, named, Requester::Named(named));
        if is_taken {
            Ok(named)
        } else {
            Err(HopCode::TargetUnavailable)
        }
    }

    /// Whether the path stays open now that the handshake proved `requester`. The gate of
    /// this end asks it, before the target sends its opening frame.
    pub fn proven(&mut self, delivery: &mut Delivery, requester: PeerId) -> bool {
        self.takes(delivery, requester, Requester::Proven(requester))
    }

    /// Whether the path of `delivery` has room as one of `peer`: in the paths that this
    /// peer proved over all links, and in the paths of its link. Then `known` is what is
    /// known of its requester.
    fn takes(&mut self, delivery: &Delivery, peer: PeerId, known: Requester) -> bool {
        self.forget_ended();
        let is_this = |path: &Path| path.place.as_ptr() == Arc::as_ptr(&delivery.place);
        let others = || self.paths.iter().filter(|path| !is_this(path));
        let proven = others().filter(|path| path.requester == Requester::Proven(peer));
        let strangers = others().filter(|path| path.is_of_a_stranger(delivery.link, &self.listed));
        let has_room = below(proven.count(), self.settings.paths_per_requester)
            && (self.listed.contains(&peer) || below(strangers.count(), self.for_strangers));
        if has_room && let Some(path) = self.paths.iter_mut().find(|path| is_this(path)) {
            path.requester = known;
        }
        has_room
    }

    /// The connections that are links now.
    #[cfg(test)]
    pub(crate) fn links(&self) -> impl Iterator<Item = ConnectionId> {
        self.links.iter().map(|link| link.connection)
    }

    fn forget_ended(&mut self) {
        self.paths.retain(|path| path.place.strong_count() > 0);
    }
}
