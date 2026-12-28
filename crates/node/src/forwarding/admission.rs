// SPDX-License-Identifier: AGPL-3.0-only
//! Which paths a forwarder carries (ADR 0040 section 2.6). [`ForwarderAdmission`]
//! is asked twice: when the stream of a requester is negotiated, before a byte of it
//! is read, and with the frame. No answer dials or looks up a peer.
//!
//! What is held is counted anew at each request, from the places that still live. There
//! are at most 128, and no count is kept that a missed event could falsify.

use std::{
    sync::{Arc, OnceLock, Weak},
    time::Instant,
};

use libp2p::{Multiaddr, PeerId, swarm::ConnectionId};
use pigeon_net::forwarding::{ForwardingLimits, ForwardingSettings};
use pigeon_proto::member_forwarding::{HopCode, HopFrame, HopKind};

use super::{DailyBytes, Links};
use crate::{
    connection_gate::{LevelCaps, PrefixLengths, SourceKeys, below, source_fits},
    registry::rate::{RegisterLimiter, RegisterRate},
    relay::admission::TRACKED_PREFIXES,
};

const MINUTES_PER_HOUR: u32 = 60;

/// What the forwarder counts of a path.
#[derive(Debug)]
struct Path {
    source: Option<SourceKeys>,
    /// Known once the frame is there.
    target: OnceLock<PeerId>,
}

/// The place of one path at the forwarder, from the negotiation of its stream until
/// this is dropped.
#[derive(Debug)]
pub struct Place {
    requester: PeerId,
    path: Arc<Path>,
}

impl Place {
    /// The peer at the other end of the first hop.
    #[must_use]
    pub const fn requester(&self) -> &PeerId {
        &self.requester
    }
}

/// Gives out the places of the paths that this node carries.
pub struct ForwarderAdmission {
    is_on: bool,
    settings: ForwardingSettings,
    /// The paths of one source.
    of_a_source: LevelCaps,
    /// The paths of one source to one target.
    of_a_source_to_a_target: LevelCaps,
    prefixes: PrefixLengths,
    paths: Vec<Weak<Path>>,
    /// The limiter takes every burst and rate that the checked limits have; without it
    /// no request would pass.
    requests: Option<RegisterLimiter>,
    day: DailyBytes,
    refused: u64,
}

impl ForwarderAdmission {
    /// All places are free and the bytes of the day are full at `now`. `prefixes`
    /// cuts an address to its source; a node that is not `is_on` refuses each path.
    #[must_use]
    pub fn new(
        limits: &ForwardingLimits,
        prefixes: PrefixLengths,
        is_on: bool,
        now: Instant,
    ) -> Self {
        let settings = *limits.settings();
        let per_hour = settings.requests_per_minute * MINUTES_PER_HOUR;
        let rate = RegisterRate::new(settings.request_burst, per_hour);
        Self {
            is_on,
            settings,
            of_a_source: LevelCaps::from_share(
                limits.paths_per_source().into(),
                Some(settings.max_paths.into()),
            ),
            of_a_source_to_a_target: LevelCaps::from_share(
                settings.paths_per_source_and_target.into(),
                Some(settings.paths_per_target.into()),
            ),
            prefixes,
            paths: Vec::new(),
            requests: rate
                .ok()
                .map(|rate| RegisterLimiter::new(rate, TRACKED_PREFIXES)),
            day: DailyBytes::new(limits.day_bytes(), limits.day_bytes_per_source(), now),
            refused: 0,
        }
    }

    /// The paths whose places still live. The others are forgotten.
    fn held(&mut self) -> Vec<Arc<Path>> {
        let held: Vec<_> = self.paths.iter().filter_map(Weak::upgrade).collect();
        self.paths = held.iter().map(Arc::downgrade).collect();
        held
    }

    /// A place for a stream that `requester` at `address` opened, before anything
    /// is read from it.
    ///
    /// # Errors
    /// The answer for the requester: the switch, the paths of the source prefix
    /// and in all, the request rate, the bytes of the day, in this order.
    pub fn arrive(
        &mut self,
        requester: PeerId,
        address: &Multiaddr,
        now: Instant,
    ) -> Result<Place, HopCode> {
        if !self.is_on {
            self.refused += 1;
            return Err(HopCode::ForwardingOff);
        }
        let source = self.prefixes.keys_of_multiaddr(address);
        let held = self.held();
        let sources = held.iter().map(|path| path.source);
        let has_room = source_fits(sources, source, &self.of_a_source)
            && below(held.len(), self.settings.max_paths);
        let mut is_in_the_rate = || {
            let requests = self.requests.as_mut();
            requests.is_some_and(|requests| requests.admit(source, now))
        };
        if !has_room || !is_in_the_rate() || !self.day.has_any(source, now) {
            return Err(HopCode::Busy);
        }
        let path = Arc::new(Path {
            source,
            target: OnceLock::new(),
        });
        self.paths.push(Arc::downgrade(&path));
        Ok(Place { requester, path })
    }

    /// The link on which the forwarder opens the second hop for `frame`, for the
    /// node `own`.
    ///
    /// # Errors
    /// The answer for the requester: the kind of the frame, a target that is an end
    /// of the first hop, the link, the paths of the target, in this order.
    pub fn request(
        &mut self,
        place: &mut Place,
        frame: &HopFrame,
        own: &PeerId,
        links: &Links,
    ) -> Result<ConnectionId, HopCode> {
        if frame.kind != HopKind::Request {
            return Err(HopCode::Malformed);
        }
        let target = PeerId::from_bytes(&frame.peer).map_err(|_| HopCode::Malformed)?;
        if target == place.requester || target == *own {
            return Err(HopCode::NotAllowed);
        }
        let link = links.to(&target).ok_or(HopCode::TargetUnavailable)?;
        let mut held = self.held();
        held.retain(|path| path.target.get() == Some(&target));
        let sources = held.iter().map(|path| path.source);
        let has_room = below(held.len(), self.settings.paths_per_target)
            && source_fits(sources, place.path.source, &self.of_a_source_to_a_target);
        // A place carries one path, so its target is set once.
        if !has_room || place.path.target.set(target).is_err() {
            return Err(HopCode::TargetUnavailable);
        }
        Ok(link)
    }

    /// Takes at most `wanted` bytes of the day for the path at `place`.
    pub fn carry(&mut self, place: &Place, wanted: u64, now: Instant) -> u64 {
        self.day.take(place.path.source, wanted, now)
    }

    /// The requests that were refused because the switch is off, since the start.
    #[must_use]
    pub const fn refused(&self) -> u64 {
        self.refused
    }
}
