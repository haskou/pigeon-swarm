// SPDX-License-Identifier: AGPL-3.0-only
//! What a requester keeps and chooses from (ADR 0040 section 2.1): the targets
//! that it could not reach directly, the forwarders that a target names, and the
//! paths that it has open. None of it dials or reads a clock.

use std::{
    collections::{HashSet, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use libp2p::{Multiaddr, PeerId, multiaddr::Protocol};
use pigeon_proto::invitation::InvitationEntry;
use tokio::time::Instant;

use super::limits::ForwardingLimits;
use crate::dial_filter::{DialPolicy, check_dial, nat64_embedded};

/// The targets that are remembered as not directly reachable (ADR 0040 section 3
/// row 3).
const UNREACHABLE_ENTRIES: usize = 256;

/// The paths that a node has open as a requester (ADR 0040 section 3 row 26).
const OWN_PATHS: usize = 12;
/// The paths that a node has open to one target as a requester (ADR 0040 section 3 row 26).
pub const OWN_PATHS_TO_A_TARGET: usize = 2;

/// The targets that could not be reached directly, each for a while. At most 256
/// are kept, and the oldest leaves first.
#[derive(Debug)]
pub struct Unreachable {
    keep: Duration,
    /// Each target once, with the moment of its failure, the oldest in front.
    failed: VecDeque<(PeerId, Instant)>,
}

impl Unreachable {
    /// Keeps results for `keep`.
    #[must_use]
    pub const fn new(keep: Duration) -> Self {
        Self {
            keep,
            failed: VecDeque::new(),
        }
    }

    /// The direct round and the round of hole punching to `target` failed.
    pub fn failed(&mut self, target: PeerId, now: Instant) {
        self.connected(&target);
        self.failed.push_back((target, now));
        if self.failed.len() > UNREACHABLE_ENTRIES {
            self.failed.pop_front();
        }
    }

    /// There is a direct connection to `target`.
    pub fn connected(&mut self, target: &PeerId) {
        self.failed.retain(|(failed, _)| failed != target);
    }

    /// Whether a transfer from `target` starts with a forwarder at `now`.
    #[must_use]
    pub fn holds(&self, target: &PeerId, now: Instant) -> bool {
        self.failed
            .iter()
            .any(|(failed, at)| failed == target && now < *at + self.keep)
    }
}

/// The addresses that are taken for those of one owner: the diversity prefix of ADR 0033
/// NV 17. An IPv4 address behind NAT64 counts as that IPv4 address; the dial filter
/// refuses every other form that carries one.
#[derive(Debug, PartialEq, Eq, Hash)]
enum AddressGroup {
    /// An IPv4 /16.
    V4([u8; 2]),
    /// An IPv6 /32.
    V6([u8; 4]),
}

impl AddressGroup {
    fn of(ip: IpAddr) -> Self {
        let translated = match ip {
            IpAddr::V4(_) => None,
            IpAddr::V6(ip) => nat64_embedded(ip),
        };
        match translated.map_or(ip, IpAddr::V4) {
            IpAddr::V4(ip) => {
                let [a, b, ..] = ip.octets();
                Self::V4([a, b])
            }
            IpAddr::V6(ip) => {
                let [a, b, c, d, ..] = ip.octets();
                Self::V6([a, b, c, d])
            }
        }
    }
}

/// A forwarder as a circuit address names it.
struct Named {
    forwarder: PeerId,
    /// The address to dial, which ends in the `PeerId`.
    dial: Multiaddr,
    group: AddressGroup,
}

/// Reads `<address>/p2p/<forwarder>/p2p-circuit/p2p/<target>`, where `<address>` is an IP
/// address with `/tcp/<port>` or `/udp/<port>/quic-v1` and nothing else.
fn read_circuit(circuit: &Multiaddr, target: &PeerId) -> Option<Named> {
    let mut dial = circuit.clone();
    let is_to_the_target = dial.pop()? == Protocol::P2p(*target);
    if !is_to_the_target || dial.pop()? != Protocol::P2pCircuit {
        return None;
    }
    let Protocol::P2p(forwarder) = dial.iter().last()? else {
        return None;
    };
    InvitationEntry::from_bytes(&dial.to_vec()).ok()?;
    let ip = match dial.iter().next()? {
        Protocol::Ip4(ip) => IpAddr::V4(ip),
        Protocol::Ip6(ip) => IpAddr::V6(ip),
        _ => return None,
    };
    Some(Named {
        forwarder,
        dial,
        group: AddressGroup::of(ip),
    })
}

/// Whether `circuit` is an address of `target` behind a relay that could forward for it:
/// `<IP address>/tcp/<port>` or `<IP address>/udp/<port>/quic-v1`, and then
/// `/p2p/<relay>/p2p-circuit/p2p/<target>`. It says nothing about whether a node may dial it.
#[must_use]
pub fn names_a_forwarder(circuit: &Multiaddr, target: &PeerId) -> bool {
    read_circuit(circuit, target).is_some_and(|named| named.forwarder != *target)
}

/// The forwarders that `target` names in its signed `addresses`, each as the
/// address to dial, which ends in the `PeerId` of the forwarder.
///
/// It keeps the order of `addresses`, which the caller shuffled, and takes at
/// most as many as `limits` has. Left out are an address that is no circuit
/// address of `target` over plain TCP or QUIC, one that `policy` refuses, the node
/// `own` or the target as forwarder, a second address of one forwarder, and a second
/// one in the same IPv4 /16 or IPv6 /32.
#[must_use]
pub fn forwarders_named(
    addresses: &[Multiaddr],
    target: &PeerId,
    own: &PeerId,
    policy: DialPolicy,
    limits: &ForwardingLimits,
) -> Vec<Multiaddr> {
    let mut left_out = HashSet::from([*target, *own]);
    let mut groups = HashSet::new();
    let mut dials = Vec::new();
    for named in addresses
        .iter()
        .filter_map(|address| read_circuit(address, target))
    {
        if dials.len() == limits.forwarders_per_target() {
            break;
        }
        let is_dialed = check_dial(&named.dial, policy).is_ok();
        // Only a forwarder that is taken takes its group.
        if is_dialed && !left_out.contains(&named.forwarder) && groups.insert(named.group) {
            left_out.insert(named.forwarder);
            dials.push(named.dial);
        }
    }
    dials
}

/// The ends of one path of this node: its target and its forwarder.
type Ends = (PeerId, PeerId);

/// The paths that this node has open as a requester: 12, of which 2 go to one
/// target and those through different forwarders. Clones share the places.
#[derive(Debug, Clone, Default)]
pub struct OwnPaths {
    open: Arc<Mutex<Vec<Ends>>>,
}

impl OwnPaths {
    /// Takes a place for a path to `target` through `forwarder`, if there is one.
    #[must_use]
    pub fn take(&self, target: PeerId, forwarder: PeerId) -> Option<OwnPath> {
        let ends = (target, forwarder);
        let mut open = lock(&self.open);
        let to_the_target = open.iter().filter(|(to, _)| *to == target).count();
        let has_room = open.len() < OWN_PATHS && to_the_target < OWN_PATHS_TO_A_TARGET;
        if !has_room || open.contains(&ends) {
            return None;
        }
        open.push(ends);
        drop(open);
        Some(OwnPath {
            ends,
            open: Arc::clone(&self.open),
        })
    }
}

/// The place of one path. Dropping it gives the place back.
#[derive(Debug)]
pub struct OwnPath {
    ends: Ends,
    open: Arc<Mutex<Vec<Ends>>>,
}

impl Drop for OwnPath {
    fn drop(&mut self) {
        // No two open paths have the same ends.
        lock(&self.open).retain(|open| *open != self.ends);
    }
}

fn lock(open: &Mutex<Vec<Ends>>) -> MutexGuard<'_, Vec<Ends>> {
    open.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
