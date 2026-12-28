// SPDX-License-Identifier: MIT
//! pigeon: R-A and R-C, this file is not in the release. What the relay leaves to the node that
//! runs it: the limits of a place, the counter of the relayed bytes, and who gets a place.

use std::{
    fmt,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use libp2p_core::Multiaddr;
use libp2p_identity::PeerId;
use libp2p_swarm::ConnectionId;
use thiserror::Error;

/// The longest duration that a message of the protocol can hold, a `u32` of seconds.
const LONGEST: Duration = Duration::from_secs(u32::MAX as u64);

/// What one reservation and one circuit may cost.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub reservation_duration: Duration,
    /// From the request for the circuit to its end, whatever its two ends do.
    pub max_circuit_duration: Duration,
    /// Both directions together.
    pub max_circuit_bytes: u64,
}

/// Limits that a relay cannot keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum InvalidLimits {
    #[error("A circuit needs a byte cap above 0.")]
    NoByteCap,
    #[error("A duration is above `u32::MAX` seconds.")]
    DurationTooLong,
}

/// Configuration for the relay [`Behaviour`](super::Behaviour).
pub struct Config {
    pub(super) limits: Limits,
    pub(super) admission: Box<dyn Admission>,
    pub(super) relayed_bytes: Arc<AtomicU64>,
}

impl Config {
    /// `relayed_bytes` grows by every byte that the relay writes to the other end of a circuit.
    pub fn new(
        limits: Limits,
        admission: impl Admission,
        relayed_bytes: Arc<AtomicU64>,
    ) -> Result<Self, InvalidLimits> {
        if limits.max_circuit_bytes == 0 {
            return Err(InvalidLimits::NoByteCap);
        }
        if limits.max_circuit_duration > LONGEST || limits.reservation_duration > LONGEST {
            return Err(InvalidLimits::DurationTooLong);
        }
        Ok(Config {
            limits,
            admission: Box::new(admission),
            relayed_bytes,
        })
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

/// Decides who gets a place at the relay. The relay itself has no cap and no rate.
///
/// Both functions run in the task of the swarm, before the relay answers or opens anything.
pub trait Admission: Send + 'static {
    /// Whether `peer` gets a reservation, or keeps the one that it holds on this connection
    /// (`renewal`). The permit of a renewal replaces the earlier one, which is dropped after it.
    fn admit_reservation(
        &mut self,
        peer: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        renewal: bool,
    ) -> Option<Permit>;

    /// Whether `source` gets a circuit to `target`, asked before the relay looks for a
    /// reservation of `target`.
    fn admit_circuit(
        &mut self,
        source: PeerId,
        connection: ConnectionId,
        address: &Multiaddr,
        target: PeerId,
    ) -> Option<Permit>;
}

/// One place at the relay. It lives inside the reservation or the circuit that it was given for,
/// and what it holds is dropped with it.
#[must_use]
pub struct Permit {
    _place: Box<dyn Send>,
}

impl Permit {
    pub fn new(place: impl Send + 'static) -> Self {
        Permit {
            _place: Box::new(place),
        }
    }
}
