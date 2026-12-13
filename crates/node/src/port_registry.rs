// SPDX-License-Identifier: AGPL-3.0-only
//! The port registry: no two listeners of a node process hold the same
//! `(protocol, port)` (networks design section 4.2.2, ADR 0003 findings F3 and
//! F4).
//!
//! `libp2p-tcp` sets `SO_REUSEPORT` on its listeners, so a second TCP listen on
//! a port that is in use succeeds and the operating system then shares the
//! incoming connections out between the two. The registry refuses it before
//! the listen: a port is claimed as a [`PortLease`], and dropping the lease
//! (the listener is gone, for example a QUIC listener turned off) returns the
//! pair to the registry. Before it grants a pair, the registry also asks the
//! operating system through a [`PortProbe`] whether another process holds the
//! port; the probe binds without `SO_REUSEPORT`, so it sees a listener that
//! `libp2p-tcp` opened.
//!
//! The registry is a map and a probe: it holds no secret, writes nothing to
//! disk and starts empty with the process.

use std::{
    collections::HashSet,
    fmt,
    io::ErrorKind,
    net::{IpAddr, SocketAddr, TcpListener, UdpSocket},
    sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError},
};

use crate::config::PortRange;

/// The transport of a port: TCP and UDP ports are separate pairs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortProtocol {
    /// A TCP listener.
    Tcp,
    /// A UDP listener, which is what QUIC runs on.
    Udp,
}

impl fmt::Display for PortProtocol {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

/// Why the registry refused a port. The text names the protocol and the port.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    /// Another listener of this node process holds the pair.
    #[error("{protocol} port {port} is already held by another listener of this node")]
    Held {
        /// The protocol of the refused pair.
        protocol: PortProtocol,
        /// The refused port.
        port: u16,
    },
    /// Another process holds the port: a bind to it is refused as in use.
    #[error("{protocol} port {port} is in use by another process")]
    InUse {
        /// The protocol of the refused pair.
        protocol: PortProtocol,
        /// The refused port.
        port: u16,
    },
    /// Every port of the range is held or in use.
    #[error("no {protocol} port is free in the range {start} to {end}")]
    RangeExhausted {
        /// The protocol that was asked for.
        protocol: PortProtocol,
        /// The first port of the range.
        start: u16,
        /// The last port of the range.
        end: u16,
    },
}

/// What the registry asks the operating system: is a port in use by a process
/// that the registry does not know.
pub trait PortProbe: Send + Sync {
    /// Whether a bind of `protocol` on `ip` and `port` is refused because
    /// another socket holds the port. Any other bind failure is no answer
    /// either way: the listener that follows reports it.
    fn in_use(&self, ip: IpAddr, protocol: PortProtocol, port: u16) -> bool;
}

/// The probe of the operating system: it binds a socket without
/// `SO_REUSEPORT` and closes it at once.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsProbe;

impl PortProbe for OsProbe {
    fn in_use(&self, ip: IpAddr, protocol: PortProtocol, port: u16) -> bool {
        let address = SocketAddr::new(ip, port);
        let bound = match protocol {
            PortProtocol::Tcp => TcpListener::bind(address).map(drop),
            PortProtocol::Udp => UdpSocket::bind(address).map(drop),
        };
        matches!(bound, Err(error) if error.kind() == ErrorKind::AddrInUse)
    }
}

type Held = Arc<Mutex<HashSet<(PortProtocol, u16)>>>;

fn lock(held: &Held) -> MutexGuard<'_, HashSet<(PortProtocol, u16)>> {
    // A panic while the set is locked leaves a valid set: only inserts and
    // removals run under the lock.
    held.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The pairs that the listeners of one node process hold.
#[derive(Clone)]
pub struct PortRegistry {
    held: Held,
    probe: Arc<dyn PortProbe>,
}

/// The registry of this process, which every instance of the node uses.
static PROCESS: LazyLock<PortRegistry> = LazyLock::new(PortRegistry::new);

impl Default for PortRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PortRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PortRegistry")
            .field("held", &*lock(&self.held))
            .finish_non_exhaustive()
    }
}

impl PortRegistry {
    /// An empty registry that asks the operating system.
    #[must_use]
    pub fn new() -> Self {
        Self {
            held: Held::default(),
            probe: Arc::new(OsProbe),
        }
    }

    /// An empty registry that asks `probe`.
    #[must_use]
    pub fn with_probe(probe: Arc<dyn PortProbe>) -> Self {
        Self {
            held: Held::default(),
            probe,
        }
    }

    /// The registry of this process: every clone shares its pairs, so the
    /// instances of one node process cannot take the same port.
    #[must_use]
    pub fn process() -> Self {
        PROCESS.clone()
    }

    /// Claims `port` of `protocol` for a listener on `ip`.
    ///
    /// # Errors
    /// [`PortError::Held`] when a listener of this process holds the pair,
    /// [`PortError::InUse`] when another process holds the port.
    pub fn claim(
        &self,
        ip: IpAddr,
        protocol: PortProtocol,
        port: u16,
    ) -> Result<PortLease, PortError> {
        let mut held = lock(&self.held);
        if held.contains(&(protocol, port)) {
            return Err(PortError::Held { protocol, port });
        }
        if self.probe.in_use(ip, protocol, port) {
            return Err(PortError::InUse { protocol, port });
        }
        Ok(self.insert(&mut held, protocol, port))
    }

    /// Claims one port of `protocol` from `range` for a listener on `ip`: a port
    /// that is free for both TCP and UDP, so that a network keeps one number
    /// whichever transport it turns on. The scan starts at a point that depends
    /// on the process, so processes that start together rarely race for the
    /// same port.
    ///
    /// # Errors
    /// [`PortError::RangeExhausted`] when no port of the range is free.
    pub fn allocate(
        &self,
        ip: IpAddr,
        range: PortRange,
        protocol: PortProtocol,
    ) -> Result<PortLease, PortError> {
        let size = usize::from(range.end() - range.start()) + 1;
        let first = scan_start(std::process::id(), size);
        let mut held = lock(&self.held);
        for step in 0..size {
            // The sum stays below `size`, which fits the 16 bits of a port.
            let offset = u16::try_from((first + step) % size).unwrap_or(0);
            let port = range.start() + offset;
            if self.is_free(&held, ip, port) {
                return Ok(self.insert(&mut held, protocol, port));
            }
        }
        Err(PortError::RangeExhausted {
            protocol,
            start: range.start(),
            end: range.end(),
        })
    }

    /// Whether `port` is held for neither protocol and no process holds it.
    fn is_free(&self, held: &HashSet<(PortProtocol, u16)>, ip: IpAddr, port: u16) -> bool {
        [PortProtocol::Tcp, PortProtocol::Udp]
            .into_iter()
            .all(|protocol| {
                !held.contains(&(protocol, port)) && !self.probe.in_use(ip, protocol, port)
            })
    }

    fn insert(
        &self,
        held: &mut HashSet<(PortProtocol, u16)>,
        protocol: PortProtocol,
        port: u16,
    ) -> PortLease {
        held.insert((protocol, port));
        PortLease {
            held: Arc::clone(&self.held),
            protocol,
            port,
        }
    }
}

/// Where in a range of `size` ports a process starts its scan: a spread of the
/// process id, so that the 16 processes of a test run or a host that starts
/// several nodes do not all try the first port first.
fn scan_start(process_id: u32, size: usize) -> usize {
    // The multiplier is the 64-bit golden-ratio constant of Fibonacci hashing.
    let spread = u64::from(process_id).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
    usize::try_from(spread).map_or(0, |spread| spread % size)
}

/// A `(protocol, port)` pair held in a registry. Dropping the lease returns the
/// pair to the registry for reuse.
#[must_use = "a dropped lease returns its port to the registry at once"]
#[derive(Debug)]
pub struct PortLease {
    held: Held,
    protocol: PortProtocol,
    port: u16,
}

impl PortLease {
    /// The protocol of the pair.
    #[must_use]
    pub const fn protocol(&self) -> PortProtocol {
        self.protocol
    }

    /// The port of the pair.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for PortLease {
    fn drop(&mut self) {
        lock(&self.held).remove(&(self.protocol, self.port));
    }
}

#[cfg(test)]
mod tests;
