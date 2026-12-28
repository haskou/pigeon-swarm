// SPDX-License-Identifier: AGPL-3.0-only
//! The private networks of the node: one isolated `libp2p` instance each (ADR
//! 0003 sections 3 and 4).
//!
//! [`DenyGate`] decides the form of a connection and
//! [`ConnectionGate`](crate::connection_gate::ConnectionGate) how many there are;
//! [`PrivateBehaviour`] asks them in that order, before any protocol.
//! [`open_private_networks`] opens the key files at start, [`PrivateInstance`] is
//! the instance of one network and [`RunningNetworks`] runs them.

mod behaviour;
mod deny_gate;
mod instance;
mod opening;
mod tcp_address;
#[cfg(test)]
mod test_place;
mod transport;

pub use behaviour::{PrivateBehaviour, PrivateBehaviourEvent};
pub use deny_gate::{Denial, DenyGate};
pub use instance::{InstanceEnded, PrivateInstance, RunningNetworks};
pub use opening::{OpenedNetwork, open_private_networks};
pub use tcp_address::{AddressRefusal, check_tcp_address};
