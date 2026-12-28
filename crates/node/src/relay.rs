// SPDX-License-Identifier: AGPL-3.0-only
//! The circuit relay of the public instance: the node keeps places for nodes that
//! nobody can reach and passes signalling to them (networks design section 4.3.5).
//!
//! The vendored `libp2p-relay` speaks the protocol, holds the places and counts the
//! bytes. What a place costs and who gets one is decided here: [`limits`] is the one
//! validated type of the numbers, [`admission`] gives out the places, and [`server`]
//! holds what the swarm needs to run the relay and at which addresses it answers.
//!
//! The other side is a node that asks: [`reachability`] says whether it needs a relay,
//! [`reservations`] which relays it asks, and [`circuit_dials`] when it dials a peer behind
//! one.

pub mod admission;
pub mod circuit_dials;
pub mod limits;
pub mod reachability;
pub mod reservations;
pub mod server;
