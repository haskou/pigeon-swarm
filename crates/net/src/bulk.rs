// SPDX-License-Identifier: AGPL-3.0-only
//! Bulk streams (ADR 0009 section 2.8): streams of their own for large
//! transfers, beside the request protocols, counted by one connection handler.
//! - [`BulkBehaviour`] negotiates the protocols it is given and names none
//!   itself, so every bulk protocol shares one set of places.
//! - [`BulkLimits`] holds the places of a connection, the places of the whole
//!   behaviour and the stall timeout, and refuses values out of range.
//! - [`BulkStream`] is one accepted or opened stream with its places.
//!
//! An inbound stream takes a place of its connection, then one of the
//! behaviour. Without both it waits unread, at most the stall timeout, unless its
//! protocol never waits: then the owner gets it at once, to refuse it. A
//! connection through a relay neither offers nor opens a bulk stream, and the
//! streams that a relay needs on a direct one are paid with [`RelayPlaces`].

mod behaviour;
mod event;
mod handler;
mod inbound;
mod limits;
mod outbound;
mod relay_places;
mod stream;
#[cfg(test)]
pub(crate) mod tests;

pub use behaviour::BulkBehaviour;
pub use event::{BulkEvent, OpenFailure};
pub use handler::{BulkCommand, BulkHandler, InboundBulk};
pub use limits::{BulkLimits, BulkLimitsError};
pub use relay_places::RelayPlaces;
pub use stream::BulkStream;
