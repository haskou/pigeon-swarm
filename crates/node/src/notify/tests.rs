// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the node side of the notify streams: the caps and the flag of
//! the hub, the class of a connection, the close on a registration change and
//! the check of a subscribe. The streams over a real swarm are
//! `tests/integration/notify_streams.rs`.

mod auth;
mod classes;
mod closing_registry;
mod hub;
