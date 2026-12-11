// SPDX-License-Identifier: AGPL-3.0-only
//! The checked session bus of the Secret Service adapter (ADR 0008 section 2.7,
//! "The bus"): the only code of the workspace that opens a connection to a bus
//! or sends on one. `pigeon-platform` is its only dependent and keeps the
//! protocol (the calls, the store mark, the error table of the port).
//!
//! - A [`CheckedBusStream`] exists only after the peer uid of its socket was
//!   checked, before any byte ([`open_checked_stream`]).
//! - [`run_on_bus`] spends it: the handshake and the operation run on a scoped
//!   worker under [`OPERATION_DEADLINE`]; a [`Bus`] exists only there.
//! - [`Bus::call`] is the one send: every call after the first goes to the
//!   sender of the first reply; [`Bus::call_first`] repeats only the two first
//!   calls of [`FirstCall`] on their race answer.
//!
//! The public API names no connection, address or socket item and re-exports
//! nothing of `zbus`, `nix` or `rustix` (ADR 0004 section 3). Linux only: off
//! Linux the crate is empty.

#![cfg(target_os = "linux")]

mod address;
mod bus;
#[cfg(feature = "test-support")]
pub mod call_seam;
mod error;

pub use self::address::BusEnvironment;
pub use self::bus::first_call::FirstCall;
pub use self::bus::{
    Bus, CALL_BOUND, CheckedBusStream, NO_OBJECT, OPERATION_DEADLINE, SERVICE_INTERFACE,
    SERVICE_PATH, open_checked_stream, run_on_bus,
};
pub use self::error::{BusError, UNKNOWN_METHOD, is_a_missing_service};
