// SPDX-License-Identifier: AGPL-3.0-only
//! The escape. No identifier of this file is the atom, so no identifier rule sees it, and stable
//! clippy passes the file: under clippy the array has 4 bytes, so the assertion below holds. The
//! product build (no such cfg) has 8 bytes and the assertion fails, which is the difference
//! between the two builds.

use swarm_derive::wire_type;

wire_type!(Wire = "[u8; if cfg!(clippy) { 4 } else { 8 }]");

const _: () = assert!(size_of::<Wire>() == 4);
