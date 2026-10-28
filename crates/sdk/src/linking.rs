// SPDX-License-Identifier: AGPL-3.0-only
//! Device linking, the invitation side of flow F06 (spec section 3.2 steps 1
//! and 2; ADR 0025 sections 2.4 to 2.8.3; card PS-681).
//!
//! - [`Invitation`]: what the **new device** runs. It makes a temporary
//!   identity, signs its bundle, publishes it at a node **before** it shows
//!   anything (N0), reads its temporary intro queue with `ReadIntro` while the
//!   code is on screen, and withdraws the invitation at the end (success,
//!   cancel or expiry). Every value lives in memory only.
//! - [`connect_to_node`]: the check E2 of the **existing device** (and of the
//!   new device when it reconnects): the connection to the node of a code must
//!   authenticate as the peer id the code names.
//! - [`crate::linking_code`] holds the `psw1` text of the code, written and read
//!   in one place.
//!
//! What this module does not do, because the next cards own it: checks N1 to N8
//! on the blobs it returns, the existing device's verification (E3 to E9), the
//! provisioning and the reply (ADR 0025 sections 2.8.1 to 2.8.4).
//!
//! Module graph: `error` and `connect` ← `publish` ← `invitation`; the ports
//! are in [`crate::port`] and the adapter in [`crate::libp2p_node`].

mod connect;
mod error;
mod invitation;
mod publish;

#[cfg(test)]
mod source_tests;

use std::time::Duration;

pub use connect::connect_to_node;
pub use error::LinkingError;
pub use invitation::{Invitation, Phase, PollOutcome};

/// How long the code is shown and the node serves the bundle: 2 minutes (spec
/// section 3.2 step 1; ADR 0025 section 2.6.3, "Invitation").
pub const INVITATION_LIFETIME: Duration = Duration::from_secs(120);

/// The delivery grace after the invitation: 60 seconds in which a provisioning
/// that was confirmed late can still land and be read, though the bundle is no
/// longer served (ADR 0025 section 2.6.3, value LV1, confirmed by the user on
/// 2026-10-25).
pub const DELIVERY_GRACE: Duration = Duration::from_secs(60);
