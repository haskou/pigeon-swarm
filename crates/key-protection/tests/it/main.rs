// SPDX-License-Identifier: AGPL-3.0-only
//! The integration tests of the key protection. They run the public API of the
//! crate on real key files and a real database; the unit tests of the modules
//! hold the rules that need no profile.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a failed step of a test is a failed test, in the helpers as in the tests"
)]

mod support;

mod change;
mod confirm_grant;
mod doubles;
mod draft;
mod errors;
mod handle;
mod hardware_flows;
mod hardware_key;
mod hardware_refusals;
mod open_chain;
mod plan;
mod public_inventory;
mod raise;
mod set_up;
mod unlock;
