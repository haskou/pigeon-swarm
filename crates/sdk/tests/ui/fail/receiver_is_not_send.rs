// SPDX-License-Identifier: AGPL-3.0-only
//! A `Receiver` borrows the profile and is not `Send` (E0277).
#![allow(dead_code, reason = "only the bound of the function is checked")]

use pigeon_sdk::{Receiver, port::NodeConnector};

fn assert_send<T: Send>() {}

/// Generic over the connector: the failure is the borrow of the profile, whatever connector runs.
fn receiver_of_any_connector<C: NodeConnector>() {
    assert_send::<Receiver<'static, C::Own, C::Outbound>>();
}

fn main() {}
