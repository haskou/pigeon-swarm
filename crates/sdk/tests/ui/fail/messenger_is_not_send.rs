// SPDX-License-Identifier: AGPL-3.0-only
//! A `Messenger` borrows the profile and is not `Send` (E0277).
#![allow(dead_code, reason = "only the bound of the function is checked")]

use pigeon_sdk::{
    Messenger,
    port::{DirectoryConnector, NodeConnector},
};

fn assert_send<T: Send>() {}

/// Generic over the connector: the failure is the borrow of the profile, whatever connector runs.
fn messenger_of_any_connector<C: NodeConnector + DirectoryConnector>() {
    assert_send::<Messenger<'static, C>>();
}

fn main() {}
