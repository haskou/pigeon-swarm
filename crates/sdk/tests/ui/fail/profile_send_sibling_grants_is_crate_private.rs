// SPDX-License-Identifier: AGPL-3.0-only
//! `Profile::send_sibling_grants` sends write grants; it is private (E0624).
use pigeon_sdk::{Profile, port::{DirectoryConnector, NodeConnector}};

fn probe<C: NodeConnector + DirectoryConnector>() {
    let _ = Profile::send_sibling_grants::<C>;
}

fn main() {}
