// SPDX-License-Identifier: AGPL-3.0-only
//! The draw of the re-check of an own list when the account has one node: it
//! always picks the first.

use pigeon_sdk::own_recheck::UniformDraw;

/// The draw of the node a check reads from: there is one node to read from.
pub struct OnlyNode;

impl UniformDraw for OnlyNode {
    fn below(&self, _bound: u64) -> u64 {
        0
    }
}
