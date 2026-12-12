// SPDX-License-Identifier: AGPL-3.0-only
//! The store charter is not `Clone` (E0277): no value is copied out of a
//! borrowed one, and no constructor trait can be reached by inference from a
//! crate without the edge.
use pigeon_store_charter::StoreCharter;

fn copied(charter: &StoreCharter) -> StoreCharter {
    <StoreCharter as Clone>::clone(charter)
}

fn main() {
    let _ = copied;
}
