// SPDX-License-Identifier: AGPL-3.0-only
//! The store charter has no `Default` (E0277), the constructor trait that a
//! generic function could reach by inference from the signature of a raw
//! constructor of the stored state.
use pigeon_store_charter::StoreCharter;

fn main() {
    let _: StoreCharter = Default::default();
}
