// SPDX-License-Identifier: AGPL-3.0-only
//! The store charter is held by a crate edge (ADR 0004 section 3, ADR 0011
//! section 2.6.7): only `pigeon-crypto` and `pigeon-store` depend on
//! `pigeon-store-charter`, so its path does not resolve in the SDK (E0433).

fn main() {
    let _ = pigeon_store_charter::StoreCharter::mint();
}
