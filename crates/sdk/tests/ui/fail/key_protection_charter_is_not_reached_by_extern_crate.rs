// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon-key-protection-charter` is in the build of the SDK only as a dependency of lower
//! crates; an `extern crate` of it does not find it, because cargo hands rustc the transitive
//! crates only as dependencies of other crates (E0463).
extern crate pigeon_key_protection_charter;

fn main() {
    let _ = pigeon_key_protection_charter::KeyProtectionCharter::mint();
}
