// SPDX-License-Identifier: AGPL-3.0-only
//! A `SupersededName` is minted only by the store helper that reads the profile's
//! own locator of kind `0x10`: its constructor is not reachable from another crate
//! (card PS-843, holder SL-HOLD-PS843-r2 2/6 W2 and 7/6 item 1). The struct literal
//! is `key_files_superseded_name_has_no_struct_literal.rs`: next to the private
//! `new`, rustc does not report the private field (card PS-976).
use pigeon_platform::keystore::KeyLocator;
use pigeon_store::key_files::SupersededName;

fn probe(name: KeyLocator) -> SupersededName {
    SupersededName::new(name)
}

fn main() {}
