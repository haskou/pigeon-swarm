// SPDX-License-Identifier: AGPL-3.0-only
//! A `SupersededName` is minted only by the store helper that reads the profile's
//! own locator of kind `0x10`: its field is private, so no other crate builds one
//! by a struct literal (E0451; card PS-843, holder SL-HOLD-PS843-r2 2/6 W2 and 7/6
//! item 1). Split from `key_files_superseded_name_has_no_public_constructor.rs`
//! (card PS-976): next to the private `new`, rustc does not report the field.
use pigeon_platform::keystore::KeyLocator;
use pigeon_store::key_files::SupersededName;

fn probe(name: KeyLocator) -> SupersededName {
    SupersededName { name }
}

fn main() {}
