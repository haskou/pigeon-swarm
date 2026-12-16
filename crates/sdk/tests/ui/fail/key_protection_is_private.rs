// SPDX-License-Identifier: AGPL-3.0-only
//! The module of the profile that holds the protection offer, the unlock hint
//! and the forgetting of the attempts of a key store is private to the crate:
//! no caller reaches its items through the profile (E0603).
use pigeon_sdk::profile::key_protection::forget_key_store_attempts;

fn main() {
    let _ = forget_key_store_attempts;
}
