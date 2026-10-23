// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: the approved site `nonce_source.rs` next to code
//! that names the OS generator and `getrandom` (through a manifest rename).

mod nonce_source;

pub fn generator() -> rand09::rngs::OsRng {
    todo!()
}

pub fn renamed(buffer: &mut [u8]) -> bool {
    rng_source::fill(buffer).is_ok()
}
