// SPDX-License-Identifier: AGPL-3.0-only
//! `pigeon_keys_audit` belongs to the one `cfg_attr` at the top of `keys/mod.rs`; anywhere else it is
//! an error, even when the code behind it is never compiled by the unit.
#![cfg_attr(not(pigeon_keys_audit), allow(unused))] //~ KEY

#[cfg(pigeon_keys_audit)] //~ KEY
mod hidden {
    pub fn call() -> u8 {
        crate::cases::macros::reexported!()
    }
}

#[cfg_attr(pigeon_keys_audit, allow(unused))] //~ KEY
pub fn gated() {}
