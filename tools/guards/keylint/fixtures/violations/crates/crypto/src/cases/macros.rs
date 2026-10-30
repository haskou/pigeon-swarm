// SPDX-License-Identifier: AGPL-3.0-only
//! Macros: the lint judges the owner of the body and reports at the call site.

use pigeon_derive::Leak;

macro_rules! outside_definition {
    () => {
        libsignal_core::curve::PublicKey::deserialize(&[5_u8; 33]).map(|key| key.0.len()).unwrap_or(0)
    };
}
pub(crate) use outside_definition;

pub fn macro_from_keys_used_outside(bytes: &[u8]) -> bool { crate::keys::parse_public!(bytes).is_ok() } //~ KEY

pub fn local_macro_rules(bytes: &[u8]) -> usize { outside_definition!() } //~ KEY

pub fn macro_from_another_member(bytes: &[u8]) -> bool { pigeon_macros::parse_key!(bytes).is_ok() } //~ KEY

#[derive(Leak)] //~ KEY
pub struct DerivedByAProcMacro;

macro_rules! reexported {
    () => {
        7_u8
    };
}
pub(crate) use reexported;
pub(crate) use reexported as local;

macro_rules! pass {
    ($($tokens:tt)*) => {
        $($tokens)*
    };
}
pub(crate) use pass;

macro_rules! outside_attr {
    attr() ($($item:tt)*) => {
        $($item)*
    };
}
pub(crate) use outside_attr;

macro_rules! OutsideDerive {
    derive() ($($item:tt)*) => {};
}
pub(crate) use OutsideDerive;
