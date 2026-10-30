// SPDX-License-Identifier: AGPL-3.0-only
//! A macro that only passes its tokens through leaves no mark on any span: its expansion record is the
//! only trace.

crate::cases::macros::pass! { pub fn passed() -> u8 { 1 } } //~ KEY
