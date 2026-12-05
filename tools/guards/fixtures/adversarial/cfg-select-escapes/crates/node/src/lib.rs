// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture: `cfg_select!` escapes of the platform-cfg rule.
//!
//! `cfg_select` expands to code the lexical scan cannot read, so every
//! identifier that is not a fully parsed, platform-free invocation is a
//! platform hit: an expression arm, a rename, a macro that forwards the
//! call, a metavariable predicate and an unclosed body.

use std::cfg_select as pick;

pub fn from_an_expression_arm() -> u8 {
    cfg_select! {
        unix => 2,
        _ => 3,
    }
}

pub fn from_a_dollar_predicate() -> u8 {
    cfg_select! {
        $p:meta => 1,
        _ => 0,
    }
}

macro_rules! forward {
    ($($token:tt)*) => {
        cfg_select! { $($token)* }
    };
}

pub fn unclosed() -> u8 {
    cfg_select! {
        _ => 0,
pub use core::cfg_select;
use std::prelude::v1::cfg_select as chosen;
call!(cfg_select);
