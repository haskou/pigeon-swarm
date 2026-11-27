// SPDX-License-Identifier: AGPL-3.0-only
//! `rand::rngs::SysRng` re-exports `getrandom::SysRng` (E2).

pub fn f() {
    let _: Option<rand10::rngs::SysRng> = None;
}
