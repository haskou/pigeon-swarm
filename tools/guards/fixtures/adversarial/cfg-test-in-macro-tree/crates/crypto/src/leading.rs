// SPDX-License-Identifier: AGPL-3.0-only
//! Must-pass: a real leading inner `cfg(test)`, reached only under
//! `#[cfg(test)]`.
#![cfg(test)]

pub fn drawn() -> u64 {
    rand09::random()
}
