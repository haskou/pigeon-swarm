// SPDX-License-Identifier: AGPL-3.0-only
//! Where the alias is used: nothing here names `rand`.

pub fn token() -> u64 {
    crate::alias::r::random()
}
