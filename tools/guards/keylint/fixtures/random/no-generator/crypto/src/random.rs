// SPDX-License-Identifier: AGPL-3.0-only
//! `fill` is a row of `DRAW_SITES` and holds no generator: the row names `rand_core::OsRng`, which no
//! loaded crate defines.

pub fn fill(buffer: &mut [u8]) {
    buffer.fill(0);
}
