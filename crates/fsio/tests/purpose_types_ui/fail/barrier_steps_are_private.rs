// SPDX-License-Identifier: AGPL-3.0-only
//! No single step of the barrier (a bare rename, link or removal without its
//! syncs) is public: only the commits are.
use pigeon_fsio::barrier::SystemBarrier;

fn main() {
    let _steps = SystemBarrier;
}
