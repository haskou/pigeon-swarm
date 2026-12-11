// SPDX-License-Identifier: AGPL-3.0-only
//! A locked secret buffer cannot be duplicated (ADR 0001 section 2.7.1 rule 11 test (d)).
use pigeon_platform::locked_memory::LockedBytes;

fn needs_clone<T: Clone>() {}

fn main() {
    needs_clone::<LockedBytes<32>>();
}
