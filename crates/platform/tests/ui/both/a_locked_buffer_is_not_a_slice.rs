// SPDX-License-Identifier: AGPL-3.0-only
//! A locked secret buffer hands out its bytes only through the named borrows,
//! never through `Deref` or `AsRef` (ADR 0001 section 2.7.1 rule 11 test (d)).
use pigeon_platform::locked_memory::LockedBytes;

fn needs_deref<T: std::ops::Deref>() {}

fn needs_as_ref<T: AsRef<[u8]>>() {}

fn main() {
    needs_deref::<LockedBytes<32>>();
    needs_as_ref::<LockedBytes<32>>();
}
