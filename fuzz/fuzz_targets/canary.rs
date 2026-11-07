// SPDX-License-Identifier: AGPL-3.0-only
//! `canary`: the end-to-end control of `just fuzz-run` (`docs/security/fuzzing.md`, "Controls"). It
//! panics on one prefix that libFuzzer finds within seconds from its one seed, and the run must fail
//! and name the artifact; no known-panic row can hide it (the hook is not installed here).
//!
//! The prefix is matched one byte at a time, each byte behind its own branch. A whole-prefix comparison
//! (`starts_with`) compiles to one wide compare (a 4-byte and a 2-byte load, each xored with its part of
//! the constant, or-ed, compared with zero): libFuzzer sees no edge per matched byte and no comparison
//! hint that names a byte, so the seed `canar` has the features of a one-byte input, is reduced away at
//! once, and the six bytes are never found (PS-1011). Here every matched byte is a feature of its own,
//! the seed keeps its five, and one inserted byte reaches the panic.
#![no_main]

use std::hint::black_box;

/// The prefix that panics.
const CANARY: &[u8; 6] = b"canary";

/// Whether the byte at `index` of `bytes` is the byte at `index` of [`CANARY`]. Inlined into every call
/// site so each of the six checks is its own branch; `black_box` on the loaded byte keeps the compiler
/// from merging the six compares into one again.
#[expect(
    clippy::inline_always,
    reason = "one call left out of line would make the six checks share one branch, one feature"
)]
#[inline(always)]
fn matches_canary_at(bytes: &[u8], index: usize) -> bool {
    bytes
        .get(index)
        .is_some_and(|&byte| black_box(byte) == CANARY[index])
}

libfuzzer_sys::fuzz_target!(
    init: pigeon_fuzz::seeds::write_seeds_from_the_environment(|| Ok(vec![b"canar".to_vec()])),
    |bytes: &[u8]| {
        let found = matches_canary_at(bytes, 0)
            && matches_canary_at(bytes, 1)
            && matches_canary_at(bytes, 2)
            && matches_canary_at(bytes, 3)
            && matches_canary_at(bytes, 4)
            && matches_canary_at(bytes, 5);
        assert!(!found, "the canary input was found");
    }
);
