// SPDX-License-Identifier: AGPL-3.0-only
//! `notify_wire`: family F13 of the decoder targets (`docs/security/fuzzing.md`,
//! "Decoder targets"): byte 0 picks the decoder, and every oracle of
//! `pigeon_fuzz::decoders::notify_wire` judges the rest.
#![no_main]

use pigeon_fuzz::decoders::notify_wire as family;
use pigeon_fuzz::seeds::write_seeds_from_the_environment;

libfuzzer_sys::fuzz_target!(
    init: write_seeds_from_the_environment(|| Ok(family::seeds())),
    |bytes: &[u8]| {
        let _verdict = family::run(bytes);
    }
);
