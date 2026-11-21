// SPDX-License-Identifier: AGPL-3.0-only
//! `opened_payload`: family F10 of the decoder targets (`docs/security/fuzzing.md`,
//! "Decoder targets"): byte 0 picks the decoder, the rest is sealed on a real session and opened,
//! and every oracle of `pigeon_fuzz::decoders::opened_payload` judges what was read.
#![no_main]

use pigeon_fuzz::decoders::opened_payload as family;
use pigeon_fuzz::seeds::write_seeds_from_the_environment;

libfuzzer_sys::fuzz_target!(
    init: write_seeds_from_the_environment(|| Ok(family::seeds())),
    |bytes: &[u8]| {
        let _verdict = family::run(bytes);
    }
);
