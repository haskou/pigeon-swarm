// SPDX-License-Identifier: AGPL-3.0-only
//! `grants_and_proofs`: family F5 of the decoder targets (`docs/security/fuzzing.md`,
//! "Decoder targets"): byte 0 picks the decoder, and every oracle of
//! `pigeon_fuzz::decoders::grants_and_proofs` judges the rest.
#![no_main]

use pigeon_fuzz::decoders::grants_and_proofs as family;
use pigeon_fuzz::seeds::write_seeds_from_the_environment;

libfuzzer_sys::fuzz_target!(
    init: write_seeds_from_the_environment(|| Ok(family::seeds())),
    |bytes: &[u8]| {
        let _verdict = family::run(bytes);
    }
);
