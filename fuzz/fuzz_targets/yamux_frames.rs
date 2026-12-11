// SPDX-License-Identifier: AGPL-3.0-only
//! `yamux_frames`: family F12 of the decoder targets (`docs/security/fuzzing.md`,
//! "Decoder targets"): byte 0 is the stream cap, and every oracle of
//! `pigeon_fuzz::decoders::yamux_frames` judges the connection that reads the rest.
#![no_main]

use pigeon_fuzz::decoders::yamux_frames as family;
use pigeon_fuzz::seeds::write_seeds_from_the_environment;

libfuzzer_sys::fuzz_target!(
    init: write_seeds_from_the_environment(|| Ok(family::seeds())),
    |bytes: &[u8]| {
        let _verdict = family::run(bytes);
    }
);
