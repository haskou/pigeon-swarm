// SPDX-License-Identifier: AGPL-3.0-only
//! `tls_certificate`: family F14 of the decoder targets (`docs/security/fuzzing.md`,
//! "Decoder targets"): the bytes after byte 0 are the certificate of a peer, and every oracle of
//! `pigeon_fuzz::decoders::tls_certificate` judges it.
#![no_main]

use pigeon_fuzz::decoders::tls_certificate as family;
use pigeon_fuzz::seeds::write_seeds_from_the_environment;

libfuzzer_sys::fuzz_target!(
    init: write_seeds_from_the_environment(|| Ok(family::seeds())),
    |bytes: &[u8]| {
        let _verdict = family::run(bytes);
    }
);
