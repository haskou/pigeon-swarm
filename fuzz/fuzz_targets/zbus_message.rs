// SPDX-License-Identifier: AGPL-3.0-only
//! `zbus_message`: one frame through the parser of the adapter's socket reader, oracle O1
//! (`docs/security/fuzzing.md`).
#![no_main]

libfuzzer_sys::fuzz_target!(
    init: pigeon_fuzz::seeds::write_seeds_from_the_environment(pigeon_fuzz::seeds::parser_seeds),
    |bytes: &[u8]| pigeon_fuzz::message_target::run(bytes)
);
