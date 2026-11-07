// SPDX-License-Identifier: AGPL-3.0-only
//! `secret_service_reply`: one port call of the real T1 adapter against the fake bus, the fuzzer's
//! bytes at one step, oracles O1 to O10 (`docs/security/fuzzing.md`).
#![no_main]

libfuzzer_sys::fuzz_target!(
    init: {
        pigeon_fuzz::reply_target::init();
        pigeon_fuzz::seeds::write_seeds_from_the_environment(pigeon_fuzz::seeds::reply_seeds);
    },
    |bytes: &[u8]| pigeon_fuzz::reply_target::run(bytes)
);
