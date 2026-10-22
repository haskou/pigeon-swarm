// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: every reported form, then the allowed ones.

use rand::rngs::ThreadRng;

pub fn random_value() -> u64 {
    rand::random()
}

pub fn generator() -> ThreadRng {
    rand::rng()
}

pub fn old_api() -> u8 {
    rand::thread_rng().random()
}

use rand as r;

pub fn aliased() -> u64 {
    r::random()
}

pub fn no_reason() -> u64 {
    // pigeon-guards: allow(non-security-random):
    rand::random()
}

pub fn allowed() -> u64 {
    // pigeon-guards: allow(non-security-random): jitter for a retry delay, not a secret
    rand::random()
}

// pigeon-guards: allow(non-security-random): nothing on the next line

use rand::{TryRng as _, rngs::SysRng};

pub fn os_bytes(bytes: &mut [u8]) -> bool {
    SysRng.try_fill_bytes(bytes).is_ok()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod inline_tests {
    fn sample() -> u64 {
        rand::random()
    }
}
