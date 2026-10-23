// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate (PS-236): pigeon-crypto is scanned like every other
//! crate. First every forbidden form, then the must-pass corpus.

use rand09::rngs::ThreadRng;

pub fn random_value() -> u64 {
    rand09::random()
}

pub fn generator() -> ThreadRng {
    rand09::rng()
}

pub fn old_api() -> u8 {
    rand09::thread_rng().random()
}

pub fn ranged() -> u8 {
    rand09::random_range(0..3)
}

pub fn turbofish() -> u32 {
    rand09::random::<u32>()
}

pub fn raw_identifier() -> u64 {
    rand09::r#random()
}

pub fn rooted() -> u64 {
    ::rand09::random()
}

use rand09 as aliased;

pub fn seeded_std() -> StdRng {
    StdRng::seed_from_u64(7)
}

pub fn seeded_chacha(seed: [u8; 32]) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(seed)
}

pub fn small() -> SmallRng {
    SmallRng::seed_from_u64(1)
}

pub fn from_other(mut other: Thing) -> StdRng {
    StdRng::from_rng(&mut other)
}

pub fn allow_comment_is_refused() -> u64 {
    // pigeon-guards: allow(non-security-random): jitter for a retry delay
    rand09::random()
}

pub fn sys_rng_is_not_the_rand_09_generator() -> StdRng {
    StdRng::try_from_rng(&mut SysRng).unwrap()
}

// Must-pass corpus from here on.

use rand09::rngs::OsRng;
use rand09::{CryptoRng, Rng, TryRngCore as _};

pub fn os_bytes() -> u8 {
    let mut rng = OsRng.unwrap_err();
    rng.random()
}

pub fn std_from_os() -> StdRng {
    StdRng::try_from_rng(&mut OsRng).unwrap()
}

pub fn std_from_qualified_os() -> StdRng {
    StdRng::try_from_rng(&mut rand09::rngs::OsRng).unwrap()
}

pub fn std_from_rooted_os() -> StdRng {
    StdRng::try_from_rng(&mut ::rand09::rngs::OsRng).unwrap()
}

pub fn std_from_os_entropy() -> StdRng {
    StdRng::from_os_rng()
}

pub fn types_in_signatures(rng: &mut StdRng, other: &mut ChaCha20Rng) {}

pub fn generic(rng: &mut impl CryptoRng) -> u8 {
    rng.random()
}

pub fn lookalike_names(bytes: &[u8]) {
    let seed_from = 1;
    let small_rng = 2;
    Foo::from_seed_bytes(bytes);
}

pub fn text() -> &'static str {
    "rand09::random() ThreadRng seed_from_u64"
}

// rand09::random() and ThreadRng in a comment.

#[cfg(test)]
mod tests {
    fn sample() -> u64 {
        rand09::random()
    }

    fn seeded() -> StdRng {
        StdRng::seed_from_u64(1)
    }
}
