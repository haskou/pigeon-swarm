// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture crate: every reported form, then the must-pass forms.

use rand::rngs::SmallRng;
use rand_xoshiro::Xoshiro256PlusPlus;

pub fn small() -> SmallRng {
    SmallRng::try_from_rng(&mut SysRng).unwrap()
}

pub fn xoshiro(seed: u64) -> Xoshiro256PlusPlus {
    Xoshiro256PlusPlus::seed_from_u64(seed)
}

pub fn std_seeded() -> StdRng {
    StdRng::seed_from_u64(42)
}

pub fn chacha_from_bytes(seed: [u8; 32]) -> ChaCha20Rng {
    ChaCha20Rng::from_seed(seed)
}

pub fn std_from_thread() -> StdRng {
    StdRng::from_rng(&mut some_rng())
}

pub fn chacha_map() -> Vec<ChaCha8Rng> {
    sources().map(ChaCha8Rng::from_rng).collect()
}

pub fn generic<T: SeedableRng>() -> T {
    T::seed_from_u64(0)
}

pub fn restored(state: &[u8]) -> StdRng {
    StdRng::deserialize_state(state)
}

pub fn pcg_new() -> Pcg64 {
    Pcg64::new(1, 2)
}

pub fn pcg_mcg() -> Pcg64Mcg {
    Pcg64Mcg::new(1)
}

pub fn lcg_state() -> Lcg64Xsh32 {
    Lcg64Xsh32::from_state(1, 2)
}

pub fn pcg_os() -> Option<Pcg32> {
    Pcg32::try_from_rng(&mut SysRng).ok()
}

pub fn xorshift_os() -> Option<XorShiftRng> {
    XorShiftRng::try_from_rng(&mut SysRng).ok()
}

pub fn allowed() -> u32 {
    // pigeon-guards: allow(non-security-random): shuffles a progress animation, not a secret
    let mut animation = SmallRng::try_from_rng(&mut SysRng).unwrap();
    animation.next_u32()
}

// Must pass: OS seeded generators, plain mentions of the types, and the
// forms of the real tree.
use rand::SeedableRng;
use rand::rngs::{StdRng, SysRng};
use rand::{TryRng as _, rngs::SysRng as _};
use rand_chacha::ChaCha20Rng;

pub fn chacha_sys() -> Option<ChaCha20Rng> {
    ChaCha20Rng::try_from_rng(&mut SysRng).ok()
}

pub fn std_qualified() -> Option<StdRng> {
    StdRng::try_from_rng(&mut rand::rngs::SysRng).ok()
}

pub fn std_qualified_root() -> Option<StdRng> {
    StdRng::try_from_rng(&mut ::rand::rngs::SysRng).ok()
}

pub fn takes(rng: &mut StdRng, other: &mut ChaCha20Rng) -> u8 {
    rng.next_u32() as u8 + other.next_u32() as u8
}

pub fn os_bytes(bytes: &mut [u8]) -> bool {
    SysRng
        .try_fill_bytes(bytes)
        .is_ok()
}

pub fn near_miss(bytes: &[u8]) -> Foo {
    Foo::from_seed_bytes(bytes)
}

#[cfg(test)]
mod tests {
    fn seeded() -> StdRng {
        StdRng::seed_from_u64(1)
    }
}
