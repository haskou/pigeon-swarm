// SPDX-License-Identifier: AGPL-3.0-only
//! Guard fixture: the approved draw site of the crypto crate. It may name
//! `OsRng`, and nothing else of the table.

use rand09::TryRngCore as _;
use rand09::rngs::OsRng;

pub fn fill(bytes: &mut [u8]) -> bool {
    OsRng.try_fill_bytes(bytes).is_ok()
}

pub fn wrong_generator_for_this_crate() {
    let _ = rand::rngs::SysRng;
}

pub fn seeded_from_the_os_inside_the_site() -> StdRng {
    StdRng::from_os_rng()
}

pub fn a_third_function_of_the_site() {
    let _ = argon2::password_hash::rand_core::OsRng;
    let _ = rand09::rngs::OsRng;
    let _ = rand09::rand_core::OsRng;
}

pub fn a_fourth_function_with_a_nested_fn() {
    let _ = rand09::rngs::OsRng;
    fn nested() {
        let _ = rand09::rngs::OsRng;
    }
}

struct Source;

impl Source {
    fn try_fill(&mut self) {
        let _ = rand09::rngs::OsRng;
    }
}

impl Drop for Source {
    fn drop(&mut self) {
        let _ = rand09::rngs::OsRng;
    }
}
