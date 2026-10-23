// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture (PS-236), pigeon-crypto on `rand` 0.9.

pub fn raw_function() -> u64 {
    rand09::r#random()
}

pub fn raw_crate_name() -> u64 {
    r#rand09::random()
}

pub fn raw_type(r: rand09::rngs::r#ThreadRng) {}

pub fn spaced_turbofish() -> u32 {
    rand09 :: random :: < u32 > ()
}

pub fn raw_constructor() -> StdRng {
    StdRng::r#seed_from_u64(1)
}

pub fn constructor_turbofish(seed: [u8; 32]) -> ChaCha20Rng {
    <ChaCha20Rng>::from_seed::<>(seed)
}

pub fn lookalike_os_generator() -> StdRng {
    StdRng::try_from_rng(&mut other::rngs::OsRng).unwrap()
}

pub fn decoy_block() -> StdRng {
    StdRng::try_from_rng(&mut { let _ = OsRng; thread() }).unwrap()
}

pub struct OsRng;

macro_rules! draw {
    ($function:ident) => { rand09::$function() };
}

// Must-pass: `r#OsRng` is the identifier `OsRng`, and the proof is exact.
pub fn raw_os_generator() -> StdRng {
    StdRng::try_from_rng(&mut r#OsRng).unwrap()
}

pub enum Variant {
    Plain,
    OsRng(u8),
}

pub enum Struct { OsRng { seed: u8 } }

pub fn step(r: rand09::rngs::mock::StepRng) {}
