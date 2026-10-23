// SPDX-License-Identifier: AGPL-3.0-only
//! Adversarial fixture (PS-236), a crate on `rand` 0.10.

pub fn raw_function() -> u64 {
    rand::r#random()
}

pub fn raw_type(r: rand::rngs::r#ThreadRng) {}

pub fn spaced_turbofish() -> u32 {
    rand :: random :: < u32 > ()
}

pub fn raw_constructor() -> StdRng {
    StdRng::r#seed_from_u64(1)
}

pub fn raw_old_name() -> u8 {
    r#thread_rng().random()
}

pub fn raw_small() -> r#SmallRng {
    todo!()
}

pub fn raw_ptr_turbofish() -> u32 {
    ::rand::random::<u32>()
}

// Must-pass: `r#SysRng` is the identifier `SysRng`, and the proof is exact.
pub fn raw_os_generator() -> StdRng {
    StdRng::try_from_rng(&mut r#SysRng).unwrap()
}

pub enum Variant {
    Other,
    SysRng(u8),
}

pub enum Struct { SysRng { seed: u8 } }

pub fn step(r: rand::rngs::mock::StepRng) {}
