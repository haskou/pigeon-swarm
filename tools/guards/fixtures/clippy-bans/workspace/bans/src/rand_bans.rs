// SPDX-License-Identifier: AGPL-3.0-only
//! One planted use of every randomness entry of `tools/guards/clippy-bans.toml` each exactly once in this crate (`tests/clippy_bans.rs`). Every locked version
//! of `rand`, `rand_core` and `getrandom` is named here, so the unit loads each of them and no entry
//! resolves in a crate that lacks the item. The spellings of each channel are in the `rand-spellings`
//! member.
use std::mem::MaybeUninit;

pub fn types() {
    let _: Option<rand_core::OsRng> = None;
    let _: Option<getrandom04::SysRng> = None;
    let _: Option<rand09::rngs::ThreadRng> = None;
    let _: Option<rand09::rngs::mock::StepRng> = None;
}

pub fn root_functions(buffer: &mut [u8]) {
    let _ = rand10::rng();
    let _ = rand09::thread_rng();
    let _: u8 = rand10::random();
    let _ = rand10::random_iter::<u8>();
    let _: u8 = rand10::random_range(0..4_u8);
    let _ = rand10::random_bool(0.5);
    let _ = rand10::random_ratio(1, 2);
    rand10::fill(&mut buffer[..]);
    let _: rand10::rngs::StdRng = rand10::make_rng();
}

pub fn operating_system_functions(buffer: &mut [u8], uninitialized: &mut [MaybeUninit<u8>]) {
    let _ = getrandom02::getrandom(buffer);
    let _ = getrandom02::getrandom_uninit(uninitialized);
    let _ = getrandom04::fill(buffer);
    let _ = getrandom03::fill_uninit(uninitialized);
    let _ = getrandom03::u32();
    let _ = getrandom04::u64();
}

pub fn seedable_constructors(
    infallible: &mut impl rand09::RngCore,
    fallible: &mut impl rand09::TryRngCore,
    forkable: &mut rand10::rngs::StdRng,
) {
    use rand10::SeedableRng as _;
    let _ = <rand09::rngs::StdRng as rand09::SeedableRng>::from_seed([0; 32]);
    let _ = <rand10::rngs::StdRng as rand10::SeedableRng>::seed_from_u64(1);
    let _ = <rand09::rngs::StdRng as rand09::SeedableRng>::from_rng(infallible);
    let _ = <rand09::rngs::StdRng as rand09::SeedableRng>::try_from_rng(fallible);
    let _ = <rand09::rngs::StdRng as rand09::SeedableRng>::from_os_rng();
    let _ = <rand09::rngs::StdRng as rand09::SeedableRng>::try_from_os_rng();
    let _ = forkable.fork();
    let _ = forkable.try_fork();
}

pub fn entropy_of_rand_core_06<R: rand_core06::SeedableRng>() -> R {
    R::from_entropy()
}

pub fn operating_system_entry_points(
    buffer: &mut [u8],
    uninitialized: &mut [MaybeUninit<u8>],
) {
    let _ = rustix::rand::getrandom(&mut *buffer, rustix::rand::GetRandomFlags::empty());
    let _ = rustix038::rand::getrandom_uninit(uninitialized, rustix038::rand::GetRandomFlags::empty());
    // SAFETY: never run; the fixture only has to name the items.
    let _ = unsafe { libc::getrandom(buffer.as_mut_ptr().cast(), buffer.len(), 0) };
    // SAFETY: never run; the fixture only has to name the items.
    let _ = unsafe { libc::getentropy(buffer.as_mut_ptr().cast(), buffer.len()) };
}

pub fn user_space_constructors() {
    let _ = rand_pcg::Lcg128Xsl64::new(1, 2);
    let _ = rand_pcg::Lcg128Xsl64::from_state(1, 2);
    let _ = rand_pcg::Lcg128CmDxsm64::new(1, 2);
    let _ = rand_pcg::Lcg128CmDxsm64::from_state(1, 2);
    let _ = rand_pcg::Lcg64Xsh32::new(1, 2);
    let _ = rand_pcg::Lcg64Xsh32::from_state(1, 2);
    let _ = rand_pcg::Mcg128Xsl64::new(1);
}
