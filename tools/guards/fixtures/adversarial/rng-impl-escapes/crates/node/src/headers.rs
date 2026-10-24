// SPDX-License-Identifier: AGPL-3.0-only
//! Headers that are awkward to read lexically. Reported lines are listed in
//! `tests/adversarial.rs`.

impl /* before */ RngCore /* after */ for CommentedHeader {}
impl
    rand_core ::
    RngCore
    for Spread {}
impl<T> RngCore for Sized4<[T; 4]> where [T; 4]: Sized {}
impl<const N: usize> rand_core::RngCore for Braced<{ N + 1 }> {}
impl<F> rand_core::TryRng for Hrtb<F> where F: for<'a> Fn(&'a u8) {}
impl<F: for<'a> Fn(&'a u8) -> u8> rand_core::Rng for HrtbArrow<F> {}
impl r#RngCore for RawName {}
pub(crate) unsafe impl rand_core::CryptoRng for Restricted {}
#[derive(Debug)] struct Inline; impl rand_core::RngCore for Inline {}
impl<T> rand_core::SeedableRng for W<T> where T: Default, T: Clone {}
impl Wrapper<dyn RngCore> for NotTheTrait {}
impl<const N: usize> Tr<{ N > 1 }> for NotAGenerator {}

// Names in comments and strings are not code.
const TEXT: &str = "impl RngCore for InAString {}";
const RAW: &str = r#"impl rand_core::CryptoRng for InARawString {}"#;
/* impl RngCore for InABlockComment {} */
impl<const N: usize, T: Tr<{ N > 2 }>> rand_core::RngCore for BracesInBound<T> {}
