// SPDX-License-Identifier: AGPL-3.0-only
//! Names every locked version of `rand`, `rand_core` and `getrandom` in code without a banned item,
//! so the unit loads each crate (`rand-spellings.txt` pins the spellings that need one).

pub fn names_each_version() {
    fn rand_core_06<R: rand_core06::RngCore>() {}
    fn rand_core_09<R: rand_core09::RngCore>() {}
    fn rand_core_10<R: rand_core10::Rng>() {}
    let _ = std::any::type_name::<getrandom02::Error>();
    let _ = std::any::type_name::<getrandom03::Error>();
    let _ = std::any::type_name::<getrandom04::Error>();
    let _ = std::any::type_name::<rand09::distr::StandardUniform>();
    let _ = std::any::type_name::<rand10::distr::StandardUniform>();
}
