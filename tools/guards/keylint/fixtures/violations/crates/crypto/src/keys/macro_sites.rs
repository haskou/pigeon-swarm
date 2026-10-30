// SPDX-License-Identifier: AGPL-3.0-only
//! Rebound names (PS-796 criterion 11): rustc has resolved each call below to a macro written outside
//! `src/keys`, whatever the path spells. Each marked line must be reported once.

mod rebound_std {
    use pigeon_macros as std;

    pub fn call() -> u8 {
        std::smuggle!() //~ KEY
    }
}

mod rebound_core {
    mod nested {
        use pigeon_macros as core;

        pub fn call() -> u8 {
            core::smuggle!() //~ KEY
        }
    }
}

mod rebound_alloc {
    extern crate pigeon_macros as alloc;

    pub fn call() -> u8 {
        alloc::smuggle!() //~ KEY
    }
}

/// The names of the two kinds of path dependency: a crate renamed to `proptest`, and a package called
/// `proptest` that is a path dependency. Neither is the locked registry release.
mod impostors {
    pub fn renamed() {
        proptest::prop_assert!(true); //~ KEY
    }

    pub fn same_package_name() {
        named_proptest::prop_assert_eq!(1, 1); //~ KEY
    }
}

/// A path dependency whose library is really called `alloc` (the same goes for `std` and `core`): the
/// name is not the proof, the place the crate was loaded from is (the sysroot of the pinned nightly).
mod impostor_of_a_standard_crate {
    pub fn call() -> u8 {
        alloc::fake_alloc_macro!() //~ KEY
    }
}
