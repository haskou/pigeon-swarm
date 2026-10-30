// SPDX-License-Identifier: AGPL-3.0-only
//! `cfg` predicates: the closed set is `test`, the feature `test-support` and combinations of them.

#[cfg(debug_assertions)] //~ KEY
pub fn only_in_debug() {}

#[cfg(feature = "other")] //~ KEY
pub fn other_feature() {}

#[cfg(all(test, unix))] //~ KEY
pub fn test_on_unix() {}

#[cfg_attr(unix, inline)] //~ KEY
pub fn attributed() {}

pub fn dynamic() -> bool {
    cfg!(target_os = "linux") //~ KEY
}

macro_rules! cfg_in_a_body { //~ KEY
    () => {
        #[cfg(windows)] //~ KEY
        pub fn gated() {}
    };
}

// The closed set stays silent, alone and combined.
#[cfg(test)]
mod in_tests {}

#[cfg(feature = "test-support")]
pub fn with_support() {}

#[cfg(all(test, feature = "test-support"))]
pub fn both() {}

#[cfg(not(test))]
pub fn not_in_tests() {}

#[cfg_attr(test, allow(dead_code))]
pub fn allowed_attribute() {}

pub fn closed() -> bool {
    cfg!(test) || cfg!(feature = "test-support")
}
